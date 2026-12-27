"""SMTP settings storage in home-warden's config.toml (#57's alerting design).

Adopts the *shape* of the-hcma/domesti-bot's SMTP settings feature
(app/smtp_store.py) -- operator-configurable relay, tested-before-saved,
friendly errors -- but not its storage mechanism: domesti-bot persists
settings in a SQLite table with a Fernet-encrypted password column, which
assumes infrastructure (a database, a managed encryption key) home-warden
doesn't have and isn't taking on just for this. Instead, SMTP settings join
a new [smtp] table in the existing config.toml (already home-warden's
"general config surface", already chmod 600), with the password protected
by that same file permission -- the same plaintext-at-rest-behind-file-
permissions trust model this repo already uses for conf/cloudflare.ini's
Cloudflare API token.
"""

from __future__ import annotations

import fcntl
import math
import os
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.home_warden_config import config_path

SMTP_TABLE = "smtp"
_LOCK_WAIT_SECONDS = 10.0
_UPDATE_ATTEMPTS = 5
DEFAULT_PORT = 25

_CONFIG_HEADER = "# home-warden web UI config."
_BARE_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


class SmtpConfigStorageError(RuntimeError):
    """Raised when config.toml exists but can't be parsed, on a write.

    A read-modify-write must never silently rewrite a file it failed to
    read: home_warden_config.load_config's fqdn (or any other top-level
    key this module doesn't own) would otherwise be dropped permanently
    the moment an operator saves SMTP settings against a malformed file.
    """


@dataclass(frozen=True)
class SmtpConfig:
    from_address: str = ""
    from_display_name: str = ""
    host: str = ""
    mail_domain: str = ""
    password: str = ""
    port: int = DEFAULT_PORT
    username: str = ""


@dataclass(frozen=True)
class SmtpConfigUpdate:
    """Draft values for a save. `password=None` means "keep the currently
    stored password" (mirrors domesti-bot's draft-password contract) --
    the web UI never re-sends a password it didn't just receive from the
    operator, so a blank field must not silently clear a working relay
    credential. It keeps it only for the relay it was saved for: if host,
    port or username differ from the stored ones when the write happens, the
    password is cleared, never carried over to another relay.
    `from_display_name=None` means "keep the currently stored display name",
    decided inside the locked write so an omitted field cannot restore a name
    that changed after an earlier read.
    """

    from_address: str
    host: str
    mail_domain: str
    password: str | None
    port: int
    username: str
    from_display_name: str | None = ""


def delete_smtp_config(path: Path | None = None) -> None:
    """Remove the [smtp] table, leaving any other config.toml keys intact."""

    def remove(data: dict[str, object]) -> bool:
        if SMTP_TABLE not in data:
            return False
        del data[SMTP_TABLE]
        return True

    _update_config(config_path(path), remove)


def load_smtp_config(path: Path | None = None) -> SmtpConfig | None:
    """Return stored SMTP settings, or None when the [smtp] table is absent."""
    return _smtp_config_from(_read_toml_dict(config_path(path)))


def load_smtp_config_strict(path: Path | None = None) -> SmtpConfig | None:
    """Like `load_smtp_config`, but a config.toml that exists and cannot be read or parsed raises
    SmtpConfigStorageError instead of reading as "nothing saved". The settings page needs the difference: saved
    settings may still be in effect behind a file this process cannot read (#292). `catalog-heal` and the other
    lenient consumers keep `load_smtp_config`."""
    resolved = config_path(path)
    return _smtp_config_from(_read_toml_dict_strict(resolved, "so whether SMTP settings are saved is unknown"))


def save_smtp_config(update: SmtpConfigUpdate, path: Path | None = None) -> SmtpConfig:
    """Upsert the [smtp] table, preserving every other top-level config.toml key (`admin_users` included, as it is on
    disk at the moment of the write, not as it was when this call started)."""
    saved: list[SmtpConfig] = []

    def upsert(data: dict[str, object]) -> bool:
        current = _smtp_config_from(data)
        password = update.password
        if password is None:
            # "Keep the stored password" -- but only for the relay it was saved for. This is decided here, against the
            # table as it is at this attempt, not from an earlier read: if the file changed under the save (an edit
            # that pointed it at another relay), the new relay's password must not be carried over to this one.
            same_relay = (
                current is not None
                and current.host.strip() == update.host.strip()
                and current.port == update.port
                and current.username.strip() == update.username.strip()
            )
            password = current.password if current is not None and same_relay else ""
        display_name = update.from_display_name
        if display_name is None:
            display_name = current.from_display_name if current is not None else ""
        config = SmtpConfig(
            from_address=update.from_address.strip(),
            from_display_name=display_name.strip(),
            host=update.host.strip(),
            mail_domain=update.mail_domain.strip(),
            password=password,
            port=update.port,
            username=update.username.strip(),
        )
        data[SMTP_TABLE] = {
            "from_address": config.from_address,
            "from_display_name": config.from_display_name,
            "host": config.host,
            "mail_domain": config.mail_domain,
            "password": config.password,
            "port": config.port,
            "username": config.username,
        }
        saved[:] = [config]
        return True

    _update_config(config_path(path), upsert)
    return saved[0]


def smtp_send_ready(config: SmtpConfig | None) -> bool:
    """True when stored SMTP settings are sufficient to actually send mail."""
    if config is None:
        return False
    if not config.host.strip() or not config.from_address.strip() or not config.mail_domain.strip():
        return False
    if not config.username.strip():
        # No login is attempted only when both are empty (smtp_service._maybe_login); a password with no username
        # would still be sent as a login and fail.
        return not config.password
    return bool(config.password.strip())


def _dump_toml(data: dict[str, object]) -> str:
    """Minimal TOML writer for this file's bounded shape: top-level scalars
    (today: `fqdn`) and `admin_users` (a list of strings) plus tables (`[smtp]`,
    `[dynamic_dns]`, `[infra_health]`). A table value
    may be a scalar or an array of scalars, or one more table of scalars (`[dynamic_dns.records."<name>"]`, the
    per-name dynamic DNS options), written as its own `[table.sub]` section after the table's own keys.
    Regenerates the file from scratch rather than patching text in place --
    simpler and safer than a partial-text editor for a file this repo fully
    owns the shape of, at the cost of not preserving hand-added comments
    across a save.
    """
    lines = [_CONFIG_HEADER, ""]
    scalars = {key: value for key, value in data.items() if not isinstance(value, dict)}
    tables = {key: value for key, value in data.items() if isinstance(value, dict)}

    for key, value in scalars.items():
        lines.append(f"{_toml_key(key)} = {_toml_scalar(value)}")

    for table_name, table in tables.items():
        if not table:
            continue
        lines.append("")
        lines.append(f"[{_toml_key(table_name)}]")
        for key, value in table.items():
            if not isinstance(value, dict):
                lines.append(f"{_toml_key(key)} = {_toml_scalar(value)}")
        for key, value in table.items():
            if not isinstance(value, dict):
                continue
            for sub_name, sub_table in value.items():
                if not isinstance(sub_table, dict):
                    # Refuse rather than drop it: an unrelated save must not erase a setting it cannot write.
                    raise TypeError(f"unsupported TOML value in [{table_name}.{key}]: {sub_name!r}")
                if not sub_table:
                    continue
                lines.append("")
                lines.append(f"[{_toml_key(table_name)}.{_toml_key(key)}.{_toml_key(sub_name)}]")
                for sub_key, sub_value in sub_table.items():
                    lines.append(f"{_toml_key(sub_key)} = {_toml_scalar(sub_value)}")

    lines.append("")
    return "\n".join(lines)


def _int(table: dict[str, object], key: str, default: int) -> int:
    value = table.get(key, default)
    # bool is an int subclass in Python -- exclude it so a stray
    # `port = true` in a hand-edited file doesn't silently read as 1.
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return default


def _lock(lock_fd: int, path: Path) -> None:
    """Take the exclusive lock, waiting at most _LOCK_WAIT_SECONDS: a writer that never lets go must not hang the web
    request behind it, so the save fails with an error the page can show."""
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise SmtpConfigStorageError(
                    f"{path} is being updated by another process (the lock was not released in "
                    f"{_LOCK_WAIT_SECONDS:g} seconds); nothing was written"
                ) from None
            time.sleep(0.05)


def _parse_for_write(path: Path, raw: bytes) -> dict[str, object]:
    """Strict parse for the read-modify-write path -- a file that exists but fails to parse must never be silently
    overwritten (see SmtpConfigStorageError). Only a genuinely absent (empty) file starts from {}."""
    if not raw:
        return {}
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SmtpConfigStorageError(
            f"{path} exists but could not be read as TOML -- refusing to overwrite it: {exc}"
        ) from exc


def _read_bytes(path: Path) -> bytes:
    """The file's bytes, or b"" when it is genuinely absent. Anything else that stops it being read is an error: a file
    that cannot be looked at must not be treated as empty and overwritten."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""
    except OSError as exc:
        raise SmtpConfigStorageError(f"{path} could not be read -- refusing to overwrite it: {exc}") from exc


def _read_toml_dict(path: Path) -> dict[str, object]:
    """Lenient read for GET-style consumers (this module's own
    load_smtp_config): a malformed file degrades to "nothing configured"
    rather than an error, matching home_warden_config.load_config's
    existing precedent for this same file.
    """
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as config_file:
            data = tomllib.load(config_file)
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _read_toml_dict_strict(path: Path, consequence: str) -> dict[str, object]:
    # Only a genuinely missing file is "nothing saved". A directory (or any other unreadable path) must
    # raise so ownership checks cannot treat job-owned names as free.
    try:
        with path.open("rb") as config_file:
            data = tomllib.load(config_file)
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SmtpConfigStorageError(f"{path} exists but could not be read as TOML -- {consequence}: {exc}") from exc
    if not isinstance(data, dict):
        raise SmtpConfigStorageError(f"{path} does not contain a TOML table at its top level -- {consequence}")
    return data


def _smtp_config_from(data: dict[str, object]) -> SmtpConfig | None:
    table = data.get(SMTP_TABLE)
    if not isinstance(table, dict):
        return None
    return SmtpConfig(
        from_address=_str(table, "from_address"),
        from_display_name=_str(table, "from_display_name"),
        host=_str(table, "host"),
        mail_domain=_str(table, "mail_domain"),
        password=_str(table, "password"),
        port=_int(table, "port", DEFAULT_PORT),
        username=_str(table, "username"),
    )


def _str(table: dict[str, object], key: str) -> str:
    value = table.get(key, "")
    return value if isinstance(value, str) else ""


def _toml_key(key: str) -> str:
    """A TOML key: bare when it is ASCII letters, digits, `_` or `-` (a bare key may not hold any other letter, so
    `str.isalnum` is not enough); otherwise a basic string."""
    if key and all(char in _BARE_KEY_CHARS for char in key):
        return key
    return _toml_string(key)


def _toml_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        # Host health limits (#445) are fractions such as 1.5; `repr` is TOML's own float form for a finite number.
        if not math.isfinite(value):
            raise TypeError("a TOML float must be finite")
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, list):
        # A list is a one-line array of the same scalars (`admin_users`, dynamic DNS names). Nested tables stay
        # unsupported. Rewriting the file must keep `admin_users`, or saving settings would lock every operator out.
        return "[" + ", ".join(_toml_scalar(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML scalar type: {type(value).__name__}")


def _toml_string(value: str) -> str:
    # Basic TOML string escaping. The escape marker itself must go first,
    # then every other character TOML requires escaping in a basic string:
    # the quote, and every control character (\x00-\x1f, \x7f) -- not just
    # the three whitespace ones (\n \t \r). An unescaped control character
    # (e.g. a pasted vertical tab or ESC in a password) would otherwise
    # write a file tomllib itself can't parse back -- silently "losing"
    # the settings (and fqdn alongside them) on the very next read.
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    out = []
    for char in escaped:
        codepoint = ord(char)
        if char == "\n":
            out.append("\\n")
        elif char == "\t":
            out.append("\\t")
        elif char == "\r":
            out.append("\\r")
        elif codepoint < 0x20 or codepoint == 0x7F:
            out.append(f"\\u{codepoint:04x}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def _update_config(path: Path, change: Callable[[dict[str, object]], bool]) -> None:
    """Read-modify-write of config.toml that cannot undo an edit made while it runs.

    The file also holds `admin_users`, so a write built from a stale read could put back an account an operator has
    just removed. The update therefore takes an exclusive lock (serialising this process's own writers), parses the
    file as it is, applies `change` (which returns False when there is nothing to write), writes the result to a
    temporary file, and replaces the file only if its bytes are still exactly what was read; if an editor got in
    between, it starts again from the new contents. The replace is atomic, so a crash never leaves a truncated config
    behind."""
    # A config.toml that is a symlink (kept in a managed directory, say) is updated where it points: replacing the link
    # itself would detach the file the operator manages, and later edits to it would no longer reach this process.
    path = Path(os.path.realpath(path))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        lock_fd = os.open(f"{path}.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    except OSError as exc:
        raise SmtpConfigStorageError(f"cannot take the lock for {path}: {exc}") from exc
    try:
        _lock(lock_fd, path)
        for _ in range(_UPDATE_ATTEMPTS):
            before = _read_bytes(path)
            data = _parse_for_write(path, before)
            if not change(data):
                return
            try:
                text = _dump_toml(data)
            except TypeError as exc:
                raise SmtpConfigStorageError(
                    f"{path} holds a value this writer can't serialize back to TOML: {exc}"
                ) from exc
            temp = _write_temp(path, text)
            try:
                if _read_bytes(path) == before:
                    try:
                        os.replace(temp, path)
                    except OSError as exc:
                        raise SmtpConfigStorageError(f"failed to write {path}: {exc}") from exc
                    return
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)
        raise SmtpConfigStorageError(f"{path} kept changing while it was being updated; nothing was written")
    finally:
        os.close(lock_fd)


def _write_temp(path: Path, text: str) -> str:
    """The new contents in a private temporary file next to `path` (mkstemp creates it 0600, so the relay password is
    never readable at the umask's default, not even briefly), flushed to disk."""
    try:
        fd, name = tempfile.mkstemp(dir=path.parent, prefix=".config-", suffix=".tmp")
    except OSError as exc:
        raise SmtpConfigStorageError(f"failed to write {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        os.unlink(name)
        raise SmtpConfigStorageError(f"failed to write {path}: {exc}") from exc
    return name
