"""HTTP digest authentication (RFC 7616, and RFC 2617's form) for a remote probe's login (#423).

The probe asks without a credential first, reads the `WWW-Authenticate: Digest` challenge of the 401, and answers it
with a hash of the login: the password itself is never sent. Supported are the algorithms MD5 and SHA-256 with
`qop=auth` (or no `qop`, as RFC 2069 devices answer), and their `-sess` forms with `qop=auth`. A challenge that needs
anything else, such as only `auth-int`, `userhash` or a `-sess` algorithm without `qop`, is not answered.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata

_FOLD = re.compile(r"\r?\n[ \t]+")
_ANY_SCHEME = re.compile(
    r"[\s,]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)(?![!#$%&'*+.^_`|~0-9A-Za-z-]|\s*=)"
)  # another scheme's name, never `name=value`
_ONLY_SEPARATORS = re.compile(r"[\s,]*$")
_DIGEST_PARAMS = frozenset({"realm", "nonce", "opaque", "algorithm", "qop", "domain", "stale", "charset", "userhash"})
_SCHEME = re.compile(r"(?i)digest\s+(?![\s=])")
_PARAM = re.compile(r"""[\s,]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))\s*(?:,|$)""")
_HASHES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}


class DigestError(Exception):
    """A challenge that cannot be answered; the message never holds the login."""


def parse_challenge(header: str | None) -> dict[str, str] | None:
    """The parameters of the first `Digest` challenge in a `WWW-Authenticate` value, or None when there is none."""
    challenges = parse_challenges(header)
    return challenges[0] if challenges else None


def parse_challenges(header: str | None) -> list[dict[str, str]]:
    """The parameters of every `Digest` challenge in a `WWW-Authenticate` value, in the order the device listed them
    (a device may offer several algorithms, strongest first)."""
    found: list[dict[str, str]] = []
    if not header:
        return found
    header = _FOLD.sub(" ", header)  # a folded header line continues the previous one
    start = _digest_start(header, 0)
    while start is not None:
        params: dict[str, str] = {}
        position = start
        while position < len(header):
            matched = _PARAM.match(header, position)
            if matched is None:
                break
            value = matched.group(2) if matched.group(2) is not None else matched.group(3)
            params[matched.group(1).lower()] = re.sub(r"\\(.)", r"\1", value)
            position = matched.end()
        # the scan ends at the end of the header or at the next challenge (of any scheme); anywhere else it stopped
        # inside a malformed parameter and what it gathered is a truncated challenge that must not be answered
        if params and (_ONLY_SEPARATORS.match(header, position) or _starts_scheme(header, position)):
            found.append(params)
        start = _digest_start(header, max(position, start))
    return found


def _starts_scheme(header: str, position: int) -> bool:
    """Whether `header` at `position` (after any separators) begins another scheme's challenge (`Basic realm="x"`,
    `Negotiate`) and not a malformed or unknown parameter of the Digest challenge being read (`qop auth`,
    `qop=auth junk`)."""
    matched = _ANY_SCHEME.match(header, position)
    return matched is not None and matched.group(1).lower() not in _DIGEST_PARAMS


def answer_any(
    user: str, password: str, method: str, target: str, challenges: list[dict[str, str]], cnonce: str | None = None
) -> str:
    """The answer to the first challenge in `challenges` that this module can answer; when none can be, the error of
    the first (what the device preferred)."""
    first: DigestError | None = None
    for challenge in challenges:
        try:
            return answer(user, password, method, target, challenge, cnonce)
        except DigestError as exc:
            first = first or exc
    raise first or DigestError("sent no digest challenge")


def _digest_start(header: str, offset: int) -> int | None:
    """Where the parameters of the `Digest` scheme begin: the word `digest` where a challenge starts, outside any
    quoted string and not as the name or the unquoted value of a parameter of another scheme."""
    in_quote = False
    escaped = False
    boundary = True
    expect_value = False
    index = offset
    while index < len(header):
        char = header[index]
        if in_quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quote = False
            index += 1
            continue
        if char == '"':
            in_quote = True
            boundary = False
            expect_value = False
        elif char == "=":
            expect_value = True
            boundary = False
        elif char == ",":
            boundary = True
            expect_value = False
        elif char in " \t":
            pass
        elif expect_value:
            while index < len(header) and header[index] not in ', \t"':
                index += 1
            expect_value = False
            boundary = False
            continue
        else:
            if boundary or index == offset or header[index - 1] in " \t":
                match = _SCHEME.match(header, index)
                if match and boundary:
                    return match.end()
            boundary = False
        index += 1
    return None


def answer(
    user: str, password: str, method: str, target: str, challenge: dict[str, str], cnonce: str | None = None
) -> str:
    """The `Authorization` value that answers `challenge` for the request `method` `target`."""
    algorithm = challenge.get("algorithm", "MD5")
    base, separator, tail = algorithm.upper().partition("-SESS")
    session = bool(separator)
    digest = _HASHES.get(base)
    if digest is None or tail:
        raise DigestError(f"asks for the digest algorithm {algorithm[:20]}, which is not supported")
    if not user.isascii():
        raise DigestError("cannot be answered: the user name is not plain ASCII, which a header cannot carry")
    realm, nonce = challenge.get("realm"), challenge.get("nonce")
    if realm is None or not nonce:
        raise DigestError("sent a digest challenge without a realm and a nonce")
    if "userhash" in challenge and challenge["userhash"].lower() == "true":
        raise DigestError("asks for a hashed user name, which is not supported")
    qops = [part.strip().lower() for part in challenge.get("qop", "").split(",") if part.strip()]
    if qops and "auth" not in qops:
        raise DigestError("offers only a quality of protection other than auth, which is not supported")
    if session and not qops:
        raise DigestError("asks for a session algorithm without a quality of protection, which is not supported")

    if challenge.get("charset", "").upper() == "UTF-8":
        user, password = unicodedata.normalize("NFC", user), unicodedata.normalize("NFC", password)

    def h(*pieces: bytes) -> str:
        return digest(b":".join(pieces)).hexdigest()

    user_b, password_b = user.encode("utf-8"), password.encode("utf-8")
    realm_b, nonce_b = _wire(realm), _wire(nonce)

    nonce_count = "00000001"
    client_nonce = cnonce or secrets.token_hex(8)
    ha1 = h(user_b, realm_b, password_b)
    if session:
        ha1 = h(ha1.encode(), nonce_b, client_nonce.encode())
    ha2 = h(method.encode(), _wire(target))
    if qops:
        response = h(ha1.encode(), nonce_b, nonce_count.encode(), client_nonce.encode(), b"auth", ha2.encode())
    else:
        response = h(ha1.encode(), nonce_b, ha2.encode())
    fields = [
        f'username="{_quote(user)}"',
        f'realm="{_quote(realm)}"',
        f'nonce="{_quote(nonce)}"',
        f'uri="{_quote(target)}"',
        f"algorithm={algorithm}",
        f'response="{response}"',
    ]
    if "opaque" in challenge:
        fields.append(f'opaque="{_quote(challenge["opaque"])}"')
    if qops:
        fields.extend(["qop=auth", f"nc={nonce_count}", f'cnonce="{client_nonce}"'])
    return "Digest " + ", ".join(fields)


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _wire(value: str) -> bytes:
    """The bytes the device sent for a value `http.client` decoded as ISO-8859-1, so they are hashed as the device
    hashes them; a value that is not Latin-1 (it did not come from a header) is UTF-8."""
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        return value.encode("utf-8")
