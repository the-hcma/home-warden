"""Validate a home-warden service catalog's promises against live infrastructure.

Five independent, read-only dimensions per catalog service (see
the-hcma/home-warden#57, #110, #160):

  1. cert       -- does a Let's Encrypt cert exist for server_name, cover it
                   in its SANs, and have enough runway left?
  2. dns        -- does Cloudflare actually have an A/AAAA/CNAME record for
                   server_name (the public name)?
  3. local_dns  -- for proxy services, does the local PowerDNS zone (#108)
                   have an A/AAAA record for upstream.host (the private/
                   local name nginx's own proxy_pass depends on)?
  4. upstream   -- for proxy services, is upstream.host:port accepting
                   connections and responding to an HTTP request? With an
                   optional `health` block ({"path", "expect"}), does the
                   backend also answer that path with an acceptable status
                   (#380)?
  5. client_cert -- for mTLS-gated vhosts, are the client CA bundle and
                   CRL nginx loads present, signed by each other, and not
                   about to expire?

Pure, read-only check functions -- this module never mutates certs, DNS, or
any live state. Auto-healing on failure is deliberately out of scope; see
#57 for the open design questions (confirm-first vs. autonomous, flap
protection, credential scope, alerting) that need resolving before that's
built. Consumed by app.catalog_health_cli (one-shot/timer use),
app.api.catalog_health_routes (on-demand HTTP, for the future web UI), and
app.catalog_register (#110's registration orchestration, which reuses
check_local_dns and check_upstream as fail-fast preconditions).

`coverage` (#335) is not a per-service dimension. When a caller passes
`nginx_conf`, `run_all` appends `app.catalog_coverage.check_coverage`: every
name the served nginx config fronts must already be in this catalog.

`runtime` (#342) is a per-service dimension. It reads `managed_by` and asks
whether the declared unit is active on this host. It does not start one.
`catalog-heal --apply-runtime` is the only start (#343).
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from configobj import ConfigObj, ConfigObjError, Section
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from app.cert_inventory import san_covers
from app.home_warden_config import catalog_with_web_ui_service, config_path, load_config
from app.timefmt import format_timestamp, to_utc_iso

CF_API_BASE = "https://api.cloudflare.com/client/v4"

_PEM_CRL_RE = re.compile(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", re.DOTALL)


@dataclass
class CheckResult:
    service: str
    dimension: str  # "cert" | "client_cert" | "coverage" | "dns" | "local_dns" | "runtime" | "upstream"
    status: str  # "ok" | "fail" | "skip"
    detail: str
    # The certificate's expiry as UTC ISO-8601 (cert dimension), so a consumer
    # formats it itself instead of parsing it back out of `detail` (#290).
    not_after: str | None = None


@dataclass
class SyncResult:
    service: str
    # "created" | "updated" | "noop" | "would-create" | "would-update" | "failed" | "skip"
    # | "manual" (a restore left something for a human, #190)
    status: str
    detail: str
    # True once Cloudflare accepted a write in this call, including a write whose read-back later failed.
    wrote: bool = False


def load_catalog(path: Path) -> dict:
    """Raises FileNotFoundError / ValueError on a missing/invalid catalog --
    plain exceptions (not SystemExit) since this is shared by the long-lived
    FastAPI route as well as the one-shot CLI; each entry point decides how
    to present the failure.

    Validates shape -- not just JSON syntax -- at both the top level
    (object with a list "services") and per-entry (each entry an object;
    its "upstream", if present, an object): a typo'd/renamed key
    (`{"service": [...]}`), a non-object top level, or a flattened
    `"upstream": "http://backend:8000"` (exactly what a renderer-less,
    hand-edited catalog invites) would otherwise either silently validate
    zero services and report healthy, or crash `run_all`/`check_upstream`
    with an unhandled AttributeError mid-report instead of failing loudly
    at this one boundary.
    """
    if not path.is_file():
        raise FileNotFoundError(f"missing catalog file {path}")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid JSON in {path}: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level JSON must be an object, got {type(data).__name__}")
    services = data.get("services")
    if not isinstance(services, list):
        raise ValueError(f"{path}: missing or non-list top-level 'services' key")
    seen_names: set[str] = set()
    for i, entry in enumerate(services):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: services[{i}] must be an object, got {type(entry).__name__}")
        service_name = entry.get("name")
        if isinstance(service_name, str):
            if service_name in seen_names:
                raise ValueError(f"{path}: services[{i}].name {service_name!r} is used by an earlier service")
            seen_names.add(service_name)
        if "report_vhost" in entry:
            raise ValueError(f"{path}: services[{i}] must not set report_vhost")
        upstream = entry.get("upstream")
        if upstream is not None and not isinstance(upstream, dict):
            raise ValueError(f"{path}: services[{i}].upstream must be an object, got {type(upstream).__name__}")
    _validate_streams(
        path, data.get("streams"), {name for entry in services if isinstance(name := entry.get("name"), str)}
    )
    return data


def _validate_streams(path: Path, streams: object, service_names: set[str]) -> None:
    """`streams[]` is probed too (#289), so a malformed entry must fail here, loudly, rather than escape
    `run_all` as an AttributeError/TypeError mid-report."""
    if streams is None:
        return
    if not isinstance(streams, list):
        raise ValueError(f"{path}: 'streams' must be a list, got {type(streams).__name__}")
    seen: set[str] = set()
    listen_ports: set[int] = set()
    for i, entry in enumerate(streams):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: streams[{i}] must be an object, got {type(entry).__name__}")
        stream_name = entry.get("name")
        if not isinstance(stream_name, str) or not stream_name.strip():
            raise ValueError(f"{path}: streams[{i}].name must be a non-empty string, got {stream_name!r}")
        if stream_name in seen:
            raise ValueError(f"{path}: streams[{i}].name {stream_name!r} is used by an earlier stream")
        seen.add(stream_name)
        listen_port = entry.get("listen_port")
        if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 1 <= listen_port <= 65535:
            raise ValueError(
                f"{path}: streams[{i}].listen_port must be an integer from 1 to 65535, got {listen_port!r}"
            )
        if listen_port in listen_ports:
            raise ValueError(f"{path}: streams[{i}].listen_port {listen_port} is already used by an earlier stream")
        listen_ports.add(listen_port)
        if f"stream:{stream_name}" in service_names:
            # run_all reports a stream as `stream:<name>`; a service of that name would share its checks and
            # its catalog-heal alert state.
            raise ValueError(f"{path}: streams[{i}] would be reported as {stream_name!r} under a service's name")
        upstream = entry.get("upstream")
        if upstream is None:
            continue
        if not isinstance(upstream, dict):
            raise ValueError(f"{path}: streams[{i}].upstream must be an object, got {type(upstream).__name__}")
        host, port = upstream.get("host"), upstream.get("port")
        if host is not None and not isinstance(host, str):
            raise ValueError(f"{path}: streams[{i}].upstream.host must be a string, got {type(host).__name__}")
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536):
            raise ValueError(f"{path}: streams[{i}].upstream.port must be an integer from 1 to 65535, got {port!r}")


def load_served_catalog(path: Path, config_file: Path | None = None) -> dict:
    """The catalog nginx actually serves: `load_catalog` plus the home-warden
    web UI's own vhost when `fqdn` is set in config.toml (#289).

    Every health surface (the API route, `catalog-health-check`,
    `catalog-heal`) loads through here so home-warden itself is checked like
    any other service, and the three cannot drift apart. Raises like
    `load_catalog`, plus ValueError when the catalog already claims the web
    UI's reserved name or server_name -- the same failure rendering gives.
    """
    return catalog_with_web_ui_service(load_catalog(path), load_config(config_path(config_file)))


# RFC 6750 b64token: what an Authorization: Bearer value may contain.
_BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")

_CLOUDFLARE_PLACEHOLDER_PREFIX = "REPLACE_WITH_"


class _UnreadableValue:
    """A credential whose value reference ConfigObj could not resolve. It counts as present (so a token next to it
    makes the file mixed) and is an error only when it is one of the credentials used for authentication."""

    def __bool__(self) -> bool:
        return True


def _classify_cloudflare_credentials(path: Path) -> tuple[str, dict[str, str]] | None:
    """Read the file once and name its form: "token", "global_key", or "mixed" (a token next to the email or the global
    key). None only when the path doesn't exist. Raises ValueError when it exists but is not a regular file, is not a
    file certbot-dns-cloudflare can read, holds no usable credentials, or still has the example placeholder in the
    credentials it would use for authentication (an unused legacy field may keep it, and may hold any value: it only
    makes the file "mixed"). Only the credentials in use must be one string.
    """
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError(f"{path} exists but is not a regular file")
    values = _cloudflare_credential_values(path)
    has_token = bool(values.get("dns_cloudflare_api_token"))
    has_key = bool(values.get("dns_cloudflare_email") and values.get("dns_cloudflare_api_key"))
    if has_token and (values.get("dns_cloudflare_email") or values.get("dns_cloudflare_api_key")):
        kind = "mixed"
    elif has_token:
        kind = "token"
    elif has_key:
        kind = "global_key"
    else:
        raise ValueError(
            f"{path} exists but has no usable Cloudflare credentials "
            "(expected dns_cloudflare_api_token, or dns_cloudflare_email + dns_cloudflare_api_key)"
        )
    used = ("dns_cloudflare_api_token",) if kind != "global_key" else ("dns_cloudflare_email", "dns_cloudflare_api_key")
    checked: dict[str, str] = {}
    for key in used:
        value = values[key]
        if isinstance(value, _UnreadableValue):
            raise ValueError(f"{path} has a value reference in {key} that certbot-dns-cloudflare cannot resolve")
        if isinstance(value, Section):
            raise ValueError(f"{path} makes {key} a section; certbot-dns-cloudflare reads it as a top-level value")
        if not isinstance(value, str):
            raise ValueError(f"{path} sets {key} to more than one value")
        checked[key] = value
        if not value.isprintable():
            # A wrapped (triple-quoted) value would otherwise pass here and then make the HTTP client reject the header
            # with an error that quotes the credential.
            raise ValueError(f"{path} has line breaks or control characters in {key}")
        if not value.strip():
            raise ValueError(f"{path} has a blank {key}")
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            # An HTTP header carries Latin-1 only; anything else would fail every request before it is sent.
            raise ValueError(f"{path} has characters in {key} that an HTTP header cannot carry") from None
        if value.strip().startswith(_CLOUDFLARE_PLACEHOLDER_PREFIX):
            raise ValueError(f"{path} still has the example placeholder for {key}; replace it with the real value")
        if key == "dns_cloudflare_api_token" and not _BEARER_TOKEN.fullmatch(value):
            # Not echoed or rewritten: a token with a space or another character outside the Bearer syntax cannot
            # authenticate, so say so by field name.
            raise ValueError(f"{path} has a {key} that is not valid Bearer token syntax")
    return kind, checked


def _cloudflare_credential_values(path: Path) -> dict[str, object]:
    """Read the three credential keys from the file with ConfigObj, the parser certbot-dns-cloudflare itself uses, so
    quoting, inline comments, quoted keys and repeated keys all mean here what they mean to certbot, and so does a
    UTF-8 byte-order mark: honored at the start of the file only, not at the start of any later line. Only the three
    top-level keys are looked at, as certbot does: an unrelated section or list elsewhere in the file is none of our
    business. Whatever certbot would refuse (a malformed line, a repeated key) is a ValueError that names the path and
    the line number, never a credential value. The values come back as ConfigObj parsed them (a string, a list or a
    section), and one whose value reference cannot be resolved comes back as an `_UnreadableValue`; only the ones used
    for authentication are required to be one readable string (see `_classify_cloudflare_credentials`). A file that is
    not UTF-8 (UTF-16 included, which ConfigObj does not read either) is rejected the same way.
    """
    keys = ("dns_cloudflare_api_token", "dns_cloudflare_email", "dns_cloudflare_api_key")
    try:
        parsed = ConfigObj(str(path), encoding="utf-8", file_error=True, raise_errors=True)
    except ConfigObjError as exc:
        where = f" at line {exc.line_number}" if exc.line_number else ""
        raise ValueError(
            f"{path} is not a flat `key = value` file that certbot-dns-cloudflare can read "
            f"({type(exc).__name__}{where})"
        ) from None
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not valid UTF-8") from None
    found: dict[str, object] = {}
    for key in keys:
        try:
            value = parsed.get(key)
        except (ConfigObjError, TypeError, AttributeError):
            # A value reference that cannot be resolved (it points at nothing, at a list, or at nothing while a plain
            # DEFAULT exists). The message would quote the reference, so it is replaced by a marker: a field that
            # cannot be read still counts as present, and only fails the file when it is used for authentication.
            found[key] = _UnreadableValue()
            continue
        if value is not None:
            found[key] = value
    return found


def cloudflare_credential_kind(path: Path) -> str | None:
    """Which form of credentials the file holds: "token" (a scoped API token), "global_key" (the account email plus
    the global API key, which can do anything on the whole Cloudflare account) or "mixed" (a token next to the email
    or the key: this module's API calls use the token, but certbot-dns-cloudflare refuses such a file). None when the
    file doesn't exist. Raises ValueError like `parse_cloudflare_credentials` when it exists but holds neither form.
    """
    classified = _classify_cloudflare_credentials(path)
    return None if classified is None else classified[0]


def parse_cloudflare_credentials(path: Path) -> dict[str, str] | None:
    """Parse certbot-dns-cloudflare's flat `key = value` credentials file
    (conf/cloudflare.ini.example) into Cloudflare API auth headers.

    A scoped API token is used over the global key when both are present (certbot-dns-cloudflare itself refuses
    that mix; `cutover-preflight` fails it).

    Returns None only when the file doesn't exist at all -- that's a
    legitimate "DNS checks not configured" state. Raises ValueError when
    the file exists but yields no usable credentials (missing/typo'd
    keys, an empty token): a config typo should fail loudly, not read as
    "not configured" and quietly skip the whole DNS dimension as healthy.
    """
    classified = _classify_cloudflare_credentials(path)
    if classified is None:
        return None
    kind, values = classified
    if kind in ("token", "mixed"):
        return {"Authorization": f"Bearer {values['dns_cloudflare_api_token']}", "Content-Type": "application/json"}
    return {
        "X-Auth-Email": values["dns_cloudflare_email"],
        "X-Auth-Key": values["dns_cloudflare_api_key"],
        "Content-Type": "application/json",
    }


_ANSWER_DELAY_MAX_S = 30.0
_ANSWER_TRIES_MAX = 20


def _answer_delay() -> float:
    """Seconds between authoritative-answer checks after a write (DNS_SYNC_ANSWER_DELAY_S, default 2, at most 30;
    anything that is not a finite number falls back to the default)."""
    try:
        value = float(os.environ.get("DNS_SYNC_ANSWER_DELAY_S", "2"))
    except ValueError:
        return 2.0
    if not math.isfinite(value):
        return 2.0
    return min(max(0.0, value), _ANSWER_DELAY_MAX_S)


def _answer_tries() -> int:
    """How many times the authoritative answer is checked after a write (DNS_SYNC_ANSWER_TRIES, default 5, from 1 to
    20; anything that is not an integer falls back to the default)."""
    try:
        value = int(os.environ.get("DNS_SYNC_ANSWER_TRIES", "5"))
    except ValueError:
        return 5
    return min(max(1, value), _ANSWER_TRIES_MAX)


def _cf_request(
    url: str,
    headers: dict[str, str],
    timeout: float,
    max_retries: int,
    *,
    method: str = "GET",
    data: dict | None = None,
) -> dict:
    """Call a Cloudflare API URL with bounded, jittered-backoff retries.
    Only retries transient failures (network errors, 5xx) -- never a 4xx.
    `max_retries` is clamped to at least 1 attempt -- "don't retry" (0)
    still means try once, not "crash with an assertion error and get
    reported as a false DNS failure."

    GET/PUT/PATCH/DELETE are idempotent -- safe to retry here directly.
    POST (record creation) is NOT idempotent on Cloudflare's side (no
    dedupe key; a duplicate POST can create a second record) -- callers
    creating a record must pass max_retries=1 here. See sync_dns_record's
    docstring for why re-invoking the *outer* function, rather than
    retrying the POST itself, is the safe retry path (per
    .agents/rules/remote-timeouts-retries.md's "do not retry
    non-idempotent writes unless the API contract is safe" rule).
    """
    body = json.dumps(data).encode("utf-8") if data is not None else None
    last_err: Exception | None = None
    for attempt in range(max(1, max_retries)):
        if attempt:
            time.sleep(min(2**attempt, 8) + random.uniform(0, 0.5))
        req = urllib.request.Request(url, headers=headers, method=method, data=body)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code < 500:
                raise
            last_err = e
        except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
            last_err = e
    assert last_err is not None
    raise last_err


def _crl_signed_by(crl: x509.CertificateRevocationList, ca: x509.Certificate) -> bool:
    key = ca.public_key()
    if not isinstance(
        key,
        (dsa.DSAPublicKey, ec.EllipticCurvePublicKey, ed448.Ed448PublicKey, ed25519.Ed25519PublicKey, rsa.RSAPublicKey),
    ):
        return False
    try:
        return crl.is_signature_valid(key)
    except (TypeError, ValueError):
        return False


def _host_resolves(host: str, timeout: float) -> bool | None:
    """Can this host's own resolver (NSS, i.e. what nginx's proxy_pass and
    check_upstream use) resolve `host`? Asked via `getent ahosts` rather
    than socket.getaddrinfo, which takes no timeout.

    A lookup that outlasts `timeout` counts as False: a resolver that hangs
    that long fails nginx too. Returns None only when the lookup can't run
    at all (no `getent`, or an unexpected exit) -- callers treat that as
    "couldn't verify", like _resolve_via_authoritative_ns's None.
    """
    try:
        proc = subprocess.run(
            ["getent", "ahosts", host],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return False
    if proc.returncode == 0:
        return True
    if proc.returncode == 2:
        return False
    return None


def _load_client_pki_file(path: Path, loader):
    """(objects, None) or ([], error detail). A relative path is refused:
    nginx resolves it against its own prefix, which this check can't know.

    This runs as the operator, but nginx runs as its own account and sees
    the file through a sandbox bind of its directory (scripts/setup-service),
    so the file must be readable, and that directory traversable, by other.
    """
    if not path.is_absolute():
        return [], f"{path} is not an absolute path"
    if not path.is_file():
        return [], f"missing: {path}"
    for target, needed, example in ((path, stat.S_IROTH, "0644"), (path.parent, stat.S_IROTH | stat.S_IXOTH, "0755")):
        mode = target.stat().st_mode
        if mode & needed != needed:
            return [], f"{target} isn't readable by nginx (mode {stat.S_IMODE(mode):04o}, needs {example})"
    try:
        objects = loader(path.read_bytes())
    except (ValueError, OSError) as e:
        return [], f"failed to parse {path}: {e}"
    if not objects:
        return [], f"no PEM objects in {path}"
    return objects, None


def _load_pem_crls(data: bytes) -> list[x509.CertificateRevocationList]:
    return [x509.load_pem_x509_crl(block) for block in _PEM_CRL_RE.findall(data)]


class DigUnavailable:
    """Sentinel: dig is not runnable here (missing or not executable). Distinct from None (dig ran but the query
    timed out or failed). Soft-skip callers treat both via `_unverified`; dynamic DNS's verify_noop keeps a timeout
    failed until an authoritative answer matches."""

    __slots__ = ()


DIG_UNAVAILABLE = DigUnavailable()


def _resolve_via_authoritative_ns(
    domain: str,
    record_type: str,
    nameserver: str,
    timeout: float,
    *,
    port: int | None = None,
    tcp: bool = False,
    tries: int | None = None,
) -> list[str] | None | DigUnavailable:
    """Query `nameserver` directly for `domain`'s `record_type` records via
    `dig`, bypassing any resolver cache -- a zone's own authoritative
    nameservers skip a public resolver's TTL caching, but they can still
    serve the old record for a moment after a write was accepted (see
    `wait_for_authoritative_answer`, which asks again).

    `tries` sets dig's `+tries`, and `+time` to the whole seconds of `timeout` (at least 1), so one query is one
    attempt. dig's own timer is about equal to the subprocess limit (a whole-number timeout makes them the same, and
    dig's starts later), so either may end a slow query first; both give None. Omitted, dig keeps its own defaults
    (3 tries) and only the subprocess timeout bounds the call.

    `tcp` asks over TCP (dig `+tcp`) instead of UDP.

    `port` targets a non-standard port (e.g. the local PowerDNS
    authoritative server's loopback:853, per #108) -- omitted (the
    default) for a real public nameserver, always on port 53.

    Returns the list of answer values; `DIG_UNAVAILABLE` when dig itself isn't runnable; None when dig ran but the
    query timed out or failed (nothing listening, non-zero exit). An empty list means dig asked and got no answer
    (NXDOMAIN). Soft-skip callers use `_unverified`; dynamic DNS's verify_noop treats None as still failing.
    """
    cmd = ["dig", "+short"]
    if tcp:
        cmd.append("+tcp")
    if tries is not None:
        cmd += [f"+tries={tries}", f"+time={max(1, math.floor(timeout))}"]
    if port is not None:
        cmd += ["-p", str(port)]
    cmd += [f"@{nameserver}", domain, record_type]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return DIG_UNAVAILABLE
    except PermissionError:
        # dig present but not executable: same environment limitation as a missing binary.
        return DIG_UNAVAILABLE
    except (OSError, subprocess.TimeoutExpired):
        # Other OSError (e.g. EMFILE) and a timed-out query: dig was runnable, the ask failed.
        return None
    if proc.returncode != 0:
        return None
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _unverified(answers: list[str] | None | DigUnavailable) -> bool:
    """True when dig could not produce an answer to check: dig missing, or a timed-out/failed query."""
    return answers is None or answers is DIG_UNAVAILABLE


def candidate_zone_names(domain: str):
    """Yield progressively longer suffixes of domain, apex-first.

    A lightweight stand-in for a real public-suffix-list lookup: tries the
    shortest plausible zone (last two labels) first, then widens. Good
    enough for ordinary two-label zones; a domain whose real zone is a
    longer suffix (e.g. a multi-label ccTLD) still resolves correctly, just
    after a couple of extra, cheap 4xx lookups.
    """
    labels = domain.split(".")
    for i in range(len(labels) - 1, 0, -1):
        yield ".".join(labels[i - 1 :])


def check_cert(name: str, service: dict, certs_live_dir: Path, alert_days: int) -> CheckResult:
    """Uses the `cryptography` package directly rather than shelling out to
    `openssl x509` -- structured field access (not_valid_after_utc, the
    SubjectAlternativeName extension's typed DNSName list) instead of
    parsing the CLI's human-readable text output, which is exactly the
    class of bug that text-parsing produced here before (a SAN entry
    sharing a line with a non-DNS general name got dropped). Matches the
    precedent already set by the-hcma/my-tracks' app/pki.py.
    """
    domain = service.get("server_name")
    if not domain:
        return CheckResult(name, "cert", "skip", "no server_name on this catalog entry")

    cert_path = certs_live_dir / domain / "fullchain.pem"
    if not cert_path.is_file():
        return CheckResult(name, "cert", "fail", f"missing: {cert_path}")

    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (ValueError, OSError) as e:
        return CheckResult(name, "cert", "fail", f"failed to parse {cert_path}: {e}")

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []

    if not any(san_covers(san, domain) for san in sans):
        return CheckResult(
            name,
            "cert",
            "fail",
            f"{domain} not covered by cert SANs ({', '.join(sans) or 'none found'})",
        )

    not_after = cert.not_valid_after_utc
    seconds_left = (not_after - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    if seconds_left < alert_days * 86400:
        return CheckResult(
            name,
            "cert",
            "fail",
            f"expires within {alert_days}d, notAfter={format_timestamp(not_after)}",
            not_after=to_utc_iso(not_after),
        )
    return CheckResult(
        name,
        "cert",
        "ok",
        f"notAfter={format_timestamp(not_after)}; SANs cover {domain}",
        not_after=to_utc_iso(not_after),
    )


def check_client_cert(name: str, service: dict, *, ca_alert_days: int, crl_alert_days: int) -> CheckResult:
    """The mTLS material a gated vhost's nginx loads (#160): every CA in
    `ca_bundle` and every CRL in `crl`, since a CA rotation's transition
    files hold two of each. nginx rejects every client once a CRL expires,
    and rejects a client whose CA has no CRL in `ssl_crl` at all, so both
    count as failures, not just an expiring CA. An entry with no `crl` at
    all fails too: nginx then accepts a revoked certificate.
    """
    client_cert = service.get("client_cert") or {}
    if client_cert.get("mode", "off") == "off":
        return CheckResult(name, "client_cert", "skip", "no client_cert on this catalog entry")

    now = datetime.datetime.now(datetime.timezone.utc)
    problems: list[str] = []

    ca_path = client_cert.get("ca_bundle")
    if not ca_path:
        return CheckResult(name, "client_cert", "fail", "client_cert.ca_bundle is not set")
    cas, error = _load_client_pki_file(Path(ca_path), x509.load_pem_x509_certificates)
    if error:
        return CheckResult(name, "client_cert", "fail", error)
    for ca in cas:
        subject = ca.subject.rfc4514_string()
        not_after = ca.not_valid_after_utc
        if not_after <= now:
            problems.append(f"CA {subject} expired, notAfter={format_timestamp(not_after)}")
        elif not_after - now < datetime.timedelta(days=ca_alert_days):
            problems.append(f"CA {subject} expires within {ca_alert_days}d, notAfter={format_timestamp(not_after)}")

    crl_path = client_cert.get("crl")
    if not crl_path:
        return CheckResult(
            name, "client_cert", "fail", "client_cert.crl is not set, so nginx accepts revoked certificates"
        )
    crls, error = _load_client_pki_file(Path(crl_path), _load_pem_crls)
    if error:
        return CheckResult(name, "client_cert", "fail", error)
    for ca in cas:
        # By signature, not just issuer name: a rotated CA may reuse the old one's DN.
        if not any(crl.issuer == ca.subject and _crl_signed_by(crl, ca) for crl in crls):
            problems.append(f"no CRL for CA {ca.subject.rfc4514_string()} (nginx rejects its clients)")
    for crl in crls:
        issuer = crl.issuer.rfc4514_string()
        signers = [ca for ca in cas if ca.subject == crl.issuer]
        if not any(_crl_signed_by(crl, ca) for ca in signers):
            problems.append(f"CRL from {issuer} isn't signed by a CA in {ca_path}")
        next_update = crl.next_update_utc
        if next_update is None:
            problems.append(f"CRL from {issuer} has no nextUpdate")
        elif next_update <= now:
            problems.append(f"CRL from {issuer} expired, nextUpdate={format_timestamp(next_update)}")
        elif next_update - now < datetime.timedelta(days=crl_alert_days):
            problems.append(
                f"CRL from {issuer} expires within {crl_alert_days}d, nextUpdate={format_timestamp(next_update)}"
            )

    if problems:
        return CheckResult(name, "client_cert", "fail", "; ".join(problems))
    return CheckResult(name, "client_cert", "ok", f"{len(cas)} CA(s), {len(crls)} CRL(s) valid")


def check_dns(
    name: str,
    service: dict,
    cf_headers: dict[str, str] | None,
    timeout: float,
    max_retries: int,
) -> CheckResult:
    domain = service.get("server_name")
    if not domain:
        return CheckResult(name, "dns", "skip", "no server_name on this catalog entry")
    if cf_headers is None:
        return CheckResult(name, "dns", "skip", "no Cloudflare credentials configured")

    # Try every candidate zone (apex-first), not just the first one that
    # exists: an account can hold both a parent zone and a more specific
    # nested zone, and the record actually lives in whichever one the
    # domain was delegated into. Stopping at the first match that *exists*
    # (rather than the first that *has the record*) reports a healthy
    # domain as failing when its zone isn't the least-specific one found.
    any_zone_found = False
    try:
        for candidate in candidate_zone_names(domain):
            zone_url = f"{CF_API_BASE}/zones?name={urllib.parse.quote(candidate)}"
            zone_data = _cf_request(zone_url, cf_headers, timeout, max_retries)
            zone_results = zone_data.get("result") or []
            if not zone_results:
                continue
            any_zone_found = True
            zone_id = zone_results[0]["id"]

            rec_url = f"{CF_API_BASE}/zones/{zone_id}/dns_records?name={urllib.parse.quote(domain)}"
            rec_data = _cf_request(rec_url, cf_headers, timeout, max_retries)
            records = rec_data.get("result") or []
            relevant = [r for r in records if r.get("type") in ("A", "AAAA", "CNAME")]
            if relevant:
                summary = ", ".join(f"{r['type']}={r.get('content')}" for r in relevant)
                return CheckResult(name, "dns", "ok", f"zone={candidate} {summary}")
    except Exception as e:  # keep one Cloudflare hiccup from crashing the whole report
        return CheckResult(name, "dns", "fail", f"Cloudflare lookup error: {e}")

    if not any_zone_found:
        return CheckResult(name, "dns", "fail", f"no Cloudflare zone found for {domain}")
    return CheckResult(name, "dns", "fail", f"no A/AAAA/CNAME record for {domain} in any matching Cloudflare zone")


def check_local_dns(name: str, service: dict, *, local_dns_port: int, timeout: float) -> CheckResult:
    """Does the local PowerDNS authoritative server (#108) resolve
    upstream.host -- the private/local name nginx's own proxy_pass
    depends on, distinct from server_name's public DNS (check_dns above).

    upstream.host is not required to live in the local PowerDNS zone at
    all -- a backend resolved by the host's real resolver (a public name,
    or any zone this server doesn't serve) is valid per the catalog
    schema. So this walks candidate zone apexes (apex-first, like
    candidate_zone_names elsewhere in this module) querying each for its
    own SOA: only once the local server proves *authoritative* for some
    matching zone does an empty A/AAAA answer count as a real miss --
    otherwise "not our zone" is reported as skip, not fail.

    A record the authoritative server has still fails when this host's own
    resolver can't resolve the name (#139): nginx's proxy_pass goes through
    that resolver, not PowerDNS.

    Read-only like the other dimensions: a missing record (in a zone this
    server *is* authoritative for) is reported as a failure to fix by
    hand (add it to the configuration repository's dns/zones.yml and reload), never
    something this module creates -- whatever stands up the backend owns
    registering its own local name, not catalog registration (see #110).
    """
    if service.get("kind") != "proxy":
        return CheckResult(name, "local_dns", "skip", f"kind={service.get('kind')!r}, no upstream to check")

    upstream = service.get("upstream") or {}
    host = upstream.get("host")
    if not host:
        return CheckResult(name, "local_dns", "fail", "upstream.host missing from catalog entry")

    try:
        ipaddress.ip_address(host)
        return CheckResult(name, "local_dns", "skip", f"upstream.host {host!r} is a literal IP, no DNS needed")
    except ValueError:
        pass

    zone_found = False
    for candidate in candidate_zone_names(host):
        soa = _resolve_via_authoritative_ns(candidate, "SOA", "127.0.0.1", timeout, port=local_dns_port)
        if _unverified(soa):
            return CheckResult(name, "local_dns", "skip", "no local PowerDNS reachable on this host to verify against")
        if soa:
            zone_found = True
            break
    if not zone_found:
        return CheckResult(name, "local_dns", "skip", f"{host} is not served by the local PowerDNS zone")

    a_answers = _resolve_via_authoritative_ns(host, "A", "127.0.0.1", timeout, port=local_dns_port)
    if _unverified(a_answers):
        return CheckResult(name, "local_dns", "skip", "no local PowerDNS reachable on this host to verify against")
    aaaa_answers = _resolve_via_authoritative_ns(host, "AAAA", "127.0.0.1", timeout, port=local_dns_port)
    if _unverified(aaaa_answers):
        return CheckResult(name, "local_dns", "skip", "no local PowerDNS reachable on this host to verify against")
    assert isinstance(a_answers, list) and isinstance(aaaa_answers, list)
    answers = a_answers + aaaa_answers
    if not answers:
        return CheckResult(
            name,
            "local_dns",
            "fail",
            f"no local A/AAAA record for {host} -- add one to the configuration repository's dns/zones.yml "
            "and reload first",
        )
    # The authoritative server having the record is not enough: nginx resolves
    # upstream.host through this host's own resolver, which may never ask the
    # local recursor (#139).
    host_resolves = _host_resolves(host, timeout)
    if host_resolves is None:
        return CheckResult(
            name,
            "local_dns",
            "skip",
            f"local PowerDNS has {host} (A/AAAA={', '.join(answers)}), but this host's own resolution of it "
            "could not be checked (getent unavailable)",
        )
    if not host_resolves:
        return CheckResult(
            name,
            "local_dns",
            "fail",
            f"local PowerDNS has {host} (A/AAAA={', '.join(answers)}) but this host cannot resolve it -- "
            "route the local zones to the recursor (docs/dns-tinydns-migration.md, Host resolver)",
        )
    return CheckResult(name, "local_dns", "ok", f"A/AAAA={', '.join(answers)}")


def check_stream_upstream(name: str, stream: dict, timeout: float) -> CheckResult:
    """A `streams[]` entry is raw TCP passthrough, so unlike `check_upstream`
    there is no HTTP request to make: the backend either accepts a
    connection or it does not (#289)."""
    upstream = stream.get("upstream") or {}
    host = upstream.get("host")
    port = upstream.get("port")
    if not host or not port:
        return CheckResult(name, "upstream", "fail", "upstream.host/port missing from catalog entry")
    # The name is resolved here, under `timeout` (socket.create_connection would look it up with no bound), and
    # each address is then connected to directly.
    addresses = _addresses_to_connect(host, timeout)
    if not addresses:
        return CheckResult(name, "upstream", "fail", f"{host} does not resolve within {timeout:g}s")
    error: OSError | None = None
    for address in addresses:
        try:
            with socket.create_connection((address, port), timeout=timeout):
                pass
        except OSError as e:
            error = e
            continue
        return CheckResult(name, "upstream", "ok", f"TCP connect to {host}:{port} succeeded")
    return CheckResult(name, "upstream", "fail", f"TCP connect to {host}:{port} failed: {error}")


# Run in a child process so the lookup can be killed at its timeout (socket.getaddrinfo has none of its own). It
# passes no flags: `getent ahosts` applies AI_ADDRCONFIG, which drops every address family this host does not
# configure -- loopback does not count -- so an IPv6-only upstream would be reported down on an IPv4-only host.
# A link-local IPv6 address keeps its interface outside the address string, so it is appended as `%<scope id>`.
_RESOLVE_SCRIPT = (
    "import socket, sys\n"
    "for family, _, _, _, sockaddr in socket.getaddrinfo(sys.argv[1], None, type=socket.SOCK_STREAM):\n"
    "    scope = sockaddr[3] if family == socket.AF_INET6 and len(sockaddr) > 3 else 0\n"
    "    print(f'{sockaddr[0]}%{scope}' if scope else sockaddr[0])\n"
)


def _addresses_to_connect(host: str, timeout: float) -> list[str]:
    """`host` itself when it is an IP literal; otherwise every address this host's resolver returns for it
    (`socket.getaddrinfo` with no AI_ADDRCONFIG filter, in a child process bounded by `timeout`); [] when it does
    not resolve or the lookup outlasts `timeout`. Every address is kept: a stream is up when any one of them
    accepts a connection."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _RESOLVE_SCRIPT, host],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    addresses: list[str] = []
    for line in proc.stdout.splitlines():
        fields = line.split()
        if fields and fields[0] not in addresses:
            addresses.append(fields[0])
    return addresses


HEALTH_EXPECTATIONS = ("2xx", "non-5xx")


def health_problem(health: object) -> str | None:
    """Why a service's optional `health` block cannot be used, or None when it is absent or valid (#380)."""
    if health is None:
        return None
    if not isinstance(health, dict):
        return f"health must be an object, got {type(health).__name__}"
    path = health.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        return "health.path must be a string starting with '/'"
    expect = health.get("expect", "2xx")
    if expect not in HEALTH_EXPECTATIONS:
        return f"health.expect must be one of {', '.join(HEALTH_EXPECTATIONS)}, got {expect!r}"
    return None


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back as an HTTPError instead of following it, so the status a health path itself returns is the
    one that is judged (a redirect to a login page that answers 200 must not pass `expect: 2xx`, #380)."""

    def http_error_301(self, req, fp, code, msg, headers):
        # Raised before the inherited handler parses `Location`, so a malformed target (`http://[`) cannot turn a
        # 3xx answer into a ValueError and a spurious failure.
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301


def _http_status(
    url: str,
    timeout: float,
    ctx: ssl.SSLContext | None,
    *,
    follow_redirects: bool = True,
    host_header: str | None = None,
) -> int:
    """GET `url` and return the HTTP status, an error status included. Anything else (a refused connection, a
    listener that does not speak HTTP) raises. `host_header` replaces the Host header, as nginx does for a
    service with `forward_host_header`."""
    req = urllib.request.Request(url, method="GET")
    if host_header:
        req.add_header("Host", host_header)
    try:
        if follow_redirects:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.getcode()
        opener = urllib.request.build_opener(_NoRedirects, urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode()
    except urllib.error.HTTPError as e:
        return e.code


def _status_matches(code: int, expect: str) -> bool:
    if expect == "non-5xx":
        return code < 500
    return 200 <= code < 300


def check_upstream(name: str, service: dict, timeout: float) -> CheckResult:
    if service.get("kind") != "proxy":
        return CheckResult(name, "upstream", "skip", f"kind={service.get('kind')!r}, no upstream to probe")

    upstream = service.get("upstream") or {}
    host = upstream.get("host")
    port = upstream.get("port")
    if not host or not port:
        return CheckResult(name, "upstream", "fail", "upstream.host/port missing from catalog entry")

    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as e:
        return CheckResult(name, "upstream", "fail", f"TCP connect to {host}:{port} failed: {e}")

    scheme = upstream.get("scheme", "http")
    path = upstream.get("path", "/")
    bracketed_host = f"[{host}]" if ":" in host else host
    base = f"{scheme}://{bracketed_host}:{port}"
    url = f"{base}{path}"

    health = service.get("health")
    problem = health_problem(health)
    if problem:
        return CheckResult(name, "upstream", "fail", problem)

    ctx = None
    if scheme == "https":
        # An internal backend's cert isn't part of the public trust chain this
        # module validates elsewhere (Let's Encrypt/Cloudflare) -- this probe
        # only asks "is something responding," the same trust posture nginx's
        # own proxy_pass already has toward this upstream.
        ctx = ssl._create_unverified_context()  # internal-only probe, see comment above

    # nginx sends the public name as Host when forward_host_header is on, so a virtual-hosted backend (Sure rejects an
    # unknown host with a blocked-host error) answers the probe the way it does for real traffic (#373).
    forwarded_host = service.get("server_name") if service.get("forward_host_header") is True else None
    try:
        # With a `health` block, or a forwarded Host, the root only has to answer: a redirect is not followed, because a
        # virtual-hosted backend builds it from the forwarded Host, so it points at the public name and would leave the
        # internal upstream before the configured path is asked.
        # A `public_paths` service's root is never one of its public paths, so a redirect there is not followed either.
        follow = not health and forwarded_host is None and not service.get("public_paths")
        code = _http_status(url, timeout, ctx, follow_redirects=follow, host_header=forwarded_host)
    except Exception as e:
        # Broad on purpose, mirroring check_dns: a listener that's up but
        # doesn't speak HTTP (e.g. a TLS port, or any non-HTTP service)
        # raises http.client.HTTPException/BadStatusLine, which urllib does
        # NOT wrap in URLError -- that must be a "fail" result (exactly
        # what this dimension exists to catch), not an unhandled crash.
        return CheckResult(name, "upstream", "fail", f"TCP connect ok but HTTP probe to {url} failed: {e}")

    if not health:
        # Any HTTP response -- even an error status -- proves something is listening and answering, which is what
        # this dimension checks for without a `health` block (#380).
        return CheckResult(name, "upstream", "ok", f"{url} responded HTTP {code}")

    health_url = f"{base}{health['path']}"
    expect = health.get("expect", "2xx")
    try:
        health_code = _http_status(health_url, timeout, ctx, follow_redirects=False, host_header=forwarded_host)
    except Exception as e:
        return CheckResult(
            name, "upstream", "fail", f"{url} responded HTTP {code}, but health probe to {health_url} failed: {e}"
        )
    if not _status_matches(health_code, expect):
        return CheckResult(name, "upstream", "fail", f"{health_url} responded HTTP {health_code}, expected {expect}")
    return CheckResult(
        name,
        "upstream",
        "ok",
        f"{url} responded HTTP {code}; {health_url} responded HTTP {health_code} (expected {expect})",
    )


def list_cloudflare_records(
    domain: str | None, cf_headers: dict[str, str] | None, timeout: float, max_retries: int
) -> list[dict[str, object]] | None:
    """Read-only: every A/AAAA/CNAME record Cloudflare has for `domain`,
    across whichever candidate zone actually holds it -- for display
    (#111), not a pass/fail judgment (check_dns) or a write
    (sync_dns_record). Returns None when `domain`/`cf_headers` is
    missing, or no matching zone/record was found at all -- callers
    distinguish "not configured" from "zone found but empty" themselves
    using their own inputs, same as check_dns/sync_dns_record do.

    Raises on a genuine Cloudflare API error (an auth/4xx failure, or a
    5xx/network error after retries are exhausted) instead of swallowing
    it into None -- an auth failure must not be indistinguishable from a
    real absent record. Callers that want a single "couldn't tell"
    result (matching check_dns's own broad-catch precedent) should catch
    around this call themselves.
    """
    if not domain or cf_headers is None:
        return None
    for candidate in candidate_zone_names(domain):
        zone_url = f"{CF_API_BASE}/zones?name={urllib.parse.quote(candidate)}"
        zone_data = _cf_request(zone_url, cf_headers, timeout, max_retries)
        zone_results = zone_data.get("result") or []
        if not zone_results:
            continue
        zone_id = zone_results[0]["id"]
        rec_url = f"{CF_API_BASE}/zones/{zone_id}/dns_records?name={urllib.parse.quote(domain)}"
        rec_data = _cf_request(rec_url, cf_headers, timeout, max_retries)
        records = rec_data.get("result") or []
        relevant = [r for r in records if r.get("type") in ("A", "AAAA", "CNAME")]
        if relevant:
            return [
                {
                    "type": r.get("type"),
                    "content": r.get("content"),
                    "ttl": r.get("ttl"),
                    "proxied": r.get("proxied", False),
                }
                for r in relevant
            ]
    return None


class _NginxConfUnset:
    """Sentinel: the caller did not ask `run_all` to compare a served nginx config.

    `None` means the caller asked and there is no config (a skip). Omitting the
    argument keeps the previous result list, so existing callers stay unchanged.
    """


_NGINX_CONF_UNSET = _NginxConfUnset()


def run_all(
    catalog: dict,
    *,
    certs_live_dir: Path,
    alert_days: int,
    cf_headers: dict[str, str] | None,
    local_dns_port: int,
    timeout: float,
    max_retries: int,
    client_ca_alert_days: int = 60,
    client_crl_alert_days: int = 3,
    skip_cert: bool = False,
    skip_client_cert: bool = False,
    skip_dns: bool = False,
    skip_local_dns: bool = False,
    skip_upstream: bool = False,
    nginx_conf: Path | None | _NginxConfUnset = _NGINX_CONF_UNSET,
) -> list[CheckResult]:
    """Run the requested dimensions for every service (and stream) in the catalog.

    Validates `timeout`/`alert_days`/`local_dns_port` here -- the one
    choke point both the CLI and the route funnel through -- rather than
    downstream in each check: a non-positive timeout reaches
    `socket.settimeout()` as an uncaught `ValueError` (not an `OSError`,
    so check_upstream's own catch doesn't see it), a negative alert_days
    would silently make the expiry comparison pass for a cert that's
    already expired, and an out-of-range local_dns_port makes `dig`
    unreachable, which check_local_dns already treats as an
    environment-limitation "skip" -- an invalid port must not quietly
    degrade the local_dns dimension to unverified. Raising here keeps
    both consumers' existing exit-2/HTTP-500 config-error contract intact
    instead of an escaping exception or a silent false-healthy.
    """
    if timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")
    if alert_days < 0:
        raise ValueError(f"alert_days must be non-negative, got {alert_days}")
    if client_ca_alert_days < 0 or client_crl_alert_days < 0:
        raise ValueError(
            "client_ca_alert_days and client_crl_alert_days must be non-negative, "
            f"got {client_ca_alert_days} and {client_crl_alert_days}"
        )
    if not (1 <= local_dns_port <= 65535):
        raise ValueError(f"local_dns_port must be between 1 and 65535, got {local_dns_port}")

    # Lazy: catalog_runtime imports CheckResult from this module.
    from app.catalog_runtime import check_runtime

    machine_name = socket.gethostname()
    results: list[CheckResult] = []
    for service in catalog.get("services") or []:
        name = service.get("name", "<unnamed>")
        if not skip_cert:
            results.append(check_cert(name, service, certs_live_dir, alert_days))
        if not skip_dns:
            results.append(check_dns(name, service, cf_headers, timeout, max_retries))
        if not skip_local_dns:
            results.append(check_local_dns(name, service, local_dns_port=local_dns_port, timeout=timeout))
        if not skip_upstream:
            results.append(check_upstream(name, service, timeout))
        if not skip_client_cert:
            results.append(
                check_client_cert(
                    name, service, ca_alert_days=client_ca_alert_days, crl_alert_days=client_crl_alert_days
                )
            )
        results.append(check_runtime(name, service, hostname=machine_name, timeout=timeout))
    # Streams are TCP passthrough with no server_name, TLS or client_cert of their own,
    # so only the upstream-facing dimensions apply (#289), plus the unit check (#342).
    for stream in catalog.get("streams") or []:
        name = f"stream:{stream.get('name', '<unnamed>')}"
        if not skip_local_dns:
            results.append(
                check_local_dns(name, {**stream, "kind": "proxy"}, local_dns_port=local_dns_port, timeout=timeout)
            )
        if not skip_upstream:
            results.append(check_stream_upstream(name, stream, timeout))
        results.append(check_runtime(name, stream, hostname=machine_name, timeout=timeout))
    if not isinstance(nginx_conf, _NginxConfUnset):
        # Lazy: catalog_coverage imports CheckResult from this module.
        from app.catalog_coverage import check_coverage

        results.extend(check_coverage(catalog, nginx_conf))
    return results


def sync_dns_record(
    name: str,
    service: dict,
    target: str,
    cf_headers: dict[str, str] | None,
    timeout: float,
    max_retries: int,
    *,
    proxied: bool = False,
    dry_run: bool = False,
    verify_resolution: bool = True,
    ttl: int | None = None,
) -> SyncResult:
    """Idempotent create-or-update of a Cloudflare A/AAAA/CNAME record for
    `service["server_name"]`, pointed at `target` (this host's own public
    IP, or a shared front-door hostname). home-warden fronts every public
    service from the one host, so there is deliberately no per-service
    target field in the catalog schema -- every synced record points at
    the same place. `target` being a literal IPv4/IPv6 address picks
    A/AAAA; anything else is treated as a CNAME target.

    Does not touch an existing record of a *different* type at the same
    name (e.g. a hand-created CNAME where this call wants an A record) --
    reports that as a failure needing a human decision, rather than
    silently deleting and replacing it.

    Create is a single attempt, not a retry loop: Cloudflare's create
    endpoint isn't idempotent (no dedupe key), so blindly retrying a POST
    risks a duplicate record if a prior attempt actually landed but its
    response was lost. The safe retry path is calling this function
    again -- it always starts by re-reading existing records, so a
    previously-successful create is detected as already-correct (`noop`)
    on the next call, never re-POSTed. Update (PATCH to a specific record
    id, so the TTL, comment and tags it doesn't manage are left alone) is
    idempotent and retried directly via `_cf_request`.

    Validates the outcome for real before reporting success (see
    the-hcma/home-warden#109): reads the record back via the Cloudflare
    API, and -- unless `verify_resolution=False` or `dig` isn't available
    in this environment -- also resolves it against the zone's own
    authoritative nameservers. A write the API accepted that doesn't come
    back clean on either check is `"failed"`, not a success with a
    warning.
    """
    domain = service.get("server_name")
    if not domain:
        return SyncResult(name, "skip", "no server_name on this catalog entry")
    if cf_headers is None:
        return SyncResult(name, "skip", "no Cloudflare credentials configured")

    # Normalize target to the canonical form every later comparison
    # (noop check, read-back, dig) needs to agree with -- Cloudflare stores
    # (and dig answers with) canonical IPv6 and a bare CNAME target, so a
    # non-canonical --target (mixed case, uncompressed, or a trailing dot)
    # would otherwise never converge: every run sees a "mismatch" against
    # its own previous write and keeps reporting failed.
    try:
        parsed_ip = ipaddress.ip_address(target)
        record_type = "AAAA" if isinstance(parsed_ip, ipaddress.IPv6Address) else "A"
        target = str(parsed_ip)
    except ValueError:
        record_type = "CNAME"
        target = target.rstrip(".")

    zone_id: str | None = None
    zone_name = ""
    nameservers: list[str] = []
    rec_url = ""
    existing: list[dict] = []
    try:
        for candidate in candidate_zone_names(domain):
            zone_url = f"{CF_API_BASE}/zones?name={urllib.parse.quote(candidate)}"
            zone_data = _cf_request(zone_url, cf_headers, timeout, max_retries)
            zone_results = zone_data.get("result") or []
            if not zone_results:
                continue
            # Remember the most specific existing zone seen so far, not just
            # the first one that exists: an account can hold both a parent
            # zone and a more specific delegated zone (see check_dns above),
            # and a record created in the wrong one is silently unreachable.
            # Keep walking candidates (apex-first) until one actually holds
            # the record; if none do, the last (most specific) existing zone
            # is where a new record belongs.
            zone_id = zone_results[0]["id"]
            zone_name = candidate
            nameservers = zone_results[0].get("name_servers") or []
            rec_url = f"{CF_API_BASE}/zones/{zone_id}/dns_records?name={urllib.parse.quote(domain)}"
            rec_data = _cf_request(rec_url, cf_headers, timeout, max_retries)
            existing = [r for r in (rec_data.get("result") or []) if r.get("type") in ("A", "AAAA", "CNAME")]
            if existing:
                break
    except Exception as e:
        return SyncResult(name, "failed", f"Cloudflare lookup error: {e}")

    if zone_id is None:
        return SyncResult(name, "failed", f"no Cloudflare zone found for {domain}")

    same_type = [r for r in existing if r.get("type") == record_type]
    other_type = [r for r in existing if r.get("type") != record_type]

    if other_type:
        kinds = ", ".join(f"{r['type']}={r.get('content')}" for r in other_type)
        return SyncResult(
            name,
            "failed",
            f"existing {kinds} record for {domain} has a different type than "
            f"{record_type} -- refusing to replace it automatically",
        )

    if len(same_type) > 1:
        # A name can legitimately carry several A/AAAA records (Cloudflare
        # round-robin) -- picking same_type[0] alone risks reporting noop
        # while a stale sibling keeps answering, or fixing only one of
        # several. No different from the other_type guard above: refuse
        # to silently pick one rather than build round-robin reconciliation.
        contents = ", ".join(r.get("content", "?") for r in same_type)
        return SyncResult(
            name,
            "failed",
            f"multiple existing {record_type} records for {domain} ({contents}) -- "
            "refusing to pick one automatically; round-robin records aren't supported",
        )

    desired: dict[str, object] = {"type": record_type, "name": domain, "content": target, "proxied": proxied}
    # `ttl` is only sent (and only compared) when the caller pins one -- a restore from a
    # snapshot does (#190); a normal sync leaves the record's TTL alone (the update is a PATCH).
    if ttl is not None:
        desired["ttl"] = ttl

    if (
        same_type
        and same_type[0].get("content") == target
        and same_type[0].get("proxied", False) == proxied
        and (ttl is None or same_type[0].get("ttl") == ttl)
    ):
        return SyncResult(name, "noop", f"{record_type}={target} already correct in zone {zone_name}")

    action = "update" if same_type else "create"
    if dry_run:
        verb = "would-update" if action == "update" else "would-create"
        return SyncResult(name, verb, f"{verb.split('-')[1]} {record_type} {domain} -> {target} in zone {zone_name}")

    try:
        if action == "update":
            record_id = same_type[0]["id"]
            write_url = f"{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}"
            # PATCH, not PUT: a PUT overwrites the whole record, resetting the TTL to auto and wiping the
            # comment and tags. Only what this call manages is sent (the TTL only when the caller pins one).
            patch_body = {k: v for k, v in desired.items() if k in ("content", "proxied", "ttl")}
            _cf_request(write_url, cf_headers, timeout, max_retries, method="PATCH", data=patch_body)
        else:
            write_url = f"{CF_API_BASE}/zones/{zone_id}/dns_records"
            _cf_request(write_url, cf_headers, timeout, 1, method="POST", data=desired)
    except Exception as e:
        return SyncResult(name, "failed", f"Cloudflare write failed: {e}")

    try:
        confirm = _cf_request(rec_url, cf_headers, timeout, max_retries)
    except Exception as e:
        return SyncResult(name, "failed", f"write accepted but read-back failed: {e}")
    confirmed = [
        r for r in (confirm.get("result") or []) if r.get("type") == record_type and r.get("content") == target
    ]
    if not confirmed:
        return SyncResult(name, "failed", f"write accepted but {record_type}={target} not found on read-back")
    # The write also set the proxied flag and, when the caller pinned one, the TTL: a read-back that still shows the
    # old value means the change did not take, and must not be reported as done.
    if not any(bool(r.get("proxied", False)) == proxied and (ttl is None or r.get("ttl") == ttl) for r in confirmed):
        return SyncResult(
            name,
            "failed",
            f"write accepted but the read-back shows a different proxied flag or TTL on {record_type}={target}",
        )

    # Skip for proxied records: a proxied name's authoritative answer is
    # Cloudflare's anycast edge (or nothing, for a proxied CNAME), never the
    # origin `content` just written -- the API read-back above is already
    # this case's real validation.
    if verify_resolution and nameservers and not proxied:
        # dig prints CNAME/NS-style answers as FQDNs with a trailing dot;
        # `target` never carries one -- normalize before comparing.
        def _has_target(answers: list[str]) -> bool:
            return target in [a.rstrip(".") for a in answers]

        answers, attempts = wait_for_authoritative_answer(
            lambda: _resolve_via_authoritative_ns(domain, record_type, nameservers[0], timeout), _has_target
        )
        if isinstance(answers, list) and not _has_target(answers):
            return SyncResult(
                name,
                "failed",
                f"write accepted and read back but {nameservers[0]} answers {answers}, not {target} "
                f"(checked {attempts} time(s)); the API has the record, so the nameserver may only be slow: "
                f"ask it again with `dig +short {domain} {record_type} @{nameservers[0]}`",
            )

    verb = "updated" if action == "update" else "created"
    return SyncResult(name, verb, f"{verb} {record_type} {domain} -> {target} in zone {zone_name}")


def wait_for_authoritative_answer(
    resolve: Callable[[], list[str] | None | DigUnavailable], accepts: Callable[[list[str]], bool]
) -> tuple[list[str] | None | DigUnavailable, int]:
    """Ask `resolve` (one authoritative query) until `accepts` its answer, up to DNS_SYNC_ANSWER_TRIES times
    DNS_SYNC_ANSWER_DELAY_S apart. A zone's nameserver can still serve the old record for a moment after the API
    accepted a write, so one disagreeing answer right after a write is not a failure yet.

    Returns (the last real answer, how many queries were made). An unverified answer (`DIG_UNAVAILABLE` or None)
    before any real answer ends the wait at once: there is nothing to wait for. The same after a real answer is one
    query that could not be answered, not a pass: the wait goes on, and if no later query is accepted the last real
    answer is returned, so a disagreement seen earlier is still reported as one."""
    tries = _answer_tries()
    delay = _answer_delay()
    last_real: list[str] | None = None
    attempts = 0
    for attempt in range(tries):
        if attempt:
            time.sleep(delay)
        answers = resolve()
        attempts += 1
        if _unverified(answers):
            if last_real is None:
                return answers, attempts
            continue
        assert isinstance(answers, list)
        last_real = answers
        if accepts(answers):
            break
    return last_real, attempts
