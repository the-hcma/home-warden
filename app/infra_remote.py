"""Probes the designated host runs from outside the target, declared in the served-config repository (#383, phase 4).

These are the checks that ask what a client sees: does a host answer a ping, does a TCP port accept a
connection, is a UDP port refused, does a
page answer with the expected status (and a certificate that is not about to expire), does a resolver answer a
query. They replace the `ping`, `nc`, `curl` and `host` lines hosts used to run under `chronic`, which mailed only when
the command failed and said nothing when the cron job itself stopped.

The list is `hosts/<this host's short name>/home-warden/probes.yml` under the served-config checkout:

    probes:
      - {id: ping:nas, kind: ping, host: nas.example.com}
      - {id: tcp:gateway-ssh, kind: tcp, host: gateway.example.com, port: 22}
      - {id: http:app, kind: http, url: "https://app.example.com", expect_status: 200, cert_days: 14}
      - {id: udp:vpn, kind: udp, host: vpn.example.com, port: 1194}
      - {id: dns:resolver-1, kind: dns, server: 192.0.2.9, name: google.com, type: A, tcp: false}

Every entry has a unique `id` (the alert address, so a failing probe is mailed as `remote <id>`), a `kind` and the
settings of that kind; an optional `timeout` (seconds, at most 60) replaces the run's default. A file that is absent
declares nothing. A file that cannot be read or parsed is one failing row, `probes.yml`, and the alert state of every
`remote` row is held meanwhile, so an unreadable list is never read as every probe recovering. An entry that is
malformed is a failing row of its own and does not stop the others.

Each probe asks one question, with an explicit timeout on every connection it opens (an http probe opens one per
redirect hop, two per hop with a digest login, and reads the certificate from the connection that answered; a host
name is looked up by the system resolver, which has no limit of its own here), and changes nothing. The whole pass
has a budget: a probe still running when it ends is a failure.

An `http` probe may carry a login (#423): `auth: {basic_file: /absolute/path}` (HTTP basic) or
`auth: {digest_file: /absolute/path}` (HTTP digest) names a mode 0600 file on the probing host holding `user:password`
(see `app.infra_remote_auth` and `app.infra_remote_digest`). The list holds only the path, never the secret, and an
inline `user:pass@` URL is still refused.
"""

from __future__ import annotations

import http.client
import os
import random
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable
from pathlib import Path

import yaml

from app.catalog_checks import DIG_UNAVAILABLE, _resolve_via_authoritative_ns, _unverified
from app.infra_agreement import AgreementResult
from app.infra_probes import InfraResult
from app.infra_remote_auth import (
    CredentialError,
    PrivateConnection,
    basic_header,
    private_endpoints,
    read_login,
    validate_auth,
)
from app.infra_remote_context import (
    ANSWERED,
    LOCAL,
    REFUSED,
    SILENT,
    Observed,
    add_sibling_context,
    targets_by_probe,
)
from app.infra_remote_digest import DigestError, answer_any, parse_challenges

CHECK_PROBES = "probes-valid"
DEFAULT_CERT_DAYS = 14
MAX_LIVE_THREADS = 64
MAX_PROBES = 500
MAX_REDIRECTS = 5
MAX_TIMEOUT_SECONDS = 60.0
PROBES_ADDRESS = "probes.yml"
ROLE_REMOTE = "remote"
WORKERS = 8


def check_probes(home_dir: Path) -> list[AgreementResult]:
    """The offline shape check of every `hosts/*/home-warden/probes.yml`: parses, and every entry is well formed with
    a unique `id`. Nothing is probed, so it runs in the served-config repository's own CI (`infra-agreement-check`)."""
    files = sorted((home_dir / "hosts").glob("*/home-warden/probes.yml"))
    if not files:
        return [AgreementResult(CHECK_PROBES, "no hosts/*/home-warden/probes.yml file exists", "skip")]
    problems: list[str] = []
    for path in files:
        label = f"{path.parent.parent.name}/{path.name}"
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{label} cannot be read ({type(exc).__name__})")
            continue
        entries, problem = _entries(raw, label)
        if problem is not None:
            problems.append(problem)
            continue
        if entries is None:
            continue  # an empty file declares nothing, as on the host
        seen: set[str] = set()
        for index, entry in enumerate(entries, start=1):
            try:
                name, outcome = _parse_entry(entry, index, seen, 5.0)
            except Exception as exc:
                problems.append(f"{label} entry {index} cannot be read ({type(exc).__name__})")
                continue
            if isinstance(outcome, str):
                problems.append(f"{label}: {name} {outcome}")
    if problems:
        return [AgreementResult(CHECK_PROBES, "; ".join(problems), "fail")]
    return [AgreementResult(CHECK_PROBES, f"{len(files)} probe list(s) are well formed", "ok")]


def held_key_prefixes(results: list[InfraResult]) -> tuple[str, ...]:
    """Alert-state key prefixes to keep when the probe list itself could not be read (nothing was judged)."""
    for result in results:
        if result.role == ROLE_REMOTE and result.address == PROBES_ADDRESS and result.status == "fail":
            return (f"{ROLE_REMOTE}:",)
    return ()


def probe_dns(*, id: str, name: str, record_type: str, server: str, tcp: bool, timeout: float) -> InfraResult:
    answers = _resolve_via_authoritative_ns(name, record_type, server, timeout, tcp=tcp, tries=1)
    via = "TCP" if tcp else "UDP"
    if answers is DIG_UNAVAILABLE:
        return InfraResult(id, "dig is not available on this host, so no DNS probe can run", ROLE_REMOTE, "fail")
    if _unverified(answers):
        return InfraResult(id, f"no answer from {server} over {via} for {name} {record_type}", ROLE_REMOTE, "fail")
    assert isinstance(answers, list)
    if not answers:
        return InfraResult(
            id, f"{server} answered over {via} with no {record_type} record for {name}", ROLE_REMOTE, "fail"
        )
    return InfraResult(id, f"{server} over {via}: {name} {record_type} {', '.join(answers[:3])}", ROLE_REMOTE, "ok")


def probe_http(
    *,
    id: str,
    url: str,
    expect_status: int,
    cert_days: int | None,
    timeout: float,
    now: float | None = None,
    auth_file: str | None = None,
    auth_scheme: str = "basic",
) -> InfraResult:
    shown = _shown(url)
    authorization = None
    digest_login = None
    if auth_file is not None:
        try:
            if auth_scheme == "digest":
                digest_login = read_login(auth_file)
            else:
                authorization = basic_header(auth_file)
        except CredentialError as exc:
            return InfraResult(id, f"{shown}: credential file {auth_file} {exc}", ROLE_REMOTE, "fail")
    started = time.monotonic()
    try:
        status, final_url, cert = _fetch(url, expect_status, timeout, authorization, digest_login)
    except _FetchError as exc:
        return InfraResult(id, f"{shown}: {exc}", ROLE_REMOTE, "fail")
    elapsed = time.monotonic() - started
    if auth_file and status in (401, 403):
        # A refused login is never a pass, whatever status the entry expects.
        return InfraResult(id, f"{shown} answered {status}; the login was refused", ROLE_REMOTE, "fail")
    if status != expect_status:
        return InfraResult(id, f"{shown} answered {status}, expected {expect_status}", ROLE_REMOTE, "fail")
    detail = f"{shown} answered {status} in {elapsed * 1000:.0f} ms"
    if urllib.parse.urlsplit(final_url).scheme == "https" and cert_days is not None:
        days = _days_from_certificate(cert, now)
        if isinstance(days, str):
            return InfraResult(id, f"{detail}; {days}", ROLE_REMOTE, "fail")
        detail += f"; certificate valid for {days:.0f} more days"
        if days < cert_days:
            return InfraResult(id, f"{detail} (less than {cert_days})", ROLE_REMOTE, "fail")
    return InfraResult(id, detail, ROLE_REMOTE, "ok")


def probe_ping(*, id: str, host: str, timeout: float) -> InfraResult:
    """One ICMP echo on an unprivileged datagram socket (no subprocess, no raw socket)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        return Observed(id, f"{host} does not resolve ({exc.strerror or exc})", ROLE_REMOTE, "fail", LOCAL)
    infos.sort(key=lambda info: info[0] != socket.AF_INET)
    family, address = infos[0][0], infos[0][4][0]
    v6 = family == socket.AF_INET6
    sequence = os.getpid() & 0xFFFF
    payload = b"home-warden"
    request = bytearray(struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, 0, sequence) + payload)
    if not v6:
        struct.pack_into("!H", request, 2, _checksum(bytes(request)))
    try:
        with socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP) as sock:
            sock.settimeout(timeout)
            started = time.monotonic()
            sock.sendto(bytes(request), (address, 0))
            deadline = started + timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                sock.settimeout(left)
                data, source = sock.recvfrom(1024)
                if data and data[0] >> 4 == 4 and not v6:
                    data = data[(data[0] & 0x0F) * 4 :]  # some systems (macOS) hand back the IP header too
                if source[0] != address or len(data) < 8:
                    continue
                kind, _code, _sum, _ident, seq = struct.unpack("!BBHHH", data[:8])
                if kind == (129 if v6 else 0) and seq == sequence:
                    break
    except TimeoutError:
        return Observed(
            id, f"{host} ({address}) did not answer an echo within {timeout:g}s", ROLE_REMOTE, "fail", SILENT
        )
    except PermissionError:
        return Observed(
            id,
            "this host may not open an unprivileged ICMP socket (net.ipv4.ping_group_range)",
            ROLE_REMOTE,
            "fail",
            LOCAL,
        )
    except OSError as exc:
        return Observed(id, f"{host} ({address}): {exc.strerror or type(exc).__name__}", ROLE_REMOTE, "fail", LOCAL)
    return Observed(
        id,
        f"{host} ({address}) answered in {(time.monotonic() - started) * 1000:.1f} ms",
        ROLE_REMOTE,
        "ok",
        ANSWERED,
    )


def probe_remote(
    *, home_dir: Path, timeout: float, host: str | None = None, budget: float | None = None
) -> list[InfraResult]:
    """One result per declared probe, in the file's order; none when the host declares no list.

    `budget` bounds the whole pass in seconds: a probe still running when it ends is reported as a failure and its
    thread is abandoned (a daemon, so it cannot hold the process open) and its late answer is ignored.
    """
    path = probes_file(home_dir, host)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        return [InfraResult(PROBES_ADDRESS, f"cannot read {path.name}: {type(exc).__name__}", ROLE_REMOTE, "fail")]
    entries, problem = _entries(raw, path.name)
    if problem is not None:
        return [InfraResult(PROBES_ADDRESS, problem, ROLE_REMOTE, "fail")]
    if entries is None:
        # A file that exists and declares nothing still reports that it was read, so fixing a broken list by
        # emptying it is a recovery of the `probes.yml` row and not a silent disappearance.
        return [InfraResult(PROBES_ADDRESS, "read 0 probes", ROLE_REMOTE, "ok")]

    planned: list[tuple[str, Callable[[], InfraResult] | str]] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        try:
            parsed = _parse_entry(entry, index, seen, timeout)
        except Exception as exc:  # a malformed entry is that entry's failure, never the whole list's
            named = entry.get("id") if isinstance(entry, dict) else None
            label = named if isinstance(named, str) and _ID.match(named) else f"{PROBES_ADDRESS} entry {index}"
            parsed = (label, f"cannot be read ({type(exc).__name__})")
        planned.append(parsed)
    runnable = [(name, item) for name, item in planned if not isinstance(item, str)]
    if runnable:
        # Start from a different probe each pass, so a pass that runs out of budget does not always leave the same
        # probes at the end of the file unobserved.
        shift = random.randrange(len(runnable))
        runnable = runnable[shift:] + runnable[:shift]
    if budget is not None and budget <= 0:
        # The run has used its allowance: probing now could pass the unit's own limit, so nothing is probed, and a
        # skipped row keeps each probe's recorded state instead of reporting a failure nobody observed.
        head = (
            InfraResult(PROBES_ADDRESS, f"read {len(entries)} probes but the run had no time left", ROLE_REMOTE, "fail")
            if runnable
            else InfraResult(PROBES_ADDRESS, f"read {len(entries)} probes", ROLE_REMOTE, "ok")
        )
        return [head] + [
            InfraResult(name, "not probed: the run had no time left", ROLE_REMOTE, "skip")
            if callable(item)
            else InfraResult(name, str(item), ROLE_REMOTE, "fail")
            for name, item in planned
        ]
    finished, started = _run_in_threads(runnable, budget)
    if runnable and not started:
        # Nothing could run at all (no thread: the host is out of them, or earlier probes are stuck): that is a failure
        # of the runner, reported on the list's own row so the check does not read as healthy. The probes stay skips,
        # so their alert state is kept.
        head = InfraResult(
            PROBES_ADDRESS, f"read {len(entries)} probes but could not start any of them", ROLE_REMOTE, "fail"
        )
    else:
        head = InfraResult(PROBES_ADDRESS, f"read {len(entries)} probes", ROLE_REMOTE, "ok")
    results = [head]
    for name, item in planned:
        if isinstance(item, str):
            results.append(InfraResult(name, item, ROLE_REMOTE, "fail"))
        elif name not in started:
            # Never started (the budget ran out or no thread was free): nobody observed it, so it keeps its state.
            results.append(InfraResult(name, _not_started_reason(budget), ROLE_REMOTE, "skip"))
        elif name not in finished:
            results.append(InfraResult(name, _unfinished_reason(budget), ROLE_REMOTE, "fail"))
        elif isinstance(finished[name], BaseException):
            # a probe bug is that probe's failure, never the whole pass's
            results.append(InfraResult(name, f"probe error: {type(finished[name]).__name__}", ROLE_REMOTE, "fail"))
        else:
            results.append(finished[name])  # type: ignore[arg-type]
    return add_sibling_context(results, targets_by_probe(entries))


def probe_tcp(*, id: str, host: str, port: int, timeout: float) -> InfraResult:
    """Connect to each address the name resolves to, as `socket.create_connection` does, but keep every failure: a
    refusal on one address is a reply even when the next address times out, and only a probe that got none from any
    address counts as silent (#450)."""
    started = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return Observed(id, f"{host} does not resolve ({exc.strerror or exc})", ROLE_REMOTE, "fail", LOCAL)
    except OSError as exc:
        return Observed(id, f"{host}:{port}: {exc.strerror or type(exc).__name__}", ROLE_REMOTE, "fail", LOCAL)
    errors: list[OSError] = []
    for family, kind, proto, _canon, sockaddr in dict.fromkeys(infos):
        try:
            # The family, protocol and whole sockaddr are kept (a link-local IPv6 address needs its scope id).
            with socket.socket(family, kind, proto) as sock:
                sock.settimeout(timeout)
                sock.connect(sockaddr)
        except OSError as exc:
            errors.append(exc)
            continue
        return Observed(
            id,
            f"{host}:{port} accepted a connection in {(time.monotonic() - started) * 1000:.0f} ms",
            ROLE_REMOTE,
            "ok",
            ANSWERED,
        )
    refused = [exc for exc in errors if isinstance(exc, ConnectionRefusedError)]
    chosen = refused[0] if refused else errors[-1] if errors else OSError("no address")
    if refused:
        outcome = REFUSED
    elif errors and all(isinstance(exc, TimeoutError) for exc in errors):
        outcome = SILENT
    else:
        outcome = LOCAL
    return Observed(id, f"{host}:{port}: {chosen.strerror or type(chosen).__name__}", ROLE_REMOTE, "fail", outcome)


def probe_udp(*, id: str, host: str, port: int, payload: bytes, expect_reply: bool, timeout: float) -> InfraResult:
    """Send one datagram on a connected socket: a refusal (ICMP port unreachable) fails the probe, a reply passes it,
    and silence passes only when `expect_reply` is off, because a UDP service that ignores what it does not
    understand (an OpenVPN server with tls-auth, WireGuard) cannot be told from a filtered port."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        return InfraResult(id, f"{host} does not resolve ({exc.strerror or exc})", ROLE_REMOTE, "fail")
    family, _type, proto, _name, target = infos[0]
    try:
        with socket.socket(family, socket.SOCK_DGRAM, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(target)
            sock.send(payload)
            try:
                reply = sock.recv(2048)
            except TimeoutError:
                if expect_reply:
                    return InfraResult(id, f"{host}:{port}/udp sent no reply within {timeout:g}s", ROLE_REMOTE, "fail")
                return InfraResult(
                    id, f"{host}:{port}/udp is not refused (no reply, as for a silent service)", ROLE_REMOTE, "ok"
                )
    except ConnectionRefusedError:
        return InfraResult(id, f"{host}:{port}/udp refused (port unreachable)", ROLE_REMOTE, "fail")
    except OSError as exc:
        return InfraResult(id, f"{host}:{port}/udp: {exc.strerror or type(exc).__name__}", ROLE_REMOTE, "fail")
    return InfraResult(id, f"{host}:{port}/udp replied with {len(reply)} bytes", ROLE_REMOTE, "ok")


def probes_file(home_dir: Path, host: str | None = None) -> Path:
    short = (host or socket.gethostname()).split(".")[0]
    return home_dir / "hosts" / short / "home-warden" / "probes.yml"


def _build_dns(probe_id: str, entry: dict, timeout: float):
    server, name = entry.get("server"), entry.get("name")
    record_type = str(entry.get("type", "A")).upper()
    tcp = entry.get("tcp", False)
    if not _is_name(server) or not _is_name(name):
        return "needs `server` and `name` that are host names or addresses"
    if record_type not in _RECORD_TYPES:
        return f"`type` must be one of {', '.join(sorted(_RECORD_TYPES))}"
    if not isinstance(tcp, bool):
        return "`tcp` must be true or false"
    return lambda: probe_dns(
        id=probe_id, name=str(name), record_type=record_type, server=str(server), tcp=tcp, timeout=timeout
    )


def _build_http(probe_id: str, entry: dict, timeout: float):
    url = entry.get("url")
    parts = urllib.parse.urlsplit(url) if isinstance(url, str) else None
    port_ok = True
    if parts is not None:
        try:
            port_ok = parts.port != 0  # reading it also validates the port
        except ValueError:
            port_ok = False
    if not port_ok:
        return "needs a `url` with a valid port"
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return "needs a `url` that is http or https, with no credentials in it"
    if parts.query or parts.fragment:
        return "`url` must have no query string or fragment (it is shown in alerts; a login goes in `auth`)"
    status = entry.get("expect_status", 200)
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        return "`expect_status` must be an HTTP status code"
    days = entry.get("cert_days", DEFAULT_CERT_DAYS)
    if days is not None and (isinstance(days, bool) or not isinstance(days, int) or days < 0):
        return "`cert_days` must be a number of days, or null to skip the certificate"
    auth_file = None
    auth_scheme = "basic"
    if "auth" in entry:
        reason = validate_auth(entry["auth"], parts.scheme, parts.hostname)
        if reason is not None:
            return reason
        if status in (401, 403):
            return "`expect_status` cannot be 401 or 403 with `auth`: a refused login would pass"
        auth_scheme = "digest" if "digest_file" in entry["auth"] else "basic"
        auth_file = entry["auth"][f"{auth_scheme}_file"]
    return lambda: probe_http(
        id=probe_id,
        url=str(url),
        expect_status=status,
        cert_days=days,
        timeout=timeout,
        auth_file=auth_file,
        auth_scheme=auth_scheme,
    )


def _build_ping(probe_id: str, entry: dict, timeout: float):
    host = entry.get("host")
    if not _is_name(host):
        return "needs a `host` that is a host name or an address"
    return lambda: probe_ping(id=probe_id, host=str(host), timeout=timeout)


def _build_tcp(probe_id: str, entry: dict, timeout: float):
    host, port = entry.get("host"), entry.get("port")
    if not _is_name(host):
        return "needs a `host` that is a host name or an address"
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        return "needs a `port` from 1 to 65535"
    return lambda: probe_tcp(id=probe_id, host=str(host), port=port, timeout=timeout)


def _build_udp(probe_id: str, entry: dict, timeout: float):
    host, port = entry.get("host"), entry.get("port")
    if not _is_name(host):
        return "needs a `host` that is a host name or an address"
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        return "needs a `port` from 1 to 65535"
    expect = entry.get("expect_reply", False)
    if not isinstance(expect, bool):
        return "`expect_reply` must be true or false"
    raw_payload = entry.get("payload_hex", "00")
    if not isinstance(raw_payload, str):
        return "`payload_hex` must be a quoted string of hexadecimal digits"
    try:
        payload = bytes.fromhex(raw_payload)
    except ValueError:
        return "`payload_hex` must be hexadecimal"
    if not 0 < len(payload) <= 512:
        return "`payload_hex` must be 1 to 512 bytes"
    return lambda: probe_udp(
        id=probe_id, host=str(host), port=port, payload=payload, expect_reply=expect, timeout=timeout
    )


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _days_from_certificate(cert: dict | None, now: float | None) -> float | str:
    """Days until the certificate that served the response expires, or why that cannot be said."""
    if not cert:
        return "no verified certificate was presented"
    try:
        expires = ssl.cert_time_to_seconds(str(cert["notAfter"]))
    except (KeyError, TypeError, ValueError):
        return "certificate has no readable expiry"
    return (expires - (time.time() if now is None else now)) / 86400


def _describe(exc: Exception) -> str:
    """What a failed fetch says, without the request: an `InvalidURL` or a `ValueError` quotes the target, and a
    redirect may have put a token in it, so only the kind of error and, for a socket or TLS error, its own reason."""
    if isinstance(exc, ssl.SSLError):
        return f"{type(exc).__name__}: {str(exc)[:120]}"
    if isinstance(exc, OSError) and exc.strerror:
        return f"{type(exc).__name__}: {exc.strerror}"
    return type(exc).__name__


def _effective_port(parts: urllib.parse.SplitResult) -> int:
    """The port a URL reaches: the one it names, else the default of its scheme (-1 for one that is not valid)."""
    try:
        return parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return -1


def _entries(raw: str, name: str) -> tuple[list | None, str | None]:
    """The entries of a list's text as `(entries, None)`, `(None, None)` for a document that declares nothing (empty,
    comments only, `{}`), or `(None, problem)` for one that cannot be used. The runtime and the offline check share it,
    so a file one accepts is a file the other accepts."""
    try:
        data = _load_unique(raw)
    except (yaml.YAMLError, RecursionError, ValueError, OverflowError) as exc:
        return None, f"{name} does not parse: {type(exc).__name__}"
    if data is None or data == {}:
        return None, None
    entries = data.get("probes") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return None, f"{name} needs a `probes` list"
    if len(entries) > MAX_PROBES:
        return None, f"{name} lists more than {MAX_PROBES} probes"
    return entries, None


def _fetch(
    url: str,
    expect_status: int,
    timeout: float,
    authorization: str | None = None,
    digest_login: tuple[str, str] | None = None,
) -> tuple[int, str, dict | None]:
    """GET `url`, following redirects (at most `MAX_REDIRECTS`) unless the status is the one expected, and return the
    final status, the final URL and, for https, the verified certificate of the very connection that answered.

    `authorization` (basic) is sent on every hop, and every hop has passed the same-host, same-service test below, so
    it never reaches another host. With `digest_login` a hop is first asked without a credential, and a 401 with a
    digest challenge is answered once on that same hop, with a hash and not the password. Over plain http a login is
    sent only when every address of the host is private, and the connection goes to those addresses."""
    credentialed = authorization is not None or digest_login is not None
    login_checked = False  # a digest login answered on any hop proves the device asks for it
    for _hop in range(MAX_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise _FetchError("redirected to an address that is not http or https")
        port = _effective_port(parts)  # explicit, because an IPv6 host with no port is misread by http.client
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        headers = {"User-Agent": "home-warden-infra-probe"}
        if authorization is not None:
            headers["Authorization"] = authorization
        status, location, cert, challenge = _request(parts, port, target, headers, timeout, credentialed)
        if status == 403 and digest_login is not None:
            raise _FetchError("answered 403 before asking for a login, so none was sent")
        if status == 401 and digest_login is not None:
            parsed = parse_challenges(challenge)
            if not parsed:
                raise _FetchError("answered 401 without a digest challenge")
            try:
                reply = answer_any(digest_login[0], digest_login[1], "GET", target, parsed)
            except DigestError as exc:
                raise _FetchError(f"the device {exc}") from exc
            answered = {**headers, "Authorization": reply}
            status, location, cert, _challenge = _request(parts, port, target, answered, timeout, credentialed)
            login_checked = True
        if status in _REDIRECTS and location and status != expect_status:
            moved_to = urllib.parse.urljoin(url, location)
            # A redirect is followed only within the declared host, so an endpoint cannot send the probe to another
            # service the host can reach.
            moved = urllib.parse.urlsplit(moved_to)
            if (moved.hostname or "").lower() != (parts.hostname or "").lower() or not _same_service(parts, moved):
                raise _FetchError("redirected to another host or port")
            url = moved_to
            continue
        if digest_login is not None and not login_checked and status == expect_status:
            raise _FetchError(f"answered {status} without asking for a login, so the login was not checked")
        return status, url, cert
    raise _FetchError(f"more than {MAX_REDIRECTS} redirects")


def _request(
    parts: urllib.parse.SplitResult, port: int, target: str, headers: dict[str, str], timeout: float, credentialed: bool
) -> tuple[int, str | None, dict | None, str | None]:
    """One GET on a fresh connection: `(status, Location, certificate, WWW-Authenticate)`."""
    if parts.hostname is None:
        raise _FetchError("redirected to an address that is not http or https")
    connection: http.client.HTTPConnection
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            parts.hostname, port, timeout=timeout, context=ssl.create_default_context()
        )
    elif not credentialed:
        connection = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
    else:
        try:
            endpoints = private_endpoints(parts.hostname, port)
        except CredentialError as exc:
            raise _FetchError(str(exc)) from exc
        connection = PrivateConnection(parts.hostname, port, timeout, endpoints)
    try:
        connection.request("GET", target, headers=headers)
        # Read the certificate before the response: a `Connection: close` response drops the socket from the
        # connection as soon as it is read.
        sock = connection.sock
        cert = sock.getpeercert() if parts.scheme == "https" and isinstance(sock, ssl.SSLSocket) else None
        response = connection.getresponse()
        return response.status, response.getheader("Location"), cert, response.getheader("WWW-Authenticate")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise _FetchError(_describe(exc)) from exc
    finally:
        connection.close()


def _is_ipv6(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, value)
    except OSError:
        return False
    return True


def _is_name(value: object) -> bool:
    return isinstance(value, str) and bool(_NAME.match(value) or _is_ipv6(value))


def _load_unique(raw: str) -> object:
    """`yaml.safe_load` that refuses a duplicate mapping key at any depth, because PyYAML keeps the last one silently
    and a second `probes:` would then drop the probes declared before it."""

    class _Loader(yaml.SafeLoader):
        pass

    done: set[int] = set()

    def check(loader: yaml.SafeLoader, node: yaml.MappingNode) -> None:
        # The keys written in one mapping must differ. A merge source (`<<: *anchor`, or a list of them) is flattened by
        # SafeLoader without going through this constructor, so its own keys are checked here; the explicit keys of
        # the mapping that merges it override it, which is not a duplicate.
        # A node is checked once, before it is flattened: afterwards its pairs include the ones it inherited, which an
        # explicit key of its own overrides, and a mapping merged into several others is only read once.
        if id(node) in done:
            return
        done.add(id(node))
        seen: set[object] = set()
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                sources = value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
                for source in sources:
                    if isinstance(source, yaml.MappingNode):
                        check(loader, source)
                continue
            key = loader.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:  # a complex key such as `? [a, b]` cannot be a mapping key
                raise yaml.YAMLError("unhashable key") from None
            if duplicate:
                raise yaml.YAMLError(f"duplicate key at line {key_node.start_mark.line + 1}")
            seen.add(key)

    def mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
        check(loader, node)
        return yaml.SafeLoader.construct_mapping(loader, node, deep)

    _Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return yaml.load(raw, Loader=_Loader)  # noqa: S506 - a SafeLoader subclass


def _parse_entry(
    entry: object, index: int, seen: set[str], default_timeout: float
) -> tuple[str, Callable[[], InfraResult] | str]:
    """`(name, runner)` for a valid entry, `(name, reason)` for a malformed one."""
    label = f"{PROBES_ADDRESS} entry {index}"
    if not isinstance(entry, dict):
        return label, "is not a mapping"
    probe_id = entry.get("id")
    if not isinstance(probe_id, str) or not _ID.match(probe_id) or probe_id == PROBES_ADDRESS:
        return label, "needs an `id` of letters, digits and `:._@/-` (not `probes.yml`)"
    label = probe_id
    if probe_id in seen:
        return f"{PROBES_ADDRESS} entry {index}", f"duplicates the `id` {probe_id} of an earlier entry"
    seen.add(probe_id)
    timeout = default_timeout
    if "timeout" in entry:
        timeout = entry["timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
            return label, f"`timeout` must be a number of seconds above 0 and at most {MAX_TIMEOUT_SECONDS:g}"
        timeout = float(timeout)
    kind = entry.get("kind")
    handler = _KINDS.get(kind) if isinstance(kind, str) else None
    if handler is None:
        return label, f"`kind` must be one of {', '.join(sorted(_KINDS))}"
    allowed, build = handler
    unknown = sorted(str(key) for key in entry if key not in {"id", "kind", "timeout", *allowed})
    if unknown:
        return label, f"has unknown settings: {', '.join(unknown)}"
    built = build(probe_id, entry, timeout)
    return label, built


def _not_started_reason(budget: float | None) -> str:
    if budget is None:
        return "not probed: too many earlier probes are still stuck"
    return f"not probed: the pass budget of {budget:g}s ran out before it started (or earlier probes are still stuck)"


def _run_in_threads(
    runnable: list[tuple[str, Callable[[], InfraResult]]], budget: float | None
) -> tuple[dict[str, InfraResult | BaseException], set[str]]:
    """Run the probes on up to `WORKERS` daemon threads and return what finished within `budget` seconds and the names
    of the probes that were started (one that started and is missing from the first was still running).

    A thread stuck in a name lookup cannot be stopped, so it is abandoned, never joined; the number of live probe
    threads is capped across passes (`MAX_LIVE_THREADS`), so repeated page loads cannot pile threads up behind a hung
    resolver. A probe that cannot get a thread is left out of the result, like one that ran out of budget.
    """
    global _LIVE
    pending = deque(runnable)
    finished: dict[str, tuple[InfraResult | BaseException, float]] = {}
    started_names: set[str] = set()
    lock = threading.Lock()
    deadline = None if budget is None else time.monotonic() + budget

    def work() -> None:
        global _LIVE
        try:
            while True:
                with lock:
                    if not pending or (deadline is not None and time.monotonic() > deadline):
                        return
                    name, probe = pending.popleft()
                    started_names.add(name)
                try:
                    outcome: InfraResult | BaseException = probe()
                except Exception as exc:
                    outcome = exc
                with lock:
                    finished[name] = (outcome, time.monotonic())
        finally:
            with _LIVE_LOCK:
                _LIVE -= 1

    with _LIVE_LOCK:
        count = max(0, min(WORKERS, len(runnable), MAX_LIVE_THREADS - _LIVE))
        _LIVE += count
    threads: list[threading.Thread] = []
    for started in range(count):
        thread = threading.Thread(target=work, name="remote-probe", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            # The host is out of threads: give back the share that never started, run with what did, and leave the
            # probes nobody picks up as unfinished.
            with _LIVE_LOCK:
                _LIVE -= count - started
            break
        threads.append(thread)
    for thread in threads:
        thread.join(None if deadline is None else max(0.0, deadline - time.monotonic()))
    with lock:
        # What finished by the deadline is the answer; a probe that is still running, and one that starts later, is
        # not, whatever it returns after this point.
        pending.clear()
        snapshot = {name: outcome for name, (outcome, at) in finished.items() if deadline is None or at <= deadline}
        finished.clear()
        return snapshot, set(started_names)


def _same_service(origin: urllib.parse.SplitResult, target: urllib.parse.SplitResult) -> bool:
    """True when a redirect keeps the origin's scheme and port, or is the usual upgrade from default http (80) to
    default https (443); a port of its own choosing, a downgrade, or http on 443 and https on 80 is another service."""
    before, after = _effective_port(origin), _effective_port(target)
    if origin.scheme == target.scheme:
        return before == after
    return (origin.scheme, before, target.scheme, after) == ("http", 80, "https", 443)


def _shown(url: str) -> str:
    """The URL as it is reported: no user information, query or fragment, which could carry a credential."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    return (
        f"{parts.scheme}://{f'[{host}]' if ':' in host else host}{f':{parts.port}' if parts.port else ''}{parts.path}"
    )


def _unfinished_reason(budget: float | None) -> str:
    if budget is None:
        return "was not run: too many earlier probes are still stuck"
    return f"did not finish within the pass budget of {budget:g}s (or too many earlier probes are still stuck)"


class _FetchError(Exception):
    """A fetch that did not produce a response; the message is what the row says."""


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._@/-]{0,127}\Z")
_LIVE = 0
_LIVE_LOCK = threading.Lock()
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}\Z")
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_RECORD_TYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"})
_KINDS = {
    "dns": (("name", "server", "tcp", "type"), _build_dns),
    "http": (("auth", "cert_days", "expect_status", "url"), _build_http),
    "ping": (("host",), _build_ping),
    "tcp": (("host", "port"), _build_tcp),
    "udp": (("expect_reply", "host", "payload_hex", "port"), _build_udp),
}
