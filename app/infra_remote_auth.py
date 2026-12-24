"""The credential of an http remote probe, kept on the probing host and never in the served-config repository (#423).

A probe may name `auth: {basic_file: /absolute/path}` or `auth: {digest_file: /absolute/path}`. The file holds one
line, `user:password`, belongs to the account that runs the probe and is mode 0600 (nothing for the group or others).
It is read on every probe, never cached, and nothing here puts its contents, or any part of them, in a message: a
failure names the file and what is wrong with it.

The credential goes only to the probe's own URL: the caller follows a redirect only within the declared host and port,
and this module refuses to send it over plain http unless every address of the host is private, loopback or link-local.
"""

from __future__ import annotations

import base64
import errno
import http.client
import ipaddress
import os
import socket
import stat
import time

MAX_CREDENTIAL_BYTES = 1024
MAX_PATH_CHARS = 4096


class CredentialError(Exception):
    """A credential that cannot be used; the message says what is wrong and never quotes the file's contents."""


def basic_header(path: str) -> str:
    """The HTTP basic `Authorization` value for the credential file at `path`, or a `CredentialError`."""
    user, password = read_login(path)
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")


def read_login(path: str) -> tuple[str, str]:
    """`(user, password)` from the credential file at `path`, or a `CredentialError` saying why not."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise CredentialError("does not exist") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CredentialError("is a symbolic link, which is not followed") from exc
        raise CredentialError(f"cannot be opened ({type(exc).__name__})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError("is not a regular file")
        if info.st_uid != os.geteuid():
            raise CredentialError("is not owned by the account that runs the probe")
        if info.st_mode & 0o077:
            raise CredentialError("grants access to its group or others (it must be mode 0600)")
        data = os.read(fd, MAX_CREDENTIAL_BYTES + 1)
    except OSError as exc:
        raise CredentialError(f"cannot be read ({type(exc).__name__})") from exc
    finally:
        os.close(fd)
    if len(data) > MAX_CREDENTIAL_BYTES:
        raise CredentialError(f"is larger than {MAX_CREDENTIAL_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CredentialError("is not UTF-8 text") from exc
    text = text.rstrip("\r\n")
    if not text.strip():
        raise CredentialError("is empty")
    if "\n" in text or "\r" in text:
        raise CredentialError("must hold one line, user:password")
    user, separator, password = text.partition(":")
    if not separator or not user:
        raise CredentialError("must hold one line, user:password")
    return user, password


def private_endpoints(host: str, port: int) -> list[tuple]:
    """Every `getaddrinfo` result for `host`, when all of them are private, loopback or link-local; else an error.

    The results keep their socket addresses whole (an IPv6 link-local one carries its scope), and `PrivateConnection`
    connects to exactly these, so the name is resolved once and the connection goes where the check looked."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise CredentialError(f"{host} cannot be resolved ({type(exc).__name__})") from exc
    if not infos or not all(_is_private(str(info[4][0])) for info in infos):
        raise CredentialError(f"{host} is not a private address, so the login is not sent over http")
    return list(infos)


class PrivateConnection(http.client.HTTPConnection):
    """A plain http connection that tries only the already checked addresses, in order, until one accepts."""

    def __init__(self, host: str, port: int, timeout: float, endpoints: list[tuple]) -> None:
        super().__init__(host, port, timeout=timeout)
        self._endpoints = endpoints
        self._budget = timeout

    def connect(self) -> None:
        # One deadline for the whole connect, shared by every address, so a name with many unreachable addresses
        # cannot hold the probe longer than its timeout.
        deadline = time.monotonic() + self._budget
        last: OSError | None = None
        for family, socktype, proto, _canonical, sockaddr in self._endpoints:
            left = deadline - time.monotonic()
            if left <= 0:
                raise last or TimeoutError("timed out")
            sock = None
            try:
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(left)
                sock.connect(sockaddr)
                sock.settimeout(self._budget)
            except OSError as exc:
                last = exc
                if sock is not None:
                    sock.close()
                continue
            self.sock = sock
            return
        raise last or OSError("no address to connect to")


def validate_auth(auth: object, scheme: str, hostname: str) -> str | None:
    """Why an `auth` setting is not acceptable, or None. Offline: nothing is read or resolved."""
    if not isinstance(auth, dict) or len(auth) != 1 or not set(auth) <= {"basic_file", "digest_file"}:
        return "`auth` must be a mapping with only `basic_file` or `digest_file` (the login stays on the probing host)"
    (kind,) = auth
    path = auth[kind]
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_PATH_CHARS
        or "\0" in path
        or not os.path.isabs(path)
        or os.path.normpath(path) != path
        or path.startswith("//")
    ):
        return f"`auth.{kind}` must be an absolute path in plain form (no `..`, `.`, doubled or trailing slash)"
    if scheme == "http" and _is_literal(hostname) and not _is_private(hostname):
        return "a login is sent over http only to a private address, use https for this one"
    return None


def _is_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


def _is_private(address: str) -> bool:
    """Private (RFC 1918, unique local), loopback or link-local, and nothing else (not a documentation or reserved
    range, which `ipaddress.is_private` also counts)."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in network for network in _PRIVATE_NETWORKS if network.version == ip.version)


_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(text)
    for text in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "::1/128",
        "fe80::/10",
    )
)
