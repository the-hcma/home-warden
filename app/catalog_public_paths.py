"""The locations of a proxy vhost that exposes only some paths (`public_paths`, #432)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

Directive = dict[str, Any]

# nginx matches a location on the normalised path but, with no URI on `proxy_pass`, forwards the raw request line. A raw
# path with a dot segment or an empty segment (`/admin/../key`, `//key`, `/derp/..;/x`) would so reach the backend as
# written, where a backend that routes on the raw string could serve something that was not listed. Such a request is
# refused up front. So is a backslash, a `#` or any percent escape in the path (`/derp/..\admin`, `/key#extra`,
# `/derp/%252e%252e%252fadmin`, `/%6bey`): nginx decodes an escape or stops at a `#` to match a location but forwards
# the path as written, and a backend that treats a backslash as a separator, reads the `#` as a fragment or decodes
# twice would otherwise leave the allowlist. Escapes in the query string stay.
_UNNORMALISED_PATH = r"^[^?]*(\x5c|%|#|(/|%2f)(/|%2f)|(/|%2f)(\.|%2e){1,2}(/|%2f|\?|;|%3b|$))"

_PUBLIC_PATH_CHARS = re.compile(r"[A-Za-z0-9._~:@+=/-]+")


def public_path_problem(path: object) -> str | None:
    """Why `path` cannot be a `public_paths` entry, or None. The one rule the validator and the renderer share.

    The character set keeps a regex or named-location modifier (`~^/`, `@x`) from being read by nginx as anything but
    a literal path, and no `.`/`..`/empty segment means nginx's own normalisation cannot move a request onto a path
    that was not listed.
    """
    if not isinstance(path, str):
        return "must be a string"
    if (
        not path.startswith("/")
        or "//" in path
        or not _PUBLIC_PATH_CHARS.fullmatch(path)
        or any(part in {".", ".."} for part in path.split("/"))
    ):
        return "must be an absolute path of letters, digits and . _ ~ : @ + = - / with no '..' and no empty segment"
    if path == "/":
        return "'/' would expose every path"
    return None


def nested_prefix_problem(paths: list[str]) -> str | None:
    """A prefix entry inside another prefix entry (`/a/` and `/a/b/`), which nginx would answer with a redirect."""
    prefixes = [path for path in paths if path.endswith("/")]
    for path in prefixes:
        if any(other != path and path.startswith(other) for other in prefixes):
            return f"entry {path!r} lies inside another listed prefix; list the outer prefix only"
    return None


_MAX_PORT = 2**16 - 1
_HOSTNAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.?")


def upstream_problem(service: dict) -> str | None:
    """Why `upstream` could not be a plain `scheme://host:port`, or None. `proxy_pass http://<host>:<port>` is built
    from these fields with no path, so a host such as `127.0.0.1/admin?` or a port such as `8080/admin?` would send a
    listed path somewhere else; the renderer reads a catalog that skipped the validator, so it checks them too."""
    upstream = service.get("upstream")
    if not isinstance(upstream, dict):
        return "upstream must be an object"
    if upstream.get("scheme", "http") not in ("http", "https"):
        return "upstream.scheme must be http or https"
    port = upstream.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= _MAX_PORT:
        return "upstream.port must be an integer from 1 to 65535"
    host = upstream.get("host")
    if not isinstance(host, str) or not host:
        return "upstream.host must be a non-empty string"
    try:
        if "%" in host:  # a scoped IPv6 address (`fe80::1%eth0`) is not a valid nginx upstream host
            raise ValueError(host)
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.fullmatch(host):
            return f"upstream.host {host!r} must be a hostname or an unbracketed IP address"
    return None


def _checked_paths(service: dict) -> list[str]:
    """The `public_paths` entries of `service`, or a ValueError for anything that could widen the vhost."""
    name = service.get("name", "<unnamed>")
    paths = service.get("public_paths")
    if service.get("kind") != "proxy":
        raise ValueError(f"public_paths is only valid for kind 'proxy' (service {name!r})")
    if not isinstance(paths, list) or not paths:
        raise ValueError(f"public_paths must be a non-empty list (service {name!r})")
    upstream_issue = upstream_problem(service)
    if upstream_issue is not None:
        raise ValueError(f"public_paths needs a plain upstream: {upstream_issue} (service {name!r})")
    if service["upstream"].get("path", "/") != "/":
        raise ValueError(f"public_paths needs upstream.path '/' (service {name!r})")
    for path in paths:
        problem = public_path_problem(path)
        if problem is not None:
            raise ValueError(f"public_paths entry {path!r} {problem} (service {name!r})")
    exact = [path.rstrip("/") if path.endswith("/") else path for path in paths]
    if len(set(exact)) != len(exact):
        raise ValueError(f"public_paths lists a path twice, with or without its slash (service {name!r})")
    nested = nested_prefix_problem(paths)
    if nested is not None:
        raise ValueError(f"public_paths {nested} (service {name!r})")
    return list(paths)


def public_path_locations(
    service: dict,
    ctx: object,
    directive: Callable[..., Directive],
    proxy_block: Callable[..., list[Directive]],
) -> list[Directive]:
    """The server-level directives of a vhost that exposes only some paths (`public_paths`, #432).

    A request whose raw path has a dot or empty segment, a backslash, a `#` or a percent escape is refused first.
    Then one location per entry: an entry ending in `/` is a prefix (`/derp/`, with an exact `location = /derp`
    answering 404 because nginx would otherwise redirect it), any other entry is an exact path (`/ts2021`). Last
    comes a `location /` that answers 404 itself. An empty or missing list is an error here, never an unrestricted
    vhost. `proxy_block(service, ctx, pass_uri=False)` builds the proxy directives; the request path passes through
    unchanged, which an exact location would otherwise replace.
    """
    paths = _checked_paths(service)
    locations: list[Directive] = [
        directive(
            "if",
            args=["$request_uri", "~*", _UNNORMALISED_PATH],
            block=[directive("return", args=["404"])],
        )
    ]
    for path in paths:
        proxy = proxy_block(service, ctx, pass_uri=False)
        if path.endswith("/"):
            bare = path.rstrip("/")
            locations.append(directive("location", args=["=", bare], block=[directive("return", args=["404"])]))
            locations.append(directive("location", args=[path], block=proxy))
        else:
            locations.append(directive("location", args=["=", path], block=proxy))
    locations.append(directive("location", args=["/"], block=[directive("return", args=["404"])]))
    return locations
