"""The locations of a proxy vhost that exposes only some paths (`public_paths`, #432)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

Directive = dict[str, Any]


def public_path_locations(
    service: dict,
    ctx: object,
    directive: Callable[..., Directive],
    proxy_block: Callable[..., list[Directive]],
) -> list[Directive]:
    """One location per `public_paths` entry, then a `location /` that answers 404 itself.

    An entry ending in `/` is a prefix (`/derp/`), any other entry is an exact path (`/ts2021`). For a prefix, an
    exact `location = /derp` answers 404 too, because nginx would otherwise redirect `/derp` to `/derp/`. An empty
    or missing list is an error here, never an unrestricted vhost. `proxy_block(service, ctx, pass_uri=False)` builds
    the proxy directives; the request path passes through unchanged, which an exact location would otherwise replace.
    """
    paths = service.get("public_paths")
    if not isinstance(paths, list) or not paths:
        raise ValueError(f"public_paths must be a non-empty list (service {service.get('name', '<unnamed>')!r})")
    name = service.get("name", "<unnamed>")
    if (service.get("upstream") or {}).get("path", "/") != "/":
        raise ValueError(f"public_paths needs upstream.path '/' (service {name!r})")
    exact = [path.rstrip("/") if path.endswith("/") else path for path in paths]
    if len(set(exact)) != len(exact):
        raise ValueError(f"public_paths lists a path twice, with or without its slash (service {name!r})")
    locations: list[Directive] = []
    for path in paths:
        if path.endswith("/"):
            locations.append(
                directive("location", args=["=", path.rstrip("/")], block=[directive("return", args=["404"])])
            )
            locations.append(directive("location", args=[path], block=proxy_block(service, ctx, pass_uri=False)))
        else:
            locations.append(directive("location", args=["=", path], block=proxy_block(service, ctx, pass_uri=False)))
    locations.append(directive("location", args=["/"], block=[directive("return", args=["404"])]))
    return locations
