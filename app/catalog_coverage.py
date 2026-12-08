"""Compare the nginx config the front door serves with the service catalog (#335).

Health checks walk the catalog. A `server_name` or stream listen that exists only in the
hand-edited nginx config is invisible: no row, no upstream probe, no alert. This check
names those omissions. It does not invent catalog entries and it does not probe the
backend; a person adds the entry, and the existing dimensions take over from there.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.catalog_checks import CheckResult

# Not a hostname `_exact_hostname` accepts (`<` is not a label character). The config-level
# skip, all-clear and "cannot read" rows use it, so `server_name nginx` stays a missing name.
CONFIG_COVERAGE_SERVICE = "<nginx>"


def check_coverage(catalog: dict, nginx_conf: Path | None) -> list[CheckResult]:
    """One result per served name the catalog does not already check.

    `nginx_conf is None` (no `HOME_NGINX_CONF` and neither default file exists) is a skip.
    A path that is not a file, or a config that cannot be read or parsed, is an error:
    an empty pass would hide the same omission this check exists to catch. The catch-all
    `server_name _`, an empty name, a regex (`~…`), a wildcard (`*.example.com`, `.example.com`)
    and an IP literal are not catalog services. A single-label name is, including `nginx`, and so
    is an underscore inside a label. Comparison ignores case. The skip and all-clear rows are
    named `<nginx>`, which cannot collide with that name.
    An exact hostname brought in by `include` counts, in the context (`http` or `stream`)
    of the directive that included it.
    """
    if nginx_conf is None:
        return [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare")]
    if not nginx_conf.is_file():
        raise FileNotFoundError(f"served nginx config not found: {nginx_conf}")

    try:
        config = _parsed_nginx(nginx_conf)
    except OSError as e:
        raise ValueError(f"cannot read {nginx_conf}: {e}") from e

    names: dict[str, str] = {}
    ports: set[int] = set()
    _walk_directives(config[0].get("parsed") or [], "", config, names, ports)

    catalog_names: set[str] = set()
    for service in catalog.get("services") or []:
        if not isinstance(service, dict):
            continue
        server_name = service.get("server_name")
        if isinstance(server_name, str) and server_name:
            catalog_names.add(server_name.casefold())
    catalog_ports = {
        stream.get("listen_port")
        for stream in catalog.get("streams") or []
        if isinstance(stream, dict) and isinstance(stream.get("listen_port"), int)
    }

    results: list[CheckResult] = []
    for key in sorted(set(names) - catalog_names):
        name = names[key]
        results.append(
            CheckResult(
                name,
                "coverage",
                "fail",
                f"{name} is served by nginx and is not in the catalog, so cert, DNS and upstream are not checked",
            )
        )
    for port in sorted(ports - catalog_ports):
        results.append(
            CheckResult(
                f"stream:{port}",
                "coverage",
                "fail",
                f"stream listen {port} is served by nginx and is not in the catalog",
            )
        )
    if not results:
        results.append(
            CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "ok", "every name nginx serves is in the catalog")
        )
    return results


def _exact_hostname(name: str) -> bool:
    """True for a hostname a catalog `server_name` can name exactly.

    The catch-all `_`, an empty name, a regex, a wildcard and an IP literal are not catalog
    services. A single label such as `localhost` is, and so is an underscore inside a label.
    """
    if not name or name == "_" or name.startswith(("~", ".", "*")) or "*" in name:
        return False
    labels = name.split(".")
    if all(label.isdigit() for label in labels):
        return False
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not all(character.isalnum() or character in "-_" for character in label):
            return False
    return True


def _listen_port(args: list[str]) -> int | None:
    """The port from a `listen` argument (`8883`, `127.0.0.1:8883`, `[::]:8883`). None for a unix socket."""
    if not args:
        return None
    token = args[0]
    if token.startswith("unix:"):
        return None
    if token.startswith("["):
        if "]:" not in token:
            return None
        port_text = token.rsplit("]:", 1)[1]
    elif ":" in token:
        port_text = token.rsplit(":", 1)[1]
    else:
        port_text = token
    if not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return port


def _parsed_nginx(path: Path) -> list[dict[str, Any]]:
    """crossplane's parse of `path`, including files it pulled in via `include`.

    Raises ValueError when it did not parse.
    """
    import crossplane

    parsed = crossplane.parse(str(path))
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        detail = parsed.get("errors") if isinstance(parsed, dict) else parsed
        raise ValueError(f"cannot parse {path}: {detail}")
    config = parsed.get("config")
    if not isinstance(config, list) or not config:
        raise ValueError(f"cannot parse {path}: no config")
    for entry in config:
        if not isinstance(entry, dict) or entry.get("status") != "ok":
            raise ValueError(f"cannot parse {path}: {entry}")
    return config


def _walk_directives(
    directives: list[Any],
    context: str,
    files: list[dict[str, Any]],
    names: dict[str, str],
    ports: set[int],
) -> None:
    """Collect http `server_name`s and stream `listen` ports.

    `include` keeps the context of the directive that included it.
    """
    for directive in directives:
        if not isinstance(directive, dict):
            continue
        kind = directive.get("directive")
        block = directive.get("block")
        if kind == "include":
            for index in directive.get("includes") or []:
                if not isinstance(index, int) or not 0 <= index < len(files):
                    raise ValueError(f"include points at config entry {index}, which is not in the parse")
                included = files[index].get("parsed") or []
                _walk_directives(included, context, files, names, ports)
            continue
        if kind == "http" and isinstance(block, list):
            _walk_directives(block, "http", files, names, ports)
        elif kind == "stream" and isinstance(block, list):
            _walk_directives(block, "stream", files, names, ports)
        elif kind == "server" and isinstance(block, list) and context == "http":
            _walk_directives(block, "http-server", files, names, ports)
        elif kind == "server" and isinstance(block, list) and context == "stream":
            _walk_directives(block, "stream-server", files, names, ports)
        elif kind == "server_name" and context == "http-server":
            for arg in directive.get("args") or []:
                if isinstance(arg, str) and arg.casefold() not in names and _exact_hostname(arg):
                    names[arg.casefold()] = arg
        elif kind == "listen" and context == "stream-server":
            args = directive.get("args") or []
            port = _listen_port([arg for arg in args if isinstance(arg, str)])
            if port is not None:
                ports.add(port)
