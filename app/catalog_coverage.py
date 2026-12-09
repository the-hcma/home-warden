"""Compare the nginx config the front door serves with the service catalog (#335).

Health checks walk the catalog. A `server_name` or stream listen that exists only in the
hand-edited nginx config is invisible: no row, no upstream probe, no alert. This check
names those omissions. It does not invent catalog entries and it does not probe the
backend; a person adds the entry, and the existing dimensions take over from there.
"""

from __future__ import annotations

import glob
import ipaddress
import os
from pathlib import Path
from typing import Any

from app.catalog_checks import CheckResult
from app.catalog_health_settings import nginx_conf_readable

# Not a hostname `_exact_hostname` accepts (`<` is not a label character). The config-level
# skip, all-clear and "cannot read" rows use it, so `server_name nginx` stays a missing name.
CONFIG_COVERAGE_SERVICE = "<nginx>"


def check_coverage(catalog: dict, nginx_conf: Path | None) -> list[CheckResult]:
    """One result per served name the catalog does not already check.

    `nginx_conf is None` (no `HOME_NGINX_CONF` and neither default file exists) is a skip.
    A path that is not a file, or a config that cannot be read or parsed, is an error:
    an empty pass would hide the same omission this check exists to catch. crossplane's context
    check is left off: it rejects stream `server_name` and `set`, which nginx 1.28 allows, and
    that rejection would hide the listen ports. An include that
    returns to a file already being read is that kind of error, and so is a wildcard include
    whose directory cannot be listed. A wildcard that matches nothing is not. A relative
    include is resolved from the main config file, including one written inside an included
    file. The catch-all
    `server_name _`, an empty name, a regex (`~…`), a wildcard (`*.example.com`, `.example.com`)
    and an IP address are not catalog services. A single-label name is, including `nginx` and a
    numeric label such as `12345`, and so is an underscore inside a label. Comparison ignores case.
    A single trailing root dot is not part of
    the name on either side, so `app.example.com.` is `app.example.com`. The skip and all-clear rows are
    named `<nginx>`, which cannot collide with that name.
    An exact hostname brought in by `include` counts, in the context (`http` or `stream`)
    of the directive that included it. A stream `listen` range counts as every port in it.
    """
    if nginx_conf is None:
        return [CheckResult(CONFIG_COVERAGE_SERVICE, "coverage", "skip", "no served nginx config to compare")]
    if not nginx_conf_readable(nginx_conf):
        raise FileNotFoundError(f"served nginx config not found: {nginx_conf}")

    try:
        config = _parsed_nginx(nginx_conf)
    except OSError as e:
        raise ValueError(f"cannot read {nginx_conf}: {e}") from e

    names: dict[str, str] = {}
    ports: set[int] = set()
    _walk_directives(config[0].get("parsed") or [], "", config, names, ports, set(), 0)

    catalog_names: set[str] = set()
    for service in catalog.get("services") or []:
        if not isinstance(service, dict):
            continue
        server_name = service.get("server_name")
        if isinstance(server_name, str) and server_name:
            catalog_names.add(_without_root_dot(server_name).casefold())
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

    The catch-all `_`, an empty name, a regex, a wildcard and an IP address are not catalog
    services. A single label such as `localhost` or `12345` is, and so is an underscore inside a label.
    """
    if not name or name == "_" or name.startswith(("~", ".", "*")) or "*" in name or _ip_literal(name):
        return False
    labels = name.split(".")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not all(character.isalnum() or character in "-_" for character in label):
            return False
    return True


def _ip_literal(name: str) -> bool:
    """True when `name` is an IP address. A numeric label such as `12345` is not one."""
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _listen_ports(args: list[str]) -> set[int]:
    """Ports from a `listen` argument (`8883`, `127.0.0.1:8883`, `[::]:8883`, `8883-8884`).

    A unix socket yields nothing. A range includes both ends.
    """
    if not args:
        return set()
    token = args[0]
    if token.startswith("unix:"):
        return set()
    if token.startswith("["):
        if "]:" not in token:
            return set()
        port_text = token.rsplit("]:", 1)[1]
    elif ":" in token:
        port_text = token.rsplit(":", 1)[1]
    else:
        port_text = token
    return _ports_in(port_text)


def _main_config_dir(files: list[dict[str, Any]]) -> str:
    """Directory a relative `include` is resolved from: the main config file's.

    nginx resolves every relative include from that directory, including one written inside an
    included file. An empty dirname means the main path was relative.
    """
    root = files[0].get("file") if files else None
    if isinstance(root, str) and root:
        return os.path.dirname(root)
    return ""


def _parsed_nginx(path: Path) -> list[dict[str, Any]]:
    """crossplane's parse of `path`, including files it pulled in via `include`.

    Context checks are off. crossplane's table rejects stream `server_name` and `set`, which
    nginx 1.28 allows, and that failure would hide every listen port in the file.
    Raises ValueError when it did not parse.
    """
    import crossplane

    parsed = crossplane.parse(str(path), check_ctx=False)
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


def _ports_in(port_text: str) -> set[int]:
    """One port, or every port in `start-end`. Anything else is no port."""
    bounds = port_text.split("-")
    if len(bounds) > 2 or not bounds or any(not bound.isdigit() for bound in bounds):
        return set()
    start = int(bounds[0])
    end = int(bounds[-1])
    if not 1 <= start <= end <= 65535:
        return set()
    return set(range(start, end + 1))


def _require_include_listable(pattern: str) -> None:
    """Raise ValueError when a wildcard include's directory cannot be listed.

    A pattern that matches nothing is left alone. glob reports a directory it cannot read as no
    matches, which would hide names nginx still serves.
    """
    if not glob.has_magic(pattern):
        return
    directory, name = os.path.split(pattern)
    if glob.has_magic(directory):
        _require_include_listable(directory)
        for match in glob.glob(directory):
            if not os.path.isdir(match):
                continue
            # A plain final component still has to be looked up inside each match.
            child = os.path.join(match, name if glob.has_magic(name) else "*")
            _require_include_listable(child)
        return
    target = directory or "."
    try:
        with os.scandir(target) as entries:
            for _entry in entries:
                pass
    except FileNotFoundError:
        return
    except OSError as e:
        raise ValueError(f"cannot list include {pattern}: {e}") from e


def _walk_directive_list(
    directives: list[Any],
    context: str,
    files: list[dict[str, Any]],
    names: dict[str, str],
    ports: set[int],
    active: set[int],
) -> None:
    root_dir = _main_config_dir(files)
    for directive in directives:
        if not isinstance(directive, dict):
            continue
        kind = directive.get("directive")
        block = directive.get("block")
        if kind == "include":
            for arg in directive.get("args") or []:
                if not isinstance(arg, str):
                    continue
                pattern = arg if os.path.isabs(arg) else os.path.join(root_dir, arg)
                _require_include_listable(pattern)
            for index in directive.get("includes") or []:
                if not isinstance(index, int) or not 0 <= index < len(files):
                    raise ValueError(f"include points at config entry {index}, which is not in the parse")
                included = files[index].get("parsed") or []
                _walk_directives(included, context, files, names, ports, active, index)
            continue
        if kind == "http" and isinstance(block, list):
            _walk_directive_list(block, "http", files, names, ports, active)
        elif kind == "stream" and isinstance(block, list):
            _walk_directive_list(block, "stream", files, names, ports, active)
        elif kind == "server" and isinstance(block, list) and context == "http":
            _walk_directive_list(block, "http-server", files, names, ports, active)
        elif kind == "server" and isinstance(block, list) and context == "stream":
            _walk_directive_list(block, "stream-server", files, names, ports, active)
        elif kind == "server_name" and context == "http-server":
            for arg in directive.get("args") or []:
                if not isinstance(arg, str):
                    continue
                hostname = _without_root_dot(arg)
                if hostname.casefold() not in names and _exact_hostname(hostname):
                    names[hostname.casefold()] = hostname
        elif kind == "listen" and context == "stream-server":
            args = directive.get("args") or []
            ports.update(_listen_ports([arg for arg in args if isinstance(arg, str)]))


def _walk_directives(
    directives: list[Any],
    context: str,
    files: list[dict[str, Any]],
    names: dict[str, str],
    ports: set[int],
    active: set[int],
    file_index: int,
) -> None:
    """Collect http `server_name`s and stream `listen` ports from one included file.

    `include` keeps the context of the directive that included it. `active` is the include chain
    still being read: the same file may be included again once this visit finishes, and a file
    that includes itself (or a file already on the chain) is an error instead of a RecursionError.
    """
    if file_index in active:
        included = files[file_index].get("file") or file_index
        raise ValueError(f"include cycle through {included}")
    active.add(file_index)
    try:
        _walk_directive_list(directives, context, files, names, ports, active)
    finally:
        active.discard(file_index)


def _without_root_dot(name: str) -> str:
    """`app.example.com.` is the same hostname as `app.example.com`. A doubled dot is left as written."""
    if len(name) > 1 and name.endswith(".") and not name.endswith(".."):
        return name[:-1]
    return name
