"""`public_paths` (#432): a proxy vhost that exposes only the listed paths and answers 404 for the rest itself."""

from __future__ import annotations

from pathlib import Path

import crossplane
import pytest

from app.catalog_crud import CatalogValidationError, validate_service
from app.catalog_render import RenderContext, render_catalog


def _service(**overrides: object) -> dict:
    service: dict = {
        "name": "mesh",
        "server_name": "mesh.example.com",
        "kind": "proxy",
        "upstream": {"scheme": "http", "host": "127.0.0.1", "port": 8080, "path": "/"},
        "websocket": True,
        "public_paths": ["/ts2021", "/key", "/derp/"],
    }
    service.update(overrides)
    return service


def _server_locations(rendered: str, tmp_path: Path) -> list[tuple[list[str], list[dict]]]:
    conf = tmp_path / "nginx.conf"
    conf.write_text(rendered)
    parsed = crossplane.parse(str(conf), combine=True)
    assert parsed["status"] == "ok", parsed.get("errors")
    found: list[tuple[list[str], list[dict]]] = []

    def walk(directives: list[dict]) -> None:
        for directive in directives:
            if directive["directive"] == "location":
                found.append((directive["args"], directive["block"]))
            if "block" in directive:
                walk(directive["block"])

    walk(parsed["config"][0]["parsed"])
    return found


def _render(tmp_path: Path, **overrides: object) -> str:
    return render_catalog({"services": [_service(**overrides)]}, RenderContext(certs_live_dir=tmp_path))


def test_each_path_is_its_own_location_and_everything_else_is_404(tmp_path: Path) -> None:
    locations = _server_locations(_render(tmp_path), tmp_path)
    assert [args for args, _ in locations] == [["=", "/ts2021"], ["=", "/key"], ["=", "/derp"], ["/derp/"], ["/"]]
    slashless = dict((tuple(args), block) for args, block in locations)[("=", "/derp")]
    assert [(d["directive"], d["args"]) for d in slashless] == [("return", ["404"])]
    catch_all = locations[-1][1]
    assert [d["directive"] for d in catch_all] == ["return"]
    assert catch_all[0]["args"] == ["404"]


def test_a_listed_location_proxies_without_rewriting_the_request_path(tmp_path: Path) -> None:
    locations = _server_locations(_render(tmp_path), tmp_path)
    for args, block in [loc for loc in locations[:-1] if loc[0] != ["=", "/derp"]]:
        by_name = {d["directive"]: d["args"] for d in block}
        assert by_name["proxy_pass"] == ["http://127.0.0.1:8080"], args
        assert by_name["proxy_http_version"] == ["1.1"]
        assert by_name["proxy_read_timeout"] == ["1h"]
        assert by_name["proxy_set_header"] is not None


def test_the_token_header_is_still_cleared_in_every_listed_location(tmp_path: Path) -> None:
    for args, block in _server_locations(_render(tmp_path), tmp_path)[:-1]:
        if args == ["=", "/derp"]:
            continue
        cleared = [d["args"] for d in block if d["directive"] == "proxy_set_header"]
        assert ["X-Warden-Proxy-Token", ""] in cleared


def test_a_service_without_public_paths_renders_as_before(tmp_path: Path) -> None:
    rendered = _render(tmp_path, public_paths=None)
    locations = _server_locations(rendered, tmp_path)
    assert [args for args, _ in locations] == [["/"]]
    assert "proxy_read_timeout" not in rendered


@pytest.mark.parametrize(
    "paths",
    [
        [],
        "/key",
        ["/key", "/key"],
        ["/key", "/key/"],
        ["key"],
        ["/"],
        ["//key"],
        ["/a//b"],
        ["/../etc"],
        ["/a/./b"],
        ["/key;x"],
        ["/key x"],
        ["/key{"],
        ['/key"'],
        ["/key?x=1"],
        ["/key#x"],
        ["/key\\x"],
        [1],
    ],
)
def test_malformed_public_paths_are_refused(paths: object) -> None:
    with pytest.raises(CatalogValidationError):
        validate_service(_service(public_paths=paths))


def test_public_paths_need_a_proxy_service_and_a_plain_upstream_path() -> None:
    with pytest.raises(CatalogValidationError, match="only valid for kind 'proxy'"):
        validate_service(
            {
                "name": "s",
                "server_name": "s.example.com",
                "kind": "static",
                "static": {"root": "/srv/s"},
                "public_paths": ["/a"],
            }
        )
    with pytest.raises(CatalogValidationError, match="upstream.path"):
        validate_service(_service(upstream={"host": "127.0.0.1", "port": 8080, "path": "/app/"}))


def test_a_valid_entry_passes_validation() -> None:
    assert validate_service(_service())["public_paths"] == ["/ts2021", "/key", "/derp/"]


@pytest.mark.parametrize("paths", [[], None])
def test_the_renderer_refuses_an_empty_list_instead_of_exposing_the_whole_backend(
    tmp_path: Path, paths: object
) -> None:
    service = _service()
    service["public_paths"] = paths
    if paths is None:
        # an explicit null is the same as no field: the vhost renders as an ordinary proxy
        assert [
            a
            for a, _ in _server_locations(
                render_catalog({"services": [service]}, RenderContext(certs_live_dir=tmp_path)), tmp_path
            )
        ] == [["/"]]
        return
    with pytest.raises(ValueError, match="non-empty list"):
        render_catalog({"services": [service]}, RenderContext(certs_live_dir=tmp_path))


@pytest.mark.parametrize(
    "overrides",
    [{"public_paths": ["/key", "/key/"]}, {"upstream": {"host": "127.0.0.1", "port": 8080, "path": "/app/"}}],
)
def test_the_renderer_itself_refuses_what_the_validator_refuses(tmp_path: Path, overrides: dict) -> None:
    with pytest.raises(ValueError):
        render_catalog({"services": [_service(**overrides)]}, RenderContext(certs_live_dir=tmp_path))


def test_a_path_that_nginx_would_read_as_a_regex_or_named_location_is_refused_by_the_renderer_itself() -> None:
    from app.catalog_public_paths import public_path_locations

    for bad in ("~^/", "@x", "/a b", "/a/../b", "//x", "/"):
        service = _service(public_paths=[bad])
        with pytest.raises(ValueError, match="public_paths entry"):
            public_path_locations(service, None, lambda *a, **k: {}, lambda *a, **k: [])


def test_an_explicit_null_upstream_path_is_refused_like_the_renderer_does() -> None:
    service = _service(public_paths=["/key"])
    service["upstream"]["path"] = None
    with pytest.raises(CatalogValidationError):
        validate_service(service)


def test_a_prefix_inside_another_listed_prefix_is_refused_by_both_validator_and_renderer(tmp_path: Path) -> None:
    # nginx answers `/a/b` with a redirect once `location /a/b/` exists, so the pair cannot work as written.
    with pytest.raises(CatalogValidationError):
        validate_service(_service(public_paths=["/a/", "/a/b/"]))
    with pytest.raises(ValueError):
        _render(tmp_path, public_paths=["/a/", "/a/b/"])
    # an exact path under a prefix is fine: the exact location wins
    validate_service(_service(public_paths=["/a/", "/a/b"]))


def test_an_update_without_public_paths_keeps_the_stored_list() -> None:
    # The editor never sends the field, so this merge rule is what keeps a restricted vhost restricted.
    from app.catalog_crud import update_service

    catalog = {"services": [_service(public_paths=["/key"])]}
    updated = update_service(catalog, "mesh", {"server_name": "other.example.com"})
    assert updated["services"][0]["public_paths"] == ["/key"]
    assert updated["services"][0]["server_name"] == "other.example.com"


def test_the_renderer_refuses_public_paths_on_a_static_service(tmp_path: Path) -> None:
    service = {"name": "site", "server_name": "site.example.com", "kind": "static", "static": {"root": "/srv/site"}}
    service["public_paths"] = ["/only"]
    with pytest.raises(ValueError, match="only valid for kind 'proxy'"):
        render_catalog({"services": [service]}, RenderContext(certs_live_dir=tmp_path))


@pytest.mark.parametrize(
    "host", ["127.0.0.1/admin?", "h:1@x", "a b", "", "x/../y", "h#", "[::1]x", "[::1]", "::1]", "::1%]", "fe80::1%eth0"]
)
def test_an_upstream_host_that_could_redirect_proxy_pass_is_refused_by_validator_and_renderer(
    tmp_path: Path, host: str
) -> None:
    service = _service()
    service["upstream"]["host"] = host
    with pytest.raises(CatalogValidationError, match="upstream"):
        validate_service(service)
    with pytest.raises(ValueError, match="upstream"):
        render_catalog({"services": [service]}, RenderContext(certs_live_dir=tmp_path))


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "backend.internal", "backend.example.internal.", "headscale"])
def test_a_plain_hostname_or_ip_upstream_host_is_accepted(host: str) -> None:
    service = _service()
    service["upstream"]["host"] = host
    validate_service(service)


@pytest.mark.parametrize(
    "upstream",
    [
        {"scheme": "http", "host": "127.0.0.1", "port": "8080/admin?"},
        {"scheme": "http", "host": "127.0.0.1", "port": True},
        {"scheme": "http", "host": "127.0.0.1", "port": 0},
        {"scheme": "http", "host": "127.0.0.1", "port": 70000},
        {"scheme": "ftp", "host": "127.0.0.1", "port": 8080},
        "http://backend:8080",
        None,
    ],
)
def test_a_malformed_upstream_is_refused_cleanly_by_validator_and_renderer(tmp_path: Path, upstream: object) -> None:
    service = _service(upstream=upstream)
    with pytest.raises(CatalogValidationError, match="upstream"):
        validate_service(service)
    with pytest.raises(ValueError, match="upstream"):
        render_catalog({"services": [service]}, RenderContext(certs_live_dir=tmp_path))
