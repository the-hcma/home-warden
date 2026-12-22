"""Tests for app.catalog_render.

Covers the known fidelity gaps #45/#54's validation pass identified (IPv6
bracket notation, static exact-match root location, CRL, allow_cn), plus a
crossplane.parse() round-trip on every rendered config -- the same
directive-context/argument validation nginx itself does, giving a real
syntax check without needing a local nginx binary. See #54.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import crossplane
import pytest

from app.catalog_render import RenderContext, build_catalog_config, render_catalog

EXAMPLE_CATALOG_PATH = Path(__file__).resolve().parent.parent.parent / "services.json.example"


def _nginx_unescape_token(text: str) -> str:
    """Collapse the escape sequences nginx's config-file lexer
    (ngx_conf_read_token) recognizes in a bare (unquoted) token --
    `\\\\` -> `\\`, `\\"` -> `"`, `\\'` -> `'`, `\\t`/`\\r`/`\\n` -> the
    corresponding control character -- leaving every other `\\X` sequence
    untouched. nginx applies this *before* handing a regex argument to
    pcre2_compile(), so tests that assert against Python's `re` module
    (which has no such collapsing step) must replicate it first or they
    validate a different string than the one nginx actually compiles."""
    out: list[str] = []
    i = 0
    replacements = {"\\": "\\", '"': '"', "'": "'", "t": "\t", "r": "\r", "n": "\n"}
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in replacements:
            out.append(replacements[text[i + 1]])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _parse_ok(rendered: str, tmp_path: Path) -> None:
    conf_path = tmp_path / "nginx.conf"
    conf_path.write_text(rendered)
    result = crossplane.parse(str(conf_path), combine=True)
    assert result["status"] == "ok", result.get("errors")


def _listen_args_for_server_name(rendered: str, tmp_path: Path, server_name: str) -> list[list[str]]:
    """Return every `listen` directive's args, in order, for the server
    block whose `server_name` matches, by walking the parsed config tree
    rather than a substring search that could match a *different* server
    block's own `listen`/`server_name` lines depending on rendering order."""
    conf_path = tmp_path / "nginx.conf"
    conf_path.write_text(rendered)
    parsed = crossplane.parse(str(conf_path), combine=True)
    for http in parsed["config"][0]["parsed"]:
        if http["directive"] != "http":
            continue
        for server in http["block"]:
            if server["directive"] != "server":
                continue
            if any(d["directive"] == "server_name" and d["args"] == [server_name] for d in server["block"]):
                return [d["args"] for d in server["block"] if d["directive"] == "listen"]
    raise AssertionError(f"no server block found with server_name {server_name!r}")


def _proxy_service(name: str = "svc", **overrides) -> dict:
    service = {
        "name": name,
        "server_name": f"{name}.example.com",
        "kind": "proxy",
        "upstream": {"scheme": "http", "host": "backend.internal", "port": 8080, "path": "/"},
    }
    service.update(overrides)
    return service


def test_allow_cidrs_render_allow_then_deny_all(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(allow_cidrs=["10.0.0.0/24", "192.168.1.0/24"])]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "allow 10.0.0.0/24;" in rendered
    assert "allow 192.168.1.0/24;" in rendered
    assert "deny all;" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_builds_map_block_and_if_gate(tmp_path: Path) -> None:
    catalog = {
        "services": [
            _proxy_service(
                client_cert={
                    "mode": "required",
                    "ca_bundle": "/tmp/ca.pem",
                    "allow_cn": ["alice"],
                }
            )
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "map $ssl_client_s_dn $allow_0_svc_cn {" in rendered
    # The map's fallback entry is what makes the gate fail *closed* -- a
    # DN matching no allowlist entry (including a cert-less request's
    # empty $ssl_client_s_dn) must map to 0, not 1, or the allowlist
    # silently becomes a no-op that accepts every cert the CA signed.
    assert "default 0;" in rendered
    # 4 literal backslash chars in the rendered file: nginx's config-file
    # lexer collapses a `\\` pair to a single backslash even in this
    # unquoted token, so the file needs twice as many as the pattern
    # actually wants pcre2_compile() to see. See _nginx_unescape_token.
    assert "~(?:^|(?<!\\\\\\\\),)CN=alice(?:,|$) 1;" in rendered
    assert "if ($allow_0_svc_cn = 0) {" in rendered
    assert "return 403;" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_map_renders_one_entry_per_cn(tmp_path: Path) -> None:
    # Regression: every render test previously supplied exactly one
    # allow_cn entry, so a regression truncating the loop (e.g. only ever
    # emitting the first CN) would leave the whole suite green -- the
    # only observable effect being that an operator whose CN is the
    # second (or later) allowlist entry silently falls through to the
    # map's `default 0;` and gets 403'd by the gate.
    catalog = {
        "services": [
            _proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice", "bob"]})
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "~(?:^|(?<!\\\\\\\\),)CN=alice(?:,|$) 1;" in rendered
    assert "~(?:^|(?<!\\\\\\\\),)CN=bob(?:,|$) 1;" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_pattern_escapes_regex_metacharacters(tmp_path: Path) -> None:
    catalog = {
        "services": [
            _proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["bob (admin)"]})
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert r"bob \(admin\)" in rendered
    _parse_ok(rendered, tmp_path)


@pytest.mark.parametrize(
    ("cn", "dn_form"),
    [
        ("Doe, John", r"Doe\, John"),
        ("Research+Dev", r"Research\+Dev"),
        ('say "hi"', r"say \"hi\""),
        ("semi;colon", r"semi\;colon"),
        ("a<b>c", r"a\<b\>c"),
        ("back\\slash", "back\\\\slash"),
    ],
)
def test_allow_cn_pattern_matches_rfc2253_escaped_value(tmp_path: Path, cn: str, dn_form: str) -> None:
    # Regression: OpenSSL's DN printer prefixes any of `,` `+` `"` `\` `;`
    # `<` `>` inside an attribute value with its own escape-marker
    # backslash -- allow_cn: ["Doe, John"] renders as "CN=Doe\,John" in
    # $ssl_client_s_dn, not "CN=Doe, John" -- so the compiled pattern must
    # expect that extra backslash byte, not just the catalog's original
    # character, or a legitimately allowlisted CN is 403'd on every
    # request.
    catalog = {
        "services": [_proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": [cn]})]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    pattern_line = next(line for line in rendered.splitlines() if "CN=" in line and "map" not in line)
    pattern_text = pattern_line.strip().split(" 1;")[0].strip("'")
    assert pattern_text.startswith("~")
    compiled = re.compile(_nginx_unescape_token(pattern_text[1:]))
    assert compiled.search(f"O=example,CN={dn_form}") is not None
    assert compiled.search(f"O=example,CN={cn}") is None
    _parse_ok(rendered, tmp_path)


def test_allow_cn_gate_applies_to_static_service(tmp_path: Path) -> None:
    # Regression: the if-gate previously lived only in
    # _proxy_location_directives, so a static + allow_cn service rendered
    # the map but never enforced it (any cert signed by the CA passed).
    catalog = {
        "services": [
            {
                "name": "static-mtls",
                "server_name": "static-mtls.example.com",
                "kind": "static",
                "static": {"root": "/srv/example"},
                "client_cert": {"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice"]},
            }
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "map $ssl_client_s_dn $allow_0_static_mtls_cn {" in rendered
    assert "if ($allow_0_static_mtls_cn = 0) {" in rendered
    assert "return 403;" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_map_names_are_unique_for_colliding_sanitized_names(tmp_path: Path) -> None:
    # Regression: _safe_ident collapses non-alphanumerics to "_", so
    # "web-app" and "web.app" used to sanitize to the same map variable
    # name, redeclaring the same nginx map twice.
    catalog = {
        "services": [
            {
                "name": "web-app",
                "server_name": "web-app.example.com",
                "kind": "proxy",
                "upstream": {"host": "backend.internal", "port": 8080},
                "client_cert": {"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice"]},
            },
            {
                "name": "web.app",
                "server_name": "web-app-2.example.com",
                "kind": "proxy",
                "upstream": {"host": "backend2.internal", "port": 8080},
                "client_cert": {"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["bob"]},
            },
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "map $ssl_client_s_dn $allow_0_web_app_cn {" in rendered
    assert "map $ssl_client_s_dn $allow_1_web_app_cn {" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_pattern_matches_cn_anywhere_in_reversed_dn(tmp_path: Path) -> None:
    # $ssl_client_s_dn prints RDNs in reverse subject order, so a
    # cert built CN-first (subject "CN=alice,O=example") renders as
    # "O=example,CN=alice" -- CN is not first. The map pattern must match
    # CN as any RDN, not only one anchored at the string start.
    catalog = {
        "services": [
            _proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice"]})
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "~(?:^|(?<!\\\\\\\\),)CN=alice(?:,|$) 1;" in rendered
    _parse_ok(rendered, tmp_path)


def test_allow_cn_pattern_rejects_rfc2253_escaped_comma_injection(tmp_path: Path) -> None:
    # Regression: OpenSSL's RFC 2253 rendering escapes a comma *inside* an
    # attribute value as "\,", so a subject like "/CN=evil/OU=x,CN=alice"
    # prints as "OU=x\,CN=alice,CN=evil". Without excluding an
    # escaped-backslash comma as a separator, the map pattern for "alice"
    # would match that string even though the cert's real CN is "evil".
    catalog = {
        "services": [
            _proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice"]})
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    pattern_line = next(line for line in rendered.splitlines() if "CN=alice" in line)
    pattern_text = pattern_line.strip().split(" 1;")[0].strip("'")
    assert pattern_text.startswith("~")
    # Mirror nginx's own lexer collapsing (see _nginx_unescape_token) before
    # compiling with Python's `re` -- `re.compile` has no such step, so
    # comparing the raw file text against a real backslash-lookbehind
    # would validate a different pattern than the one nginx actually runs.
    compiled = re.compile(_nginx_unescape_token(pattern_text[1:]))
    assert compiled.search(r"OU=x\,CN=alice,CN=evil") is None
    assert compiled.search("O=example,CN=alice") is not None
    _parse_ok(rendered, tmp_path)


def test_extra_location_blocks_raises_value_error(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(extra_location_blocks=["location /raw/ { return 200; }"])]}
    with pytest.raises(ValueError, match="extra_location_blocks"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))

    catalog = {
        "services": [
            _proxy_service(
                client_cert={"mode": "optional", "ca_bundle": "/tmp/ca.pem", "crl": "/tmp/ca.crl", "verify_depth": 2}
            )
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "ssl_client_certificate /tmp/ca.pem;" in rendered
    assert "ssl_verify_client optional;" in rendered
    assert "ssl_verify_depth 2;" in rendered
    assert "ssl_crl /tmp/ca.crl;" in rendered
    _parse_ok(rendered, tmp_path)


def test_verify_depth_zero_renders_ssl_verify_depth_directive(tmp_path: Path) -> None:
    # Companion to the "without mode" regression tests below: pins that
    # verify_depth: 0 is treated as present (not absent) all the way
    # through to rendering, not just at the fail-loud material check --
    # a truthiness-based emission (`if client_cert.get("verify_depth"):`)
    # would drop ssl_verify_depth for this legitimate value just as
    # silently as the fail-loud check would if it used truthiness too.
    catalog = {
        "services": [_proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "verify_depth": 0})]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "ssl_verify_depth 0;" in rendered
    _parse_ok(rendered, tmp_path)


def test_client_cert_mode_required_maps_to_ssl_verify_client_on(tmp_path: Path) -> None:
    # The schema's client_cert.mode is 'off'/'optional'/'required' (operator
    # wording); nginx's ssl_verify_client only accepts on/off/optional --
    # 'required' verbatim is an invalid value that fails `nginx -t`.
    catalog = {"services": [_proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem"})]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "ssl_verify_client on;" in rendered
    assert "ssl_verify_client required;" not in rendered
    _parse_ok(rendered, tmp_path)


def test_client_cert_material_without_mode_raises_value_error(tmp_path: Path) -> None:
    # Regression: mode defaults to "off" when omitted (services.json.example
    # note 14), so ca_bundle/crl/allow_cn declared without an explicit
    # 'optional'/'required' mode used to be silently dropped -- no
    # ssl_verify_client emitted at all, a fail-open vhost with no warning.
    catalog = {"services": [_proxy_service(client_cert={"ca_bundle": "/tmp/ca.pem"})]}
    with pytest.raises(ValueError, match="client_cert.mode"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_verify_depth_without_mode_raises_value_error(tmp_path: Path) -> None:
    # Regression: verify_depth was missing from the fail-loud material
    # check's key tuple, so {"client_cert": {"verify_depth": 2}} (mode
    # defaulting to "off") silently rendered no ssl_verify_client and no
    # ssl_verify_depth at all -- the same silent-drop class
    # test_client_cert_material_without_mode_raises_value_error closes for
    # ca_bundle/crl/allow_cn, but verify_depth alone slipped through it.
    catalog = {"services": [_proxy_service(client_cert={"verify_depth": 2})]}
    with pytest.raises(ValueError, match="client_cert.mode"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_verify_depth_zero_without_mode_raises_value_error(tmp_path: Path) -> None:
    # Regression: the fail-loud material check used truthiness
    # (any(client_cert.get(k) for k in (...))), so verify_depth: 0 --
    # a legitimate ssl_verify_depth value (only the leaf cert accepted,
    # no intermediate chain) -- evaluated as falsy and was treated as if
    # nothing were set, silently rendering neither ssl_verify_client nor
    # ssl_verify_depth instead of raising like the nonzero case above.
    catalog = {"services": [_proxy_service(client_cert={"verify_depth": 0})]}
    with pytest.raises(ValueError, match="client_cert.mode"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_allow_cn_without_verification_mode_raises_value_error(tmp_path: Path) -> None:
    # Regression: the allow_cn map + if-gate used to be emitted regardless
    # of client_cert.mode, so a service with only "allow_cn" set (mode
    # defaulting to off) rendered a gate that always evaluated false --
    # $ssl_client_s_dn is empty without mTLS verification -- 403ing every
    # request to a vhost that looked, from the catalog, like it had no
    # access restriction at all.
    catalog = {"services": [_proxy_service(client_cert={"allow_cn": ["alice"]})]}
    with pytest.raises(ValueError, match="client_cert.mode"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_unrecognized_client_cert_mode_raises_value_error(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(client_cert={"mode": "optional_no_ca", "ca_bundle": "/tmp/ca.pem"})]}
    with pytest.raises(ValueError, match="optional_no_ca"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_allow_cn_scalar_string_raises_value_error(tmp_path: Path) -> None:
    # Regression: allow_cn's shape is never validated by app.catalog_checks
    # (only the top-level services list and upstream objects are), so a
    # catalog writing allow_cn as a bare string -- "allow_cn": "alice"
    # instead of ["alice"] -- used to iterate the *string*, silently
    # rendering one map entry per character ("CN=a", "CN=l", "CN=i", ...)
    # instead of one entry for the whole CN. Fail loud instead.
    catalog = {
        "services": [_proxy_service(client_cert={"mode": "required", "ca_bundle": "/tmp/ca.pem", "allow_cn": "alice"})]
    }
    with pytest.raises(ValueError, match="allow_cn"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_allow_cn_with_optional_mode_raises_value_error(tmp_path: Path) -> None:
    # Regression: the allow_cn gate 403s any request whose $ssl_client_s_dn
    # doesn't match, including a cert-less one (the map's `default 0`
    # catches an empty DN too). With mode: "optional" that silently
    # upgrades the declared optionality to a de facto "required" -- nginx
    # itself would accept the anonymous request past ssl_verify_client,
    # but the gate still rejects it.
    catalog = {
        "services": [
            _proxy_service(client_cert={"mode": "optional", "ca_bundle": "/tmp/ca.pem", "allow_cn": ["alice"]})
        ]
    }
    with pytest.raises(ValueError, match="allow_cn requires mode: 'required'"):
        render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))


def test_example_catalog_renders_and_parses(tmp_path: Path) -> None:
    catalog = json.loads(EXAMPLE_CATALOG_PATH.read_text())
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    _parse_ok(rendered, tmp_path)


def test_default_server_flag_only_on_first_service(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(name="a"), _proxy_service(name="b")]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    # Pin the flag to the specific server block that should own it, not
    # just a count of "listen ..." lines: a bug that moves the flag to a
    # different service (e.g. is_default_server=(i == len(services) - 1))
    # would keep a plain "exactly one default_server" count green while
    # silently changing which vhost nginx falls back to for TLS SNI.
    assert _listen_args_for_server_name(rendered, tmp_path, "a.example.com") == [
        ["443", "ssl", "default_server"],
        ["[::]:443", "ssl", "default_server"],
    ]
    assert _listen_args_for_server_name(rendered, tmp_path, "b.example.com") == [
        ["443", "ssl"],
        ["[::]:443", "ssl"],
    ]
    _parse_ok(rendered, tmp_path)


def test_listen_ipv6_off_renders_ipv4_listens_only(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(name="a"), _proxy_service(name="b")]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path, listen_ipv6=False))
    assert _listen_args_for_server_name(rendered, tmp_path, "a.example.com") == [["443", "ssl", "default_server"]]
    assert _listen_args_for_server_name(rendered, tmp_path, "b.example.com") == [["443", "ssl"]]
    assert "[::]" not in rendered
    _parse_ok(rendered, tmp_path)


def test_forward_host_header_and_websocket_directives(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(forward_host_header=True, websocket=True)]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_set_header Host $host;" in rendered
    assert "proxy_http_version 1.1;" in rendered
    assert "proxy_set_header Upgrade $http_upgrade;" in rendered
    assert "proxy_set_header Connection upgrade;" in rendered
    assert "proxy_buffering off;" in rendered
    _parse_ok(rendered, tmp_path)


def test_forward_client_ip_directives(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(forward_client_ip=True)]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in rendered
    assert "proxy_set_header X-Forwarded-Proto $scheme;" in rendered
    _parse_ok(rendered, tmp_path)


def test_forward_client_cert_directives(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(forward_client_cert=True)]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_set_header X-SSL-Client-Verify $ssl_client_verify;" in rendered
    assert "proxy_set_header X-SSL-Client-DN $ssl_client_s_dn;" in rendered
    assert "proxy_set_header X-Warden-Proxy-Token '';" in rendered
    assert "wardenette-proxy-token" not in rendered
    assert "if ($ssl_server_name !~* '^svc\\.example\\.com$')" in rendered
    assert "return 421;" in rendered
    _parse_ok(rendered, tmp_path)


def test_a_string_forward_client_cert_does_not_enable_certificate_forwarding(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(forward_client_cert="false")]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_set_header X-SSL-Client-Verify '';" in rendered
    assert "proxy_set_header X-SSL-Client-DN '';" in rendered
    assert "$ssl_client_verify" not in rendered
    assert "return 421;" not in rendered
    _parse_ok(rendered, tmp_path)


def test_report_token_is_included_only_on_the_home_warden_report_vhost(tmp_path: Path) -> None:
    report = _proxy_service(
        name="home-warden",
        report_vhost=True,
        forward_client_cert=True,
        client_cert={"ca_bundle": str(tmp_path / "ca.pem"), "crl": str(tmp_path / "ca.crl"), "mode": "optional"},
        upstream={"scheme": "http", "host": "127.0.0.1", "port": 8090, "path": "/"},
    )
    other = _proxy_service(
        name="files",
        forward_client_cert=True,
        client_cert={"ca_bundle": str(tmp_path / "ca.pem"), "crl": str(tmp_path / "ca.crl"), "mode": "required"},
        upstream={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path": "/"},
    )
    bare = _proxy_service(
        name="home-warden",
        server_name="warden.example.com",
        upstream={"scheme": "http", "host": "127.0.0.1", "port": 8090, "path": "/"},
    )
    rendered = render_catalog({"services": [other, report]}, RenderContext(certs_live_dir=tmp_path))
    assert rendered.count("include /etc/home-warden/wardenette-proxy-token*.conf;") == 1
    assert "server_name files.example.com;" in rendered
    bare_rendered = render_catalog({"services": [bare]}, RenderContext(certs_live_dir=tmp_path))
    assert "wardenette-proxy-token" not in bare_rendered
    assert "$ssl_client_verify" not in bare_rendered
    assert "return 421;" not in bare_rendered
    wrong_port = _proxy_service(
        name="home-warden",
        report_vhost=True,
        server_name="warden.example.com",
        forward_client_cert=True,
        client_cert={"ca_bundle": str(tmp_path / "ca.pem"), "crl": str(tmp_path / "ca.crl"), "mode": "optional"},
        upstream={"scheme": "http", "host": "127.0.0.1", "port": 8080, "path": "/"},
    )
    wrong_port_rendered = render_catalog({"services": [wrong_port]}, RenderContext(certs_live_dir=tmp_path))
    assert "wardenette-proxy-token" not in wrong_port_rendered
    assert "return 421;" in wrong_port_rendered
    # `$ssl_server_name` contains the text `server_name `, so split on the directive line.
    files_block = rendered.split("server_name files.example.com;")[1].split("\n        server_name ")[0]
    report_block = rendered.split("server_name home-warden.example.com;")[1]
    assert "if ($ssl_server_name !~* '^files\\.example\\.com$')" in files_block
    assert "return 421;" in files_block
    assert "wardenette-proxy-token" not in files_block
    assert "if ($ssl_server_name !~* '^home-warden\\.example\\.com$')" in report_block
    assert "return 421;" in report_block
    hand_authored = _proxy_service(
        name="home-warden",
        server_name="warden.example.com",
        forward_client_cert=True,
        client_cert={"ca_bundle": str(tmp_path / "ca.pem"), "crl": str(tmp_path / "ca.crl"), "mode": "optional"},
        upstream={"scheme": "http", "host": "127.0.0.1", "port": 8090, "path": "/"},
    )
    hand_rendered = render_catalog({"services": [hand_authored]}, RenderContext(certs_live_dir=tmp_path))
    assert "wardenette-proxy-token" not in hand_rendered
    assert "if ($ssl_server_name !~* '^warden\\.example\\.com$')" in hand_rendered
    assert "return 421;" in hand_rendered
    _parse_ok(rendered, tmp_path)
    _parse_ok(hand_rendered, tmp_path)
    _parse_ok(bare_rendered, tmp_path)
    _parse_ok(wrong_port_rendered, tmp_path)


def test_client_cert_headers_are_cleared_when_not_forwarded(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service()]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_set_header X-SSL-Client-Verify '';" in rendered
    assert "proxy_set_header X-SSL-Client-DN '';" in rendered
    assert "proxy_set_header X-Warden-Proxy-Token '';" in rendered
    assert "wardenette-proxy-token" not in rendered
    assert "$ssl_client_verify" not in rendered
    assert "return 421;" not in rendered
    _parse_ok(rendered, tmp_path)


def test_forward_client_ip_omitted_by_default(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service()]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "X-Forwarded-For" not in rendered
    assert "X-Forwarded-Proto" not in rendered
    _parse_ok(rendered, tmp_path)


def test_gzip_off_only_when_explicitly_false(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(name="a", gzip=False), _proxy_service(name="b")]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert rendered.count("gzip off;") == 1
    _parse_ok(rendered, tmp_path)


def test_ipv6_stream_upstream_gets_bracket_notation(tmp_path: Path) -> None:
    catalog = {
        "streams": [
            {"name": "s", "listen_port": 1883, "upstream": {"host": "2001:db8::2", "port": 1883}},
        ],
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass [2001:db8::2]:1883;" in rendered
    _parse_ok(rendered, tmp_path)


def test_hostname_stream_upstream_is_not_bracketed(tmp_path: Path) -> None:
    # Regression: the only stream fixture in this suite was IPv6, so a bug
    # making _stream_upstream_address's bracketing unconditional (instead
    # of gated on ":" in host) would leave the suite green while every
    # hostname-addressed stream -- the normal case, per
    # services.json.example's "backend.example.internal" -- rendered a
    # bracketed proxy_pass that nginx rejects at config load.
    catalog = {
        "streams": [
            {"name": "s", "listen_port": 1883, "upstream": {"host": "backend.internal", "port": 1883}},
        ],
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass backend.internal:1883;" in rendered
    assert "[backend.internal]" not in rendered
    _parse_ok(rendered, tmp_path)


def test_multiple_streams_all_render(tmp_path: Path) -> None:
    # Regression: every stream fixture in this suite (until now) declared
    # exactly one stream, so a bug truncating the streams list comprehension
    # to its first entry would leave the whole suite green while every
    # catalog with more than one stream service silently lost all but the
    # first from the rendered config.
    catalog = {
        "streams": [
            {"name": "mqtt", "listen_port": 1883, "upstream": {"host": "mqtt.internal", "port": 1883}},
            {"name": "syslog", "listen_port": 514, "upstream": {"host": "syslog.internal", "port": 5140}},
        ],
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass mqtt.internal:1883;" in rendered
    assert "proxy_pass syslog.internal:5140;" in rendered
    assert rendered.count("listen 1883;") == 1
    assert rendered.count("listen 514;") == 1
    _parse_ok(rendered, tmp_path)


def test_ipv6_upstream_host_gets_bracket_notation(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(upstream={"scheme": "http", "host": "2001:db8::1", "port": 8080})]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass http://[2001:db8::1]:8080/;" in rendered
    _parse_ok(rendered, tmp_path)


def test_ipv4_upstream_host_is_not_bracketed(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(upstream={"scheme": "http", "host": "10.0.0.5", "port": 8080})]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass http://10.0.0.5:8080/;" in rendered
    assert "[10.0.0.5]" not in rendered


def test_non_root_upstream_path_is_preserved_in_proxy_pass(tmp_path: Path) -> None:
    # Regression: every other proxy fixture in this suite uses the
    # upstream's default path ("/"), so a bug dropping or mangling a
    # catalog-declared non-root path would leave the suite green while
    # silently routing every request to the backend's root instead of
    # the operator's intended sub-path.
    catalog = {
        "services": [
            _proxy_service(upstream={"scheme": "http", "host": "backend.internal", "port": 8080, "path": "/api/v1"})
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "proxy_pass http://backend.internal:8080/api/v1;" in rendered
    _parse_ok(rendered, tmp_path)


def test_render_context_ssl_protocols_and_client_max_body_size_are_applied(tmp_path: Path) -> None:
    # Regression: every other render test in this suite uses the default
    # RenderContext, so a bug ignoring caller-supplied ssl_protocols or
    # client_max_body_size (e.g. hardcoding the module defaults) would
    # leave the whole suite green while silently overriding an operator's
    # explicit configuration.
    catalog = {"services": [_proxy_service()]}
    rendered = render_catalog(
        catalog,
        RenderContext(certs_live_dir=tmp_path, ssl_protocols="TLSv1.3", client_max_body_size="25m"),
    )
    assert "ssl_protocols TLSv1.3;" in rendered
    assert "client_max_body_size 25m;" in rendered
    _parse_ok(rendered, tmp_path)


def test_static_service_gets_exact_match_root_before_general_location(tmp_path: Path) -> None:
    catalog = {
        "services": [
            {
                "name": "static-svc",
                "server_name": "static.example.com",
                "kind": "static",
                "static": {"root": "/srv/example", "listing_path": "/listing/"},
            }
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    exact_idx = rendered.index("location = / {")
    exact_block_end = rendered.index("try_files /index.html =404;", exact_idx)
    general_root_idx = rendered.index("root /srv/example;", exact_block_end)
    listing_idx = rendered.index("location /listing/ {")
    assert exact_idx < general_root_idx < listing_idx
    assert "try_files /index.html =404;" in rendered
    assert "open_file_cache max=1000 inactive=20s;" in rendered
    assert "autoindex on;" in rendered
    _parse_ok(rendered, tmp_path)


def test_static_service_without_listing_path_has_no_autoindex(tmp_path: Path) -> None:
    catalog = {
        "services": [
            {
                "name": "static-svc",
                "server_name": "static.example.com",
                "kind": "static",
                "static": {"root": "/srv/example"},
            }
        ]
    }
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "autoindex" not in rendered
    _parse_ok(rendered, tmp_path)


def test_server_tokens_off_by_default_and_omittable(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service()]}
    rendered = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path))
    assert "server_tokens off;" in rendered
    _parse_ok(rendered, tmp_path)

    rendered_without = render_catalog(catalog, RenderContext(certs_live_dir=tmp_path, server_tokens_off=False))
    assert not any(line.strip().startswith("server_tokens") for line in rendered_without.splitlines())
    _parse_ok(rendered_without, tmp_path)


def test_unsupported_kind_raises_value_error(tmp_path: Path) -> None:
    catalog = {"services": [_proxy_service(kind="not-a-real-kind")]}
    with pytest.raises(ValueError, match="unsupported service kind"):
        build_catalog_config(catalog, RenderContext(certs_live_dir=tmp_path))
