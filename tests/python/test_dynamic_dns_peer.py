"""Dynamic DNS: a peer host's IPv6 address and per-name record types (#377). Everything runs offline."""

from __future__ import annotations

import ipaddress
import json
import socket
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.catalog_checks import SyncResult
from app.dynamic_dns import (
    DiscoveredAddresses,
    DynamicDnsConfig,
    DynamicDnsNameResult,
    DynamicDnsState,
    DynamicDnsStorageError,
    DynamicDnsUpdate,
    NameOptions,
    _can_skip,
    _publish_key,
    _targets,
    load_dynamic_dns_config,
    load_dynamic_dns_config_strict,
    run_dynamic_dns,
    save_dynamic_dns_config,
    select_stable_prefixes,
)
from app.dynamic_dns_cli import main as dynamic_dns_main
from app.dynamic_dns_peer import (
    PeerProbeError,
    PeerResult,
    eui64_address,
    icmp6_echo,
    normalize_mac,
    parse_peer,
    resolve_peer_ipv6,
)
from app.smtp_config import SmtpConfigStorageError, SmtpConfigUpdate, load_smtp_config, save_smtp_config

IPV4 = "1.2.3.4"
HOST_V6 = "2606:4700:4700::1001"
PREFIX = "2606:4700:4700::/64"
OTHER_PREFIX = "2606:4700:4701::/64"
MAC = "52:54:00:12:34:56"
PEER_V6 = "2606:4700:4700:0:5054:ff:fe12:3456"
OTHER_PEER_V6 = "2606:4700:4701:0:5054:ff:fe12:3456"
PEER_IPV4 = "192.0.2.32"

ARP_HEADER = "IP address       HW type     Flags       HW address            Mask     Device\n"


def _arp(tmp_path: Path, *rows: tuple[str, str, str]) -> Path:
    path = tmp_path / "arp"
    path.write_text(ARP_HEADER + "".join(f"{ip} 0x1 {flags} {mac} * eth0\n" for ip, flags, mac in rows))
    return path


def _proc(address: str, flags: int = 0x80) -> str:
    raw = ipaddress.IPv6Address(address).exploded.replace(":", "")
    return f"{raw} 01 40 00 {flags:02x} eth0\n"


def _agree(url: str, timeout: float) -> str:
    assert timeout > 0
    return f"{IPV4}\n"


def _config(*names: str, **records: NameOptions) -> DynamicDnsConfig:
    return DynamicDnsConfig(enabled=True, ipv6=True, names=names, records=tuple(records.values()), ttl=120)


def _run(
    tmp_path: Path,
    config: DynamicDnsConfig,
    *,
    peer: PeerResult,
    calls: list[tuple[str, list[str]]],
    dry_run: bool = False,
    host_v6: str = HOST_V6,
    state_name: str = "state.json",
):
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(host_v6))

    def sync(name: str, _service: dict, targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        calls.append((name, targets))
        return SyncResult(name, "updated", "set")

    with (
        patch("app.dynamic_dns.sync_dns_address_set", side_effect=sync),
        patch("app.dynamic_dns._snapshot"),
    ):
        return run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / state_name,
            snapshot_dir=tmp_path / "snaps",
            dry_run=dry_run,
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=lambda _message: True,
            resolve_peer=lambda *_args, **_kwargs: peer,
        )


def test_normalize_mac_accepts_either_separator_and_case_and_rejects_junk() -> None:
    assert normalize_mac("52-54-00-12-34-56") == MAC
    assert normalize_mac("  52:54:00:12:34:AB ") == "52:54:00:12:34:ab"
    for junk in ("", "52:54:00:12:34", "52:54:00:12:34:56:78", "52:54-00:12:34:56", "gg:54:00:12:34:56"):
        assert normalize_mac(junk) is None


def test_eui64_flips_the_universal_bit_and_inserts_fffe() -> None:
    assert eui64_address(ipaddress.IPv6Network(PREFIX), MAC) == PEER_V6


def test_eui64_needs_a_64_bit_prefix_and_a_real_mac() -> None:
    with pytest.raises(ValueError, match="/64"):
        eui64_address(ipaddress.IPv6Network("2606:4700:4700::/48"), MAC)
    with pytest.raises(ValueError, match="not a MAC"):
        eui64_address(ipaddress.IPv6Network(PREFIX), "nope")


def test_parse_peer_takes_a_mac_or_a_unicast_ipv4_only() -> None:
    assert parse_peer("52-54-00-12-34-56") == ("mac", MAC)
    assert parse_peer(PEER_IPV4) == ("ipv4", PEER_IPV4)
    for bad in ("peer.example.com", "2606:4700:4700::1", "224.0.0.1", "127.0.0.1", "0.0.0.0", ""):
        with pytest.raises(ValueError, match="peer"):
            parse_peer(bad)


def test_select_stable_prefixes_skips_deprecated_and_temporary_addresses() -> None:
    text = (
        _proc(HOST_V6)
        + _proc("2606:4700:4700::2002")
        + _proc("2606:4700:4701::1", 0x20)
        + _proc("2606:4700:4702::1", 0x01)
        + _proc("fd00::1")
    )
    assert select_stable_prefixes(text) == (PREFIX,)


def test_a_peer_mac_builds_the_address_in_each_stable_prefix_and_the_first_answer_wins() -> None:
    asked: list[str] = []

    def probe(address: str, _timeout: float) -> bool:
        asked.append(address)
        return address == OTHER_PEER_V6

    result = resolve_peer_ipv6(MAC, prefixes=(OTHER_PREFIX, PREFIX), timeout=1, probe=probe)
    assert result == PeerResult(OTHER_PEER_V6, "", probed=True)
    assert asked == [PEER_V6, OTHER_PEER_V6]


def test_a_peer_ipv4_is_resolved_to_its_mac_from_the_neighbor_table(tmp_path: Path) -> None:
    arp = _arp(tmp_path, ("192.0.2.9", "0x2", "aa:bb:cc:dd:ee:ff"), (PEER_IPV4, "0x2", MAC))
    result = resolve_peer_ipv6(
        PEER_IPV4, prefixes=(PREFIX,), timeout=1, arp_path=arp, probe=lambda _a, _t: True, nudge=lambda _a: None
    )
    assert result == PeerResult(PEER_V6, "", probed=True)


def test_an_incomplete_neighbor_entry_is_nudged_and_read_again(tmp_path: Path) -> None:
    arp = _arp(tmp_path, (PEER_IPV4, "0x0", "00:00:00:00:00:00"))
    nudged: list[str] = []

    def nudge(address: str) -> None:
        nudged.append(address)
        _arp(tmp_path, (address, "0x2", MAC))

    result = resolve_peer_ipv6(
        PEER_IPV4, prefixes=(PREFIX,), timeout=1, arp_path=arp, probe=lambda _a, _t: True, nudge=nudge
    )
    assert nudged == [PEER_IPV4]
    assert result.address == PEER_V6


def test_a_peer_whose_mac_never_appears_is_explained(tmp_path: Path) -> None:
    result = resolve_peer_ipv6(
        PEER_IPV4,
        prefixes=(PREFIX,),
        timeout=1,
        arp_path=_arp(tmp_path),
        probe=lambda _a, _t: True,
        nudge=lambda _a: None,
    )
    assert result.address == ""
    assert "MAC" in result.note and PEER_IPV4 in result.note


def test_a_peer_that_does_not_answer_publishes_nothing_and_says_where_it_looked() -> None:
    result = resolve_peer_ipv6(MAC, prefixes=(PREFIX,), timeout=1, probe=lambda _a, _t: False)
    assert result.address == ""
    assert PEER_V6 in result.note


def test_no_stable_prefix_means_nothing_to_derive_from() -> None:
    result = resolve_peer_ipv6(MAC, prefixes=(), timeout=1, probe=lambda _a, _t: True)
    assert result.address == "" and "prefix" in result.note


def test_a_required_port_must_accept_a_connection_too() -> None:
    closed = resolve_peer_ipv6(
        MAC, prefixes=(PREFIX,), timeout=1, port=22, probe=lambda _a, _t: True, port_probe=lambda _a, _p, _t: False
    )
    assert closed.address == "" and "22" in closed.note
    seen: list[tuple[str, int]] = []

    def open_port(address: str, port: int, _timeout: float) -> bool:
        seen.append((address, port))
        return True

    opened = resolve_peer_ipv6(
        MAC, prefixes=(PREFIX,), timeout=1, port=22, probe=lambda _a, _t: True, port_probe=open_port
    )
    assert opened.address == PEER_V6
    assert seen == [(PEER_V6, 22)]


def test_a_probe_that_cannot_run_is_reported_not_raised() -> None:
    def broken(_address: str, _timeout: float) -> bool:
        raise PeerProbeError("could not open an unprivileged ICMPv6 socket: denied")

    result = resolve_peer_ipv6(MAC, prefixes=(PREFIX,), timeout=1, probe=broken)
    assert result.address == "" and "denied" in result.note
    assert result.failed is True
    silent = resolve_peer_ipv6(MAC, prefixes=(PREFIX,), timeout=1, probe=lambda _a, _t: False)
    assert silent.failed is False


class _FakeSocket:
    """An ICMPv6 datagram socket that answers from a script of (reply type, source) pairs."""

    def __init__(self, replies: list[tuple[int, str]]) -> None:
        self.replies = list(replies)
        self.sent: list[tuple[bytes, tuple]] = []
        self.timeouts: list[float] = []

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def recvfrom(self, _size: int) -> tuple[bytes, tuple]:
        if not self.replies:
            raise TimeoutError
        kind, source = self.replies.pop(0)
        return bytes([kind, 0, 0, 0]), (source, 0, 0, 0)

    def sendto(self, packet: bytes, address: tuple) -> None:
        self.sent.append((packet, address))

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


def test_an_echo_reply_from_the_target_counts_and_one_from_elsewhere_does_not() -> None:
    fake = _FakeSocket([(129, "2606:4700:4700::dead"), (129, PEER_V6)])
    with patch("app.dynamic_dns_peer.socket.socket", return_value=fake):
        assert icmp6_echo(PEER_V6, 1, attempts=1) is True
    assert fake.sent[0][0][0] == 128 and fake.sent[0][1][0] == PEER_V6


def test_a_wrong_message_type_or_silence_is_no_answer() -> None:
    fake = _FakeSocket([(1, PEER_V6)])
    with patch("app.dynamic_dns_peer.socket.socket", return_value=fake):
        assert icmp6_echo(PEER_V6, 0.2, attempts=2) is False
    assert len(fake.sent) == 2


def test_an_icmp_socket_that_cannot_open_raises_a_probe_error() -> None:
    with patch("app.dynamic_dns_peer.socket.socket", side_effect=PermissionError("no ping group")):
        with pytest.raises(PeerProbeError, match="ICMPv6 socket"):
            icmp6_echo(PEER_V6, 1)
    assert socket.AF_INET6 is not None


def test_a_peer_name_publishes_the_peer_aaaa_and_an_a_only_name_publishes_no_aaaa(tmp_path: Path) -> None:
    calls: list[tuple[str, list[str]]] = []
    config = _config(
        "gw.example.com",
        "vpn.example.com",
        **{
            "gw": NameOptions(name="gw.example.com", ipv6_peer=MAC),
            "vpn": NameOptions(name="vpn.example.com", families="a"),
        },
    )
    state = _run(tmp_path, config, peer=PeerResult(PEER_V6, ""), calls=calls)
    assert state.ok
    assert calls == [
        ("gw.example.com", [IPV4]),
        ("gw.example.com", [PEER_V6]),
        ("vpn.example.com", [IPV4]),
    ]
    gateway, vpn = state.names
    assert (gateway.ipv6, gateway.ipv6_source, gateway.aaaa) == (PEER_V6, "peer", "updated")
    assert (vpn.a, vpn.aaaa, vpn.ipv6, vpn.ipv6_source) == ("updated", "skipped", "", "")


def test_an_aaaa_only_name_publishes_no_a(tmp_path: Path) -> None:
    calls: list[tuple[str, list[str]]] = []
    config = _config("six.example.com", **{"six": NameOptions(name="six.example.com", families="aaaa")})
    state = _run(tmp_path, config, peer=PeerResult("", ""), calls=calls)
    assert calls == [("six.example.com", [HOST_V6])]
    assert (state.names[0].a, state.names[0].aaaa, state.names[0].ipv6_source) == ("skipped", "updated", "host")


def test_a_peer_that_does_not_answer_is_not_a_failed_check_and_its_record_is_left_alone(tmp_path: Path) -> None:
    calls: list[tuple[str, list[str]]] = []
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    state = _run(tmp_path, config, peer=PeerResult("", "peer did not answer"), calls=calls)
    assert state.ok and state.error == ""
    assert calls == [("gw.example.com", [IPV4])]
    assert state.names[0].aaaa == "skipped"
    assert state.names[0].detail == "peer did not answer; any existing AAAA record is left unchanged"


def test_an_unchanged_peer_address_does_not_call_cloudflare_and_a_changed_one_does(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    first: list[tuple[str, list[str]]] = []
    _run(tmp_path, config, peer=PeerResult(PEER_V6, ""), calls=first)
    assert len(first) == 2
    second: list[tuple[str, list[str]]] = []
    state = _run(tmp_path, config, peer=PeerResult(PEER_V6, ""), calls=second)
    assert second == [] and state.names[0].aaaa == "unchanged" and state.names[0].ipv6 == PEER_V6
    third: list[tuple[str, list[str]]] = []
    _run(tmp_path, config, peer=PeerResult(OTHER_PEER_V6, ""), calls=third)
    assert ("gw.example.com", [OTHER_PEER_V6]) in third


def test_a_peer_that_goes_quiet_keeps_its_reason_visible_on_the_next_unchanged_run(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    quiet = PeerResult("", "peer did not answer")
    _run(tmp_path, config, peer=quiet, calls=[])
    calls: list[tuple[str, list[str]]] = []
    state = _run(tmp_path, config, peer=quiet, calls=calls)
    assert calls == []
    assert (
        state.names[0].aaaa == "skipped"
        and state.names[0].detail == "peer did not answer; any existing AAAA record is left unchanged"
    )


def test_changing_the_record_types_republishes_even_when_the_addresses_are_the_same(tmp_path: Path) -> None:
    both = _config("vpn.example.com")
    _run(tmp_path, both, peer=PeerResult("", ""), calls=[])
    only_a = _config("vpn.example.com", **{"vpn": NameOptions(name="vpn.example.com", families="a")})
    calls: list[tuple[str, list[str]]] = []
    state = _run(tmp_path, only_a, peer=PeerResult("", ""), calls=calls)
    assert calls == [("vpn.example.com", [IPV4])]
    assert state.names[0].aaaa == "skipped"


def test_a_dry_run_resolves_the_peer_and_writes_nothing(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    state = _run(tmp_path, config, peer=PeerResult(PEER_V6, ""), calls=[], dry_run=True, state_name="dry.json")
    assert state.names[0].ipv6 == PEER_V6
    assert not (tmp_path / "dry.json").exists()


def test_peer_names_that_share_a_peer_resolve_it_once(tmp_path: Path) -> None:
    asked: list[tuple[str, int]] = []

    def resolve(peer: str, **kwargs: object) -> PeerResult:
        asked.append((peer, int(kwargs["port"])))  # type: ignore[call-overload]
        return PeerResult(PEER_V6, "")

    config = _config(
        "one.example.com",
        "two.example.com",
        **{
            "one": NameOptions(name="one.example.com", ipv6_peer=MAC),
            "two": NameOptions(name="two.example.com", ipv6_peer=MAC),
        },
    )
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    with patch("app.dynamic_dns.sync_dns_address_set", return_value=SyncResult("x", "noop", "")):
        run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            dry_run=True,
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=lambda _message: True,
            resolve_peer=resolve,
        )
    assert asked == [(MAC, 0)]


def test_records_are_saved_loaded_and_kept_when_a_save_does_not_mention_them(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save_smtp_config(
        SmtpConfigUpdate(
            from_address="alerts@example.com",
            host="smtp.example.com",
            mail_domain="example.com",
            password="s3cret",
            port=587,
            username="alerts",
        ),
        path,
    )
    saved = save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True,
            ipv6=True,
            names=("gw.example.com", "vpn.example.com"),
            router_status_url="",
            ttl=120,
            records=(
                NameOptions(name="gw.example.com", ipv6_peer="52-54-00-12-34-56", ipv6_peer_port=22),
                NameOptions(name="vpn.example.com", families="A"),
            ),
        ),
        path,
    )
    expected = (
        NameOptions(name="gw.example.com", ipv6_peer=MAC, ipv6_peer_port=22),
        NameOptions(name="vpn.example.com", families="a"),
    )
    assert saved.records == expected
    assert load_dynamic_dns_config_strict(path).records == expected
    assert load_smtp_config(path).password == "s3cret"  # type: ignore[union-attr]
    text = path.read_text()
    assert '[dynamic_dns.records."gw.example.com"]' in text
    assert f'ipv6_peer = "{MAC}"' in text

    again = save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True, ipv6=True, names=("vpn.example.com", "gw.example.com"), router_status_url="", ttl=120
        ),
        path,
    )
    assert again.records == (expected[1], expected[0])
    only_vpn = save_dynamic_dns_config(
        DynamicDnsUpdate(enabled=True, ipv6=True, names=("vpn.example.com",), router_status_url="", ttl=120), path
    )
    assert only_vpn.records == (expected[1],)
    assert "gw.example.com" not in path.read_text()


def test_an_explicit_empty_records_list_clears_the_options(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    update = DynamicDnsUpdate(
        enabled=True,
        ipv6=True,
        names=("vpn.example.com",),
        router_status_url="",
        ttl=120,
        records=(NameOptions(name="vpn.example.com", families="a"),),
    )
    save_dynamic_dns_config(update, path)
    cleared = save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True, ipv6=True, names=("vpn.example.com",), router_status_url="", ttl=120, records=()
        ),
        path,
    )
    assert cleared.records == ()
    assert "records" not in path.read_text()


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (NameOptions(name="vpn.example.com", families="both-ish"), "families"),
        (NameOptions(name="vpn.example.com", ipv6_peer="peer.example.com"), "peer"),
        (NameOptions(name="vpn.example.com", families="a", ipv6_peer=MAC), "AAAA"),
        (NameOptions(name="vpn.example.com", ipv6_peer_port=22), "needs ipv6_peer"),
        (NameOptions(name="vpn.example.com", ipv6_peer=MAC, ipv6_peer_port=70000), "port"),
        (NameOptions(name="other.example.com"), "not in the list"),
    ],
)
def test_bad_options_are_refused_on_save(tmp_path: Path, record: NameOptions, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        save_dynamic_dns_config(
            DynamicDnsUpdate(
                enabled=True,
                ipv6=True,
                names=("vpn.example.com",),
                router_status_url="",
                ttl=120,
                records=(record,),
            ),
            tmp_path / "config.toml",
        )
    assert not (tmp_path / "config.toml").exists()


def test_a_hand_edited_bad_record_fails_the_strict_read_and_is_dropped_by_the_lenient_one(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        'fqdn = "example.com"\n\n[dynamic_dns]\nenabled = true\nnames = ["vpn.example.com", "gw.example.com"]\n\n'
        '[dynamic_dns.records."vpn.example.com"]\nfamilies = "sideways"\n\n'
        f'[dynamic_dns.records."gw.example.com"]\nipv6_peer = "{MAC}"\n'
    )
    with pytest.raises(DynamicDnsStorageError, match="families"):
        load_dynamic_dns_config_strict(path)
    lenient = load_dynamic_dns_config(path)
    assert lenient.records == (NameOptions(name="gw.example.com", ipv6_peer=MAC),)
    path.write_text(
        '[dynamic_dns]\nenabled = true\nnames = ["vpn.example.com"]\n\n[dynamic_dns.records."other.example.com"]\n'
        'families = "a"\n'
    )
    with pytest.raises(DynamicDnsStorageError, match="not in names"):
        load_dynamic_dns_config_strict(path)
    assert load_dynamic_dns_config(path).records == ()


def _client() -> TestClient:
    client = TestClient(
        create_app(authenticate_user=lambda _username, _password: True, session_secret="test-session-secret"),
        base_url="https://testserver",
    )
    assert client.post("/auth/login", json={"username": "tester", "password": "irrelevant"}).status_code == 200
    return client


def test_the_settings_route_carries_the_options_and_keeps_them_when_omitted(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    client = _client()
    body = {
        "enabled": True,
        "ipv6": True,
        "names": ["gw.example.com", "vpn.example.com"],
        "router_status_url": "",
        "ttl": 120,
    }
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.config_path", return_value=config_file),
    ):
        saved = client.put(
            "/settings/dynamic-dns",
            json={
                **body,
                "records": [
                    {"name": "gw.example.com", "ipv6_peer": PEER_IPV4, "ipv6_peer_port": 22},
                    {"name": "vpn.example.com", "families": "a"},
                ],
            },
        )
        assert saved.status_code == 200
        assert saved.json()["records"] == [
            {"name": "gw.example.com", "families": "both", "ipv6_peer": PEER_IPV4, "ipv6_peer_port": 22},
            {"name": "vpn.example.com", "families": "a", "ipv6_peer": "", "ipv6_peer_port": 0},
        ]
        kept = client.put("/settings/dynamic-dns", json=body)
        assert kept.status_code == 200 and len(kept.json()["records"]) == 2
        assert len(client.get("/settings/dynamic-dns").json()["records"]) == 2
        refused = client.put(
            "/settings/dynamic-dns", json={**body, "records": [{"name": "vpn.example.com", "families": "x"}]}
        )
        assert refused.status_code == 422


def test_the_state_route_reports_where_each_aaaa_came_from(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "checked_at": "2026-12-08T22:44:00Z",
                "enabled": True,
                "error": "",
                "ipv4": IPV4,
                "ipv6": HOST_V6,
                "ipv6_note": "",
                "names": [
                    {
                        "a": "unchanged",
                        "aaaa": "unchanged",
                        "detail": "",
                        "ipv6": PEER_V6,
                        "ipv6_source": "peer",
                        "name": "gw.example.com",
                    },
                    {"a": "unchanged", "aaaa": "skipped", "detail": "", "name": "old.example.com"},
                ],
                "ok": True,
                "ttl": 120,
            }
        )
    )
    client = _client()
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.dynamic_dns_state_path", return_value=state_file),
    ):
        names = client.get("/settings/dynamic-dns/state").json()["names"]
    assert (names[0]["ipv6"], names[0]["ipv6_source"]) == (PEER_V6, "peer")
    assert (names[1]["ipv6"], names[1]["ipv6_source"]) == ("", "")


def test_the_cli_dry_run_shows_the_peer_address_and_explains_a_quiet_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config_file = tmp_path / "config.toml"
    save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True,
            ipv6=True,
            names=("gw.example.com", "quiet.example.com"),
            router_status_url="",
            ttl=120,
            records=(
                NameOptions(name="gw.example.com", ipv6_peer=MAC),
                NameOptions(name="quiet.example.com", ipv6_peer="52:54:00:00:00:01"),
            ),
        ),
        config_file,
    )
    creds = tmp_path / "cloudflare.ini"
    creds.write_text("dns_cloudflare_api_token = supersecret\n")
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dynamic-dns",
            "--dry-run",
            "--timeout",
            "1",
            "--cloudflare-credentials",
            str(creds),
            "--state-file",
            str(tmp_path / "state.json"),
        ],
    )
    monkeypatch.setattr("app.dynamic_dns_cli.enforce_host_guard", lambda _caller: True)
    monkeypatch.setattr(
        "app.dynamic_dns_cli.load_dynamic_dns_config_strict", lambda: load_dynamic_dns_config(config_file)
    )
    monkeypatch.setattr("app.dynamic_dns._PROC_IF_INET6", proc)
    monkeypatch.setattr("app.dynamic_dns._fetch_text", lambda _url, _timeout: f"{IPV4}\n")
    monkeypatch.setattr(
        "app.dynamic_dns.sync_dns_address_set", lambda name, *_a, **_k: SyncResult(name, "would-update", "set")
    )

    def resolve(peer: str, **_kwargs: object) -> PeerResult:
        return PeerResult(PEER_V6, "") if peer == MAC else PeerResult("", "peer 52:54:00:00:00:01 did not answer")

    monkeypatch.setattr("app.dynamic_dns.resolve_peer_ipv6", resolve)
    assert dynamic_dns_main() == 0
    captured = capsys.readouterr()
    assert f"gw.example.com AAAA {PEER_V6} (peer)" in captured.out
    assert "quiet.example.com: peer 52:54:00:00:00:01 did not answer" in captured.err


def test_names_that_only_follow_a_silent_peer_are_not_a_failed_check_and_need_no_cloudflare_write(
    tmp_path: Path,
) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", families="aaaa", ipv6_peer=MAC)})
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    alerts: list[str] = []

    def hear(message: str) -> bool:
        alerts.append(message)
        return True

    with patch("app.dynamic_dns.sync_dns_address_set") as sync:
        state = run_dynamic_dns(
            config,
            cf_headers=None,
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=hear,
            resolve_peer=lambda *_a, **_k: PeerResult("", "peer did not answer"),
        )
    assert state.ok and state.error == ""
    assert (state.names[0].a, state.names[0].aaaa, state.names[0].detail) == (
        "skipped",
        "skipped",
        "peer did not answer; any existing AAAA record is left unchanged",
    )
    sync.assert_not_called()
    assert alerts == []


def test_an_a_only_name_ignores_a_change_of_this_hosts_ipv6(tmp_path: Path) -> None:
    config = _config("vpn.example.com", **{"vpn": NameOptions(name="vpn.example.com", families="a")})
    quiet = PeerResult("", "")
    first: list[tuple[str, list[str]]] = []
    _run(tmp_path, config, peer=quiet, calls=first)
    assert first == [("vpn.example.com", [IPV4])]
    second: list[tuple[str, list[str]]] = []
    state = _run(tmp_path, config, peer=quiet, calls=second, host_v6="2606:4700:4700::2002")
    assert second == [] and state.names[0].a == "unchanged"


def test_a_peer_name_ignores_a_change_of_this_hosts_ipv6_but_a_host_name_does_not(tmp_path: Path) -> None:
    peer_only = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", families="aaaa", ipv6_peer=MAC)})
    found = PeerResult(PEER_V6, "")
    _run(tmp_path, peer_only, peer=found, calls=[], state_name="peer.json")
    calls: list[tuple[str, list[str]]] = []
    _run(tmp_path, peer_only, peer=found, calls=calls, host_v6="2606:4700:4700::2002", state_name="peer.json")
    assert calls == []
    host = _config("host.example.com")
    _run(tmp_path, host, peer=found, calls=[], state_name="host.json")
    changed: list[tuple[str, list[str]]] = []
    _run(tmp_path, host, peer=found, calls=changed, host_v6="2606:4700:4700::2002", state_name="host.json")
    assert ("host.example.com", ["2606:4700:4700::2002"]) in changed


def test_the_publish_key_for_default_names_is_what_it_was_before_peers_existed() -> None:
    config = _config("a.example.com", "b.example.com")
    found = DiscoveredAddresses(ipv4=IPV4, ipv6=HOST_V6, ipv6_note="", prefixes=(PREFIX,))
    targets = _targets(config, found, resolve_peer=lambda *_a, **_k: PeerResult("", ""), timeout=1)
    assert _publish_key(config, found, targets) == "\n".join((IPV4, HOST_V6, "120", "a.example.com", "b.example.com"))


def test_a_state_file_from_before_peers_can_still_skip_an_unchanged_publish() -> None:
    config = _config("a.example.com")
    found = DiscoveredAddresses(ipv4=IPV4, ipv6=HOST_V6, ipv6_note="", prefixes=(PREFIX,))
    targets = _targets(config, found, resolve_peer=lambda *_a, **_k: PeerResult("", ""), timeout=1)
    legacy = DynamicDnsState(
        checked_at="2026-12-08T22:00:00Z",
        enabled=True,
        error="",
        ipv4=IPV4,
        ipv6=HOST_V6,
        ipv6_note="",
        names=(DynamicDnsNameResult(a="unchanged", aaaa="unchanged", detail="", name="a.example.com"),),
        ok=True,
        ttl=120,
    )
    assert _can_skip(legacy, found, config, targets) is True
    moved = DiscoveredAddresses(ipv4=IPV4, ipv6="2606:4700:4700::2002", ipv6_note="", prefixes=(PREFIX,))
    moved_targets = _targets(config, moved, resolve_peer=lambda *_a, **_k: PeerResult("", ""), timeout=1)
    assert _can_skip(legacy, moved, config, moved_targets) is False


def test_many_peers_are_resolved_once_each_and_each_name_gets_its_own_answer() -> None:
    macs = [f"52:54:00:00:00:{index:02x}" for index in range(20)]
    names = tuple(f"n{index}.example.com" for index in range(20))
    records = {name: NameOptions(name=name, ipv6_peer=mac) for name, mac in zip(names, macs, strict=True)}
    config = DynamicDnsConfig(enabled=True, ipv6=True, names=names, records=tuple(records.values()), ttl=120)
    found = DiscoveredAddresses(ipv4=IPV4, ipv6=HOST_V6, ipv6_note="", prefixes=(PREFIX,))
    asked: list[str] = []

    def resolve(peer: str, **_kwargs: object) -> PeerResult:
        asked.append(peer)
        return PeerResult(eui64_address(ipaddress.IPv6Network(PREFIX), peer), "")

    targets = _targets(config, found, resolve_peer=resolve, timeout=1)
    assert sorted(asked) == sorted(macs)
    for target, mac in zip(targets, macs, strict=True):
        assert target.ipv6 == eui64_address(ipaddress.IPv6Network(PREFIX), mac)


def test_a_save_refuses_to_drop_a_record_entry_it_cannot_write(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    original = (
        '[dynamic_dns]\nenabled = true\nnames = ["gw.example.com"]\n\n[dynamic_dns.records]\n"gw.example.com" = "bad"\n'
    )
    path.write_text(original)
    with pytest.raises(SmtpConfigStorageError):
        save_smtp_config(
            SmtpConfigUpdate(
                from_address="alerts@example.com",
                host="smtp.example.com",
                mail_domain="example.com",
                password="s3cret",
                port=587,
                username="alerts",
            ),
            path,
        )
    assert path.read_text() == original


def test_a_quiet_peer_does_not_hide_a_host_name_that_has_no_address(tmp_path: Path) -> None:
    config = _config(
        "host.example.com",
        "gw.example.com",
        **{
            "host": NameOptions(name="host.example.com", families="aaaa"),
            "gw": NameOptions(name="gw.example.com", families="aaaa", ipv6_peer=MAC),
        },
    )
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc("2606:4700:4700::1", 0x01))
    state = run_dynamic_dns(
        config,
        cf_headers=None,
        timeout=1,
        max_retries=1,
        state_path=tmp_path / "state.json",
        fetch=_agree,
        proc_if_inet6=proc,
        alerter=lambda _message: True,
        resolve_peer=lambda *_a, **_k: PeerResult("", "peer did not answer"),
    )
    assert state.ok is False
    assert "no stable global IPv6" in state.error


def test_a_host_with_no_prefix_is_a_failed_check_not_a_quiet_peer(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", families="aaaa", ipv6_peer=MAC)})
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc("2606:4700:4700::1", 0x01))
    state = run_dynamic_dns(
        config,
        cf_headers=None,
        timeout=1,
        max_retries=1,
        state_path=tmp_path / "state.json",
        fetch=_agree,
        proc_if_inet6=proc,
        alerter=lambda _message: True,
        resolve_peer=lambda *_a, **_k: PeerResult("", "no stable global IPv6 prefix on this host"),
    )
    assert state.ok is False
    assert "no stable global IPv6" in state.error


def test_aaaa_options_are_refused_while_ipv6_is_off(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    for record in (
        NameOptions(name="six.example.com", families="aaaa"),
        NameOptions(name="six.example.com", ipv6_peer=MAC),
    ):
        with pytest.raises(ValueError, match="IPv6 is turned off"):
            save_dynamic_dns_config(
                DynamicDnsUpdate(
                    enabled=True,
                    ipv6=False,
                    names=("six.example.com",),
                    router_status_url="",
                    ttl=120,
                    records=(record,),
                ),
                path,
            )
    assert not path.exists()
    save_dynamic_dns_config(
        DynamicDnsUpdate(
            enabled=True,
            ipv6=True,
            names=("six.example.com",),
            router_status_url="",
            ttl=120,
            records=(NameOptions(name="six.example.com", families="aaaa"),),
        ),
        path,
    )
    with pytest.raises(ValueError, match="IPv6 is turned off"):
        save_dynamic_dns_config(
            DynamicDnsUpdate(enabled=True, ipv6=False, names=("six.example.com",), router_status_url="", ttl=120), path
        )
    path.write_text(path.read_text().replace("ipv6 = true", "ipv6 = false"))
    with pytest.raises(DynamicDnsStorageError, match="IPv6 is turned off"):
        load_dynamic_dns_config_strict(path)


def test_turning_ipv6_off_is_refused_while_a_name_needs_it_and_allowed_once_the_options_are_cleared(
    tmp_path: Path,
) -> None:
    config_file = tmp_path / "config.toml"
    client = _client()
    body = {"enabled": True, "ipv6": True, "names": ["six.example.com"], "router_status_url": "", "ttl": 120}
    with (
        patch("app.api.dynamic_dns_routes.enforce_host_guard", return_value=True),
        patch("app.dynamic_dns.config_path", return_value=config_file),
    ):
        assert (
            client.put(
                "/settings/dynamic-dns", json={**body, "records": [{"name": "six.example.com", "families": "aaaa"}]}
            ).status_code
            == 200
        )
        refused = client.put("/settings/dynamic-dns", json={**body, "ipv6": False})
        assert refused.status_code == 422
        assert "IPv6 is turned off" in refused.json()["detail"] and "clear" in refused.json()["detail"]
        cleared = client.put("/settings/dynamic-dns", json={**body, "ipv6": False, "records": []})
        assert cleared.status_code == 200 and cleared.json()["records"] == []


def test_a_save_that_omits_the_options_refuses_a_saved_entry_it_cannot_read(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    original = (
        f'[dynamic_dns]\nenabled = true\nnames = ["gw.example.com", "old.example.com"]\n\n'
        f'[dynamic_dns.records."gw.example.com"]\nipv6_peer = "{MAC}"\nipv6_peer_port = 99999\n\n'
        f'[dynamic_dns.records."old.example.com"]\nfamilies = "a"\n'
    )
    path.write_text(original)
    with pytest.raises(ValueError, match="port"):
        save_dynamic_dns_config(
            DynamicDnsUpdate(
                enabled=True,
                ipv6=True,
                names=("gw.example.com", "old.example.com"),
                router_status_url="",
                ttl=300,
            ),
            path,
        )
    assert path.read_text() == original
    kept = save_dynamic_dns_config(
        DynamicDnsUpdate(enabled=True, ipv6=True, names=("old.example.com",), router_status_url="", ttl=300), path
    )
    assert kept.records == (NameOptions(name="old.example.com", families="a"),)


def _mixed_run(tmp_path: Path, config: DynamicDnsConfig, peer: PeerResult, host_v6_flags: int):
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6, host_v6_flags))
    calls: list[tuple[str, list[str]]] = []

    def sync(name: str, _service: dict, targets: list[str], *_args: object, **_kwargs: object) -> SyncResult:
        calls.append((name, targets))
        return SyncResult(name, "updated", "set")

    with patch("app.dynamic_dns.sync_dns_address_set", side_effect=sync), patch("app.dynamic_dns._snapshot"):
        state = run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=lambda _message: True,
            resolve_peer=lambda *_a, **_k: peer,
        )
    return state, calls


def test_an_aaaa_only_host_name_without_an_address_fails_even_when_another_name_publishes(tmp_path: Path) -> None:
    config = _config(
        "six.example.com",
        "vpn.example.com",
        **{
            "six": NameOptions(name="six.example.com", families="aaaa"),
            "vpn": NameOptions(name="vpn.example.com", families="a"),
        },
    )
    state, calls = _mixed_run(tmp_path, config, PeerResult("", ""), host_v6_flags=0x01)
    assert state.ok is False
    assert "six.example.com" in state.error and "no stable global IPv6" in state.error
    assert calls == [("vpn.example.com", [IPV4])]


def test_a_peer_name_with_no_prefix_here_fails_but_a_silent_peer_with_a_prefix_does_not(tmp_path: Path) -> None:
    config = _config(
        "gw.example.com",
        "vpn.example.com",
        **{
            "gw": NameOptions(name="gw.example.com", families="aaaa", ipv6_peer=MAC),
            "vpn": NameOptions(name="vpn.example.com", families="a"),
        },
    )
    silent = PeerResult("", "peer did not answer")
    no_prefix, _calls = _mixed_run(tmp_path, config, silent, host_v6_flags=0x01)
    assert no_prefix.ok is False and "gw.example.com" in no_prefix.error
    quiet, calls = _mixed_run(tmp_path, config, silent, host_v6_flags=0x80)
    assert quiet.ok is True and quiet.error == ""
    assert calls == [("vpn.example.com", [IPV4])]
    assert quiet.names[0].detail == "peer did not answer; any existing AAAA record is left unchanged"


def test_the_probe_socket_has_a_timeout_before_the_first_send() -> None:
    order: list[str] = []

    class Recording(_FakeSocket):
        def settimeout(self, value: float) -> None:
            order.append("timeout")
            super().settimeout(value)

        def sendto(self, packet: bytes, address: tuple) -> None:
            order.append("send")
            super().sendto(packet, address)

    with patch("app.dynamic_dns_peer.socket.socket", return_value=Recording([(129, PEER_V6)])):
        assert icmp6_echo(PEER_V6, 1, attempts=1) is True
    assert order[:2] == ["timeout", "send"]


def test_a_run_that_publishes_nothing_does_not_keep_the_old_snapshot_coverage(tmp_path: Path) -> None:
    mac_a, mac_b = "52:54:00:00:00:0a", "52:54:00:00:00:0b"
    both = _config(
        "a.example.com",
        "b.example.com",
        **{
            "a": NameOptions(name="a.example.com", families="aaaa", ipv6_peer=mac_a),
            "b": NameOptions(name="b.example.com", families="aaaa", ipv6_peer=mac_b),
        },
    )
    only_b = _config("b.example.com", **{"b": NameOptions(name="b.example.com", families="aaaa", ipv6_peer=mac_b)})
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    state_path = tmp_path / "state.json"

    def resolve(peer: str, **_kwargs: object) -> PeerResult:
        return PeerResult(PEER_V6, "") if peer == mac_a else PeerResult("", "peer did not answer")

    def run(config: DynamicDnsConfig, snapshot: object):
        with (
            patch("app.dynamic_dns.sync_dns_address_set", return_value=SyncResult("x", "updated", "set")),
            patch("app.dynamic_dns._snapshot", snapshot),
        ):
            return run_dynamic_dns(
                config,
                cf_headers={"Authorization": "Bearer t"},
                timeout=1,
                max_retries=1,
                state_path=state_path,
                fetch=_agree,
                proc_if_inet6=proc,
                alerter=lambda _message: True,
                resolve_peer=resolve,
            )

    first: list[int] = []
    assert run(both, lambda *_a, **_k: first.append(1)).ok
    assert len(first) == 1
    quiet = run(only_b, lambda *_a, **_k: pytest.fail("a run that writes nothing must not snapshot"))
    assert quiet.ok and quiet.error == ""
    assert json.loads(state_path.read_text())["snapshot_key"] == ""
    again: list[int] = []
    assert run(both, lambda *_a, **_k: again.append(1)).ok
    assert len(again) == 1


def _publish_then(tmp_path: Path, first: DynamicDnsConfig, second: DynamicDnsConfig) -> tuple[str, str]:
    """Publish `first`, then run `second` with a different WAN IPv4 and no Cloudflare credentials, so the second run
    is not skipped as unchanged and fails for the missing credentials. Returns the snapshot key saved after each."""
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    state_path = tmp_path / "state.json"

    def other_ipv4(_url: str, _timeout: float) -> str:
        return "1.2.3.5\n"

    def run(config: DynamicDnsConfig, headers: dict[str, str] | None):
        with (
            patch("app.dynamic_dns.sync_dns_address_set", return_value=SyncResult("x", "updated", "set")),
            patch("app.dynamic_dns._snapshot"),
        ):
            return run_dynamic_dns(
                config,
                cf_headers=headers,
                timeout=1,
                max_retries=1,
                state_path=state_path,
                fetch=_agree if headers else other_ipv4,
                proc_if_inet6=proc,
                alerter=lambda _message: True,
                resolve_peer=lambda *_a, **_k: PeerResult("", ""),
            )

    assert run(first, {"Authorization": "Bearer t"}).ok
    published = json.loads(state_path.read_text())["snapshot_key"]
    assert published
    failed = run(second, None)
    assert failed.ok is False and "credentials" in failed.error
    return published, json.loads(state_path.read_text())["snapshot_key"]


def test_a_failed_run_with_the_same_names_keeps_the_snapshot_coverage(tmp_path: Path) -> None:
    config = _config("a.example.com", "b.example.com")
    published, after = _publish_then(tmp_path, config, config)
    assert after == published


def test_a_failed_run_after_a_name_was_released_drops_the_snapshot_coverage(tmp_path: Path) -> None:
    both = _config("a.example.com", "b.example.com")
    only_b = _config("b.example.com")
    published, after = _publish_then(tmp_path, both, only_b)
    assert published and after == ""


def test_a_probe_that_cannot_run_fails_the_check_while_a_silent_peer_does_not(tmp_path: Path) -> None:
    config = _config(
        "gw.example.com",
        "vpn.example.com",
        **{
            "gw": NameOptions(name="gw.example.com", ipv6_peer=MAC),
            "vpn": NameOptions(name="vpn.example.com", families="a"),
        },
    )
    broken = PeerResult("", "could not open an unprivileged ICMPv6 socket: denied", failed=True)
    state, calls = _mixed_run(tmp_path, config, broken, host_v6_flags=0x80)
    assert state.ok is False
    assert "gw.example.com" in state.error and "ICMPv6 socket" in state.error
    assert ("gw.example.com", [IPV4]) in calls and ("vpn.example.com", [IPV4]) in calls
    silent, _calls = _mixed_run(tmp_path, config, PeerResult("", "peer did not answer"), host_v6_flags=0x80)
    assert silent.ok is True and silent.error == ""


def test_a_non_ascii_key_in_a_per_name_table_is_quoted_so_the_file_stays_valid_toml(tmp_path: Path) -> None:
    import tomllib

    path = tmp_path / "config.toml"
    path.write_text(
        'admin_users = ["ops"]\n\n[dynamic_dns]\nenabled = true\nnames = ["gw.example.com"]\n\n'
        '[dynamic_dns.records."gw.example.com"]\n"familíes" = "a"\n'
    )
    with pytest.raises(DynamicDnsStorageError, match="unknown setting"):
        load_dynamic_dns_config_strict(path)
    from app.smtp_config import _dump_toml

    text = _dump_toml({"admin_users": ["ops"], "dynamic_dns": {"records": {"gw.example.com": {"familíes": "a"}}}})
    assert '"familíes" = "a"' in text
    assert tomllib.loads(text)["dynamic_dns"]["records"]["gw.example.com"]["familíes"] == "a"
    assert tomllib.loads(text)["admin_users"] == ["ops"]


def test_an_echo_that_cannot_be_sent_is_a_probe_failure_not_silence() -> None:
    class Unroutable(_FakeSocket):
        def sendto(self, packet: bytes, address: tuple) -> None:
            raise OSError("Network is unreachable")

    with patch("app.dynamic_dns_peer.socket.socket", return_value=Unroutable([])):
        with pytest.raises(PeerProbeError, match="could not send"):
            icmp6_echo(PEER_V6, 1, attempts=1)
    result = resolve_peer_ipv6(
        MAC, prefixes=(PREFIX,), timeout=1, probe=lambda *_a: (_ for _ in ()).throw(PeerProbeError("no route"))
    )
    assert result.failed is True and result.address == ""


def test_an_unreadable_neighbor_table_is_a_probe_failure_not_an_unknown_mac(tmp_path: Path) -> None:
    result = resolve_peer_ipv6(
        PEER_IPV4,
        prefixes=(PREFIX,),
        timeout=1,
        arp_path=tmp_path / "no-such-table",
        probe=lambda _a, _t: True,
        nudge=lambda _a: None,
    )
    assert result.failed is True and "neighbor table" in result.note


def test_a_peer_not_reached_before_the_deadline_is_not_probed_and_is_a_failure() -> None:
    probed: list[str] = []

    def probe(address: str, _timeout: float) -> bool:
        probed.append(address)
        return True

    result = resolve_peer_ipv6(MAC, prefixes=(PREFIX,), timeout=1, probe=probe, deadline=time.monotonic() - 1)
    assert probed == []
    assert result.failed is True and "time budget" in result.note
    ahead = resolve_peer_ipv6(MAC, prefixes=(PREFIX,), timeout=1, probe=probe, deadline=time.monotonic() + 60)
    assert ahead.address == PEER_V6 and ahead.failed is False


def test_every_peer_is_resolved_against_one_shared_future_deadline(tmp_path: Path) -> None:
    seen: list[float] = []

    def resolve(_peer: str, **kwargs: object) -> PeerResult:
        seen.append(float(kwargs["deadline"]))  # type: ignore[arg-type]
        return PeerResult(PEER_V6, "")

    config = _config(
        "one.example.com",
        "two.example.com",
        **{
            "one": NameOptions(name="one.example.com", ipv6_peer=MAC),
            "two": NameOptions(name="two.example.com", ipv6_peer="52:54:00:00:00:02"),
        },
    )
    found = DiscoveredAddresses(ipv4=IPV4, ipv6=HOST_V6, ipv6_note="", prefixes=(PREFIX,))
    before = time.monotonic()
    _targets(config, found, resolve_peer=resolve, timeout=1)
    assert len(seen) == 2 and seen[0] == seen[1]
    assert before + 30 < seen[0] < before + 120


def test_a_silent_peer_says_the_existing_record_was_not_touched(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    state = _run(tmp_path, config, peer=PeerResult("", "peer did not answer"), calls=[])
    assert "left unchanged" in state.names[0].detail
    host = _config("host.example.com")
    quiet_host = _run(
        tmp_path, host, peer=PeerResult("", ""), calls=[], host_v6="2606:4700:4700::1", state_name="h.json"
    )
    assert "left unchanged" not in quiet_host.names[0].detail


def test_a_peer_with_no_neighbor_entry_is_not_probed_after_the_budget_ran_out(tmp_path: Path) -> None:
    result = resolve_peer_ipv6(
        PEER_IPV4,
        prefixes=(PREFIX,),
        timeout=1,
        arp_path=_arp(tmp_path),
        nudge=lambda _a: None,
        probe=lambda _a, _t: True,
        deadline=time.monotonic() - 1,
    )
    assert result.failed is True and "time budget" in result.note


def test_a_neighbor_lookup_that_cannot_be_sent_is_a_probe_failure_not_an_unknown_mac(tmp_path: Path) -> None:
    arp = tmp_path / "arp"
    arp.write_text(ARP_HEADER)
    with patch("app.dynamic_dns_peer.socket.socket", side_effect=OSError("Network is unreachable")):
        result = resolve_peer_ipv6(PEER_IPV4, prefixes=(PREFIX,), timeout=1, arp_path=arp, probe=lambda _a, _t: True)
    assert result.failed is True and "neighbor lookup" in result.note and "Network is unreachable" in result.note


def test_one_address_failing_to_probe_does_not_stop_the_search_for_another(tmp_path: Path) -> None:
    def probe(address: str, _timeout: float) -> bool:
        if address == PEER_V6:
            raise PeerProbeError("no route to the first prefix")
        return True

    found = resolve_peer_ipv6(MAC, prefixes=(PREFIX, OTHER_PREFIX), timeout=1, probe=probe)
    assert found == PeerResult(OTHER_PEER_V6, "", probed=True)

    def all_fail(address: str, _timeout: float) -> bool:
        raise PeerProbeError(f"no route to {address}")

    failed = resolve_peer_ipv6(MAC, prefixes=(PREFIX, OTHER_PREFIX), timeout=1, probe=all_fail)
    assert failed.failed is True and PEER_V6 in failed.note and OTHER_PEER_V6 in failed.note

    def silent_then_error(address: str, _timeout: float) -> bool:
        if address == PEER_V6:
            return False
        raise PeerProbeError("no route")

    mixed = resolve_peer_ipv6(MAC, prefixes=(PREFIX, OTHER_PREFIX), timeout=1, probe=silent_then_error)
    assert mixed.failed is True


def test_a_dual_stack_peer_name_with_no_prefix_here_fails_the_check_but_still_publishes_its_a(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    state, calls = _mixed_run(
        tmp_path, config, PeerResult("", "no stable global IPv6 prefix on this host"), host_v6_flags=0x01
    )
    assert state.ok is False and "gw.example.com" in state.error
    assert calls == [("gw.example.com", [IPV4])]
    quiet, _calls = _mixed_run(tmp_path, config, PeerResult("", "peer did not answer"), host_v6_flags=0x80)
    assert quiet.ok is True and quiet.error == ""


def test_a_failed_config_read_keeps_the_snapshot_coverage(tmp_path: Path) -> None:
    from app.dynamic_dns import record_config_failure

    config = _config("a.example.com", "b.example.com")
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    state_path = tmp_path / "state.json"
    with (
        patch("app.dynamic_dns.sync_dns_address_set", return_value=SyncResult("x", "updated", "set")),
        patch("app.dynamic_dns._snapshot"),
    ):
        assert run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=state_path,
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=lambda _message: True,
        ).ok
    published = json.loads(state_path.read_text())["snapshot_key"]
    assert published
    failure = record_config_failure("config.toml is unreadable", state_path=state_path)
    assert failure.ok is False
    assert json.loads(state_path.read_text())["snapshot_key"] == published


def test_a_failed_a_sync_does_not_hide_why_the_peer_aaaa_was_left_alone(tmp_path: Path) -> None:
    config = _config("gw.example.com", **{"gw": NameOptions(name="gw.example.com", ipv6_peer=MAC)})
    proc = tmp_path / "if_inet6"
    proc.write_text(_proc(HOST_V6))
    with (
        patch("app.dynamic_dns.sync_dns_address_set", return_value=SyncResult("gw.example.com", "failed", "A boom")),
        patch("app.dynamic_dns._snapshot"),
    ):
        state = run_dynamic_dns(
            config,
            cf_headers={"Authorization": "Bearer t"},
            timeout=1,
            max_retries=1,
            state_path=tmp_path / "state.json",
            fetch=_agree,
            proc_if_inet6=proc,
            alerter=lambda _message: True,
            resolve_peer=lambda *_a, **_k: PeerResult("", "peer did not answer"),
        )
    detail = state.names[0].detail
    assert "A boom" in detail and "peer did not answer" in detail and "left unchanged" in detail
    assert state.names[0].a == "failed" and state.names[0].aaaa == "skipped"
