"""What a failing ping or TCP probe says about the other probes of its host (#450)."""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from app.infra_probes import InfraResult
from app.infra_remote import ROLE_REMOTE, probe_ping, probe_remote, probe_tcp
from app.infra_remote_context import (
    ANSWERED,
    LOCAL,
    REFUSED,
    SILENT,
    Observed,
    add_sibling_context,
    targets_by_probe,
)

ENTRIES: list[object] = [
    {"id": "ping:site", "kind": "ping", "host": "Site.example.com"},
    {"id": "tcp:ssh", "kind": "tcp", "host": "site.example.com", "port": 22},
    {"id": "tcp:dotted", "kind": "tcp", "host": "site.example.com.", "port": 80},
    {"id": "tcp:web", "kind": "tcp", "host": "site.example.com", "port": 443},
    {"id": "ping:site2", "kind": "ping", "host": "site.example.com"},
    {"id": "ping:other", "kind": "ping", "host": "other.example.com"},
    {"id": "udp:site", "kind": "udp", "host": "site.example.com", "port": 1194},
    {"id": "bad", "kind": [], "host": "site.example.com"},
    "not a mapping",
]
STATUS = {ANSWERED: "ok", REFUSED: "fail", SILENT: "fail", LOCAL: "fail"}


def _obs(address: str, outcome: str) -> Observed:
    return Observed(address, f"{address} {outcome}", ROLE_REMOTE, STATUS[outcome], outcome)


def _run(**outcomes: str) -> dict[str, InfraResult]:
    results: list[InfraResult] = [_obs(name.replace("__", ":"), outcome) for name, outcome in outcomes.items()]
    return {r.address: r for r in add_sibling_context(results, targets_by_probe(ENTRIES))}


def test_only_ping_and_tcp_entries_with_a_host_are_paired_and_the_host_is_normalised() -> None:
    found = targets_by_probe(ENTRIES)
    assert found["ping:site"] == ("ping", "site.example.com")
    assert found["tcp:ssh"] == ("tcp", "site.example.com")
    assert found["tcp:dotted"] == ("tcp", "site.example.com.")  # a dotted name is a different name to the resolver
    assert "udp:site" not in found and "bad" not in found  # an unhashable kind is ignored, not an error


def test_both_silent_reads_as_down() -> None:
    out = _run(ping__site=SILENT, tcp__ssh=SILENT)
    assert "may be down" in out["ping:site"].detail
    assert "may be down" in out["tcp:ssh"].detail
    assert "tcp:ssh got no answer" in out["ping:site"].detail


def test_ping_answering_and_a_refused_port_reads_as_stopped_or_another_owner() -> None:
    out = _run(ping__site=ANSWERED, tcp__ssh=REFUSED)
    assert "TCP connection was refused" in out["tcp:ssh"].detail
    assert out["ping:site"].detail == "ping:site answered"  # a passing row is untouched


def test_ping_answering_and_a_silent_port_reads_as_broken_inbound_traffic() -> None:
    assert "traffic may be broken or filtered" in _run(ping__site=ANSWERED, tcp__ssh=SILENT)["tcp:ssh"].detail


def test_a_refusal_is_a_reply_so_a_silent_ping_is_not_called_down() -> None:
    out = _run(ping__site=SILENT, tcp__ssh=REFUSED)
    assert "may be down" not in out["ping:site"].detail + out["tcp:ssh"].detail
    assert "ICMP may be filtered" in out["ping:site"].detail
    assert "TCP connection was refused while ping got no reply" in out["tcp:ssh"].detail


def test_each_failing_row_is_read_by_its_own_outcome_when_a_host_has_several_probes() -> None:
    # ping silent, one port accepts, the other is silent: the failing port is read against the ping alone
    out = _run(ping__site=SILENT, tcp__ssh=ANSWERED, tcp__web=SILENT)
    assert "ICMP may be filtered" in out["ping:site"].detail
    assert "may be down" in out["tcp:web"].detail and "ping:site got no answer" in out["tcp:web"].detail
    assert "tcp:ssh" not in out["tcp:web"].detail  # only the other kind is listed
    # a refusal keeps its context when another port answers
    out = _run(ping__site=SILENT, tcp__ssh=REFUSED, tcp__web=ANSWERED)
    assert "TCP connection was refused while ping got no reply" in out["tcp:ssh"].detail
    # two ports with different failures: each is read on its own result
    out = _run(ping__site=ANSWERED, tcp__ssh=REFUSED, tcp__web=SILENT)
    assert "was refused" in out["tcp:ssh"].detail and "was refused" not in out["tcp:web"].detail
    assert "traffic may be broken or filtered" in out["tcp:web"].detail


def test_a_second_ping_does_not_stand_in_for_a_tcp_probe() -> None:
    out = _run(ping__site=SILENT, ping__site2=ANSWERED)
    assert out["ping:site"].detail == "ping:site silent"


def test_a_local_failure_is_not_listed_among_the_siblings() -> None:
    out = _run(ping__site=SILENT, tcp__ssh=ANSWERED, tcp__web=LOCAL)
    assert "tcp:web" not in out["ping:site"].detail


def test_a_failure_on_the_probing_machine_is_neither_explained_nor_used() -> None:
    out = _run(ping__site=LOCAL, tcp__ssh=SILENT)
    assert out["ping:site"].detail == "ping:site local"
    assert out["tcp:ssh"].detail == "tcp:ssh silent"  # a local ping failure says nothing about the host


def test_rows_with_no_observation_are_left_alone_and_not_counted() -> None:
    crashed = InfraResult("tcp:ssh", "probe error: ValueError", ROLE_REMOTE, "fail")
    budget = InfraResult("tcp:web", "did not finish within the pass budget", ROLE_REMOTE, "fail")
    skipped = InfraResult("ping:site2", "not probed", ROLE_REMOTE, "skip")
    results: list[InfraResult] = [_obs("ping:site", SILENT), crashed, budget, skipped]
    out = add_sibling_context(results, targets_by_probe(ENTRIES))
    assert [(r.address, r.detail, r.status) for r in out] == [(r.address, r.detail, r.status) for r in results]


def test_status_and_order_never_change() -> None:
    results: list[InfraResult] = [_obs("tcp:ssh", SILENT), _obs("ping:site", SILENT), _obs("ping:other", ANSWERED)]
    out = add_sibling_context(results, targets_by_probe(ENTRIES))
    assert [(r.address, r.status) for r in out] == [(r.address, r.status) for r in results]


class _Stream:
    """A TCP socket whose `connect` raises the next scripted error, or succeeds on a non-exception."""

    script: list[object] = []
    connected: list[object] = []

    def __init__(self, *_args) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None

    def settimeout(self, _value) -> None:
        return None

    def connect(self, sockaddr) -> None:
        self.connected.append(sockaddr)
        step = self.script.pop(0)
        if isinstance(step, BaseException):
            raise step


def _tcp(*steps: object, addresses: tuple[object, ...] = (("192.0.2.1", 1),)) -> InfraResult:
    family = socket.AF_INET6 if len(addresses[0]) == 4 else socket.AF_INET  # type: ignore[arg-type]
    infos = [(family, socket.SOCK_STREAM, 6, "", address) for address in addresses]
    _Stream.script = list(steps)
    _Stream.connected = []
    with (
        patch("app.infra_remote.socket.getaddrinfo", return_value=infos),
        patch("app.infra_remote.socket.socket", _Stream),
    ):
        return probe_tcp(id="t", host="h", port=1, timeout=1)


def test_probe_tcp_records_refusal_and_silence_from_the_error_not_from_text() -> None:
    refused = _tcp(ConnectionRefusedError(111, "x"))
    silent = _tcp(TimeoutError())
    other = _tcp(OSError(113, "No route to host"))
    assert [r.detail for r in (refused, silent)] == ["h:1: x", "h:1: TimeoutError"]  # the text is what it was before
    assert [getattr(r, "outcome", None) for r in (refused, silent, other)] == [REFUSED, SILENT, LOCAL]
    with patch("app.infra_remote.socket.getaddrinfo", side_effect=socket.gaierror(-2, "nope")):
        assert probe_tcp(id="t", host="h", port=1, timeout=1).outcome == LOCAL  # type: ignore[attr-defined]


def test_probe_tcp_connects_to_the_whole_sockaddr_so_a_scoped_ipv6_address_keeps_its_interface() -> None:
    scoped = ("fe80::1", 1, 0, 3)
    result = _tcp(None, addresses=(scoped,))
    assert result.status == "ok" and _Stream.connected == [scoped]


def test_probe_tcp_keeps_a_refusal_when_a_later_address_times_out() -> None:
    two = (("192.0.2.1", 1), ("192.0.2.2", 1))
    mixed = _tcp(ConnectionRefusedError(111, "refused"), TimeoutError(), addresses=two)
    assert mixed.outcome == REFUSED and "refused" in mixed.detail  # type: ignore[attr-defined]
    both_silent = _tcp(TimeoutError(), TimeoutError(), addresses=two)
    assert both_silent.outcome == SILENT  # type: ignore[attr-defined]
    assert _tcp(TimeoutError(), OSError(101, "unreachable"), addresses=two).outcome == LOCAL  # type: ignore[attr-defined]
    ok = _tcp(TimeoutError(), None, addresses=two)
    assert ok.status == "ok" and ok.outcome == ANSWERED  # type: ignore[attr-defined]


def test_probe_remote_adds_the_context_to_a_list_that_shares_a_host(tmp_path: Path) -> None:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(
        "probes:\n"
        "  - {id: ping:site, kind: ping, host: site.example.com}\n"
        "  - {id: tcp:site-ssh, kind: tcp, host: site.example.com, port: 22}\n"
        "  - {id: tcp:no-port, kind: tcp, host: site.example.com}\n"
        "  - {id: bad, kind: [], host: site.example.com}\n"
    )
    with (
        patch("app.infra_remote.probe_ping", return_value=_obs("ping:site", ANSWERED)),
        patch("app.infra_remote.probe_tcp", return_value=_obs("tcp:site-ssh", SILENT)),
    ):
        results = {r.address: r for r in probe_remote(home_dir=tmp_path, timeout=1, host="probe-host")}
    assert "traffic may be broken or filtered" in results["tcp:site-ssh"].detail
    assert "traffic" not in results["tcp:no-port"].detail  # a configuration error is not a probe result
    assert results["bad"].status == "fail"  # the malformed entry still reports instead of raising


def _ping_with(sock_factory) -> InfraResult:
    infos = [(socket.AF_INET, socket.SOCK_DGRAM, 1, "", ("192.0.2.1", 0))]
    with (
        patch("app.infra_remote.socket.getaddrinfo", return_value=infos),
        patch("app.infra_remote.socket.socket", side_effect=sock_factory),
    ):
        return probe_ping(id="p", host="h", timeout=1)


class _Sock:
    def __init__(self, recv) -> None:
        self._recv = recv

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None

    def settimeout(self, _value) -> None:
        return None

    def sendto(self, *_args) -> None:
        return None

    def recvfrom(self, _size):
        return self._recv()


def test_probe_ping_records_what_it_saw_not_text() -> None:
    sequence = os.getpid() & 0xFFFF
    reply = struct.pack("!BBHHH", 0, 0, 0, 0, sequence) + b"home-warden"

    def silent():
        raise TimeoutError

    def broken():
        raise OSError(101, "Network is unreachable")

    assert _ping_with(lambda *_a: _Sock(lambda: (reply, ("192.0.2.1", 0)))).outcome == ANSWERED  # type: ignore[attr-defined]
    assert _ping_with(lambda *_a: _Sock(silent)).outcome == SILENT  # type: ignore[attr-defined]
    assert _ping_with(lambda *_a: _Sock(broken)).outcome == LOCAL  # type: ignore[attr-defined]
    denied = PermissionError(1, "denied")
    assert _ping_with(_raise(denied)).outcome == LOCAL  # type: ignore[attr-defined]
    with patch("app.infra_remote.socket.getaddrinfo", side_effect=socket.gaierror(-2, "nope")):
        assert probe_ping(id="p", host="h", timeout=1).outcome == LOCAL  # type: ignore[attr-defined]


def _raise(exc: Exception):
    def factory(*_args):
        raise exc

    return factory


def test_the_outcome_never_reaches_the_results_a_consumer_sees(tmp_path: Path) -> None:
    path = tmp_path / "hosts" / "probe-host" / "home-warden" / "probes.yml"
    path.parent.mkdir(parents=True)
    path.write_text(
        "probes:\n"
        "  - {id: ping:site, kind: ping, host: site.example.com}\n"
        "  - {id: tcp:site-ssh, kind: tcp, host: site.example.com, port: 22}\n"
    )
    with (
        patch("app.infra_remote.probe_ping", return_value=_obs("ping:site", ANSWERED)),
        patch("app.infra_remote.probe_tcp", return_value=_obs("tcp:site-ssh", SILENT)),
    ):
        results = probe_remote(home_dir=tmp_path, timeout=1, host="probe-host")
    assert {type(r) for r in results} == {InfraResult}
    assert all(set(asdict(r)) == {"address", "detail", "role", "status"} for r in results)


def test_a_row_names_at_most_three_peers_and_the_ones_behind_the_reading_come_first() -> None:
    entries: list[object] = [{"id": "ping:a", "kind": "ping", "host": "h.example.com"}]
    entries += [{"id": f"tcp:{n}", "kind": "tcp", "host": "h.example.com", "port": n} for n in range(1, 8)]
    # the first four are silent and the fifth answered: the answer must still be named
    results: list[InfraResult] = [_obs("ping:a", SILENT)]
    results += [_obs(f"tcp:{n}", SILENT if n < 5 else ANSWERED) for n in range(1, 8)]
    detail = add_sibling_context(results, targets_by_probe(entries))[0].detail
    assert "tcp:5 ok" in detail and "tcp:6 ok" in detail and "tcp:7 ok" in detail
    assert "and 4 more" in detail and "tcp:1 " not in detail
    assert "a TCP probe of this host got a reply" in detail
