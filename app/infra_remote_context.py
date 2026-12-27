"""Say what a failing ping or TCP probe's other probes of the same host saw (#450).

A `ping` probe alone cannot tell a host that is down from one that answers echoes while traffic to a service on it is
broken (a tunnel that is up but misrouted, an address another machine now holds). When a `ping` and a `tcp` probe name
the same host (compared as written, ignoring case), a failing one gets a line saying what the others saw and which
case that may be.

The reading uses only what each probe itself observed (`Observed.outcome`, set by the probe, never parsed from text).
A row that never got an answer (a configuration error, a probe stopped by the pass budget, a probe that crashed, a
failure on the probing machine such as a missing ICMP socket or a name that does not resolve) has no outcome and is
neither explained nor used to explain another row. Only the detail text of a row that already fails changes: a passing
row, a skip and every status are untouched, the outcome is dropped before the results leave this module so no output
gains a field, and the probe list format has no new setting. Two probes that name the same
host are taken to ask about the same machine, which a name with several addresses does not guarantee.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.infra_probes import InfraResult

ANSWERED = "answered"  # an echo came back, or a connection was accepted
REFUSED = "refused"  # something at the address refused the connection (a reply, so the address is up)
SILENT = "silent"  # nothing came back within the timeout
LOCAL = "local"  # failed on the probing machine, or for a reason that says nothing about the target

_KINDS = frozenset({"ping", "tcp"})
MAX_LISTED = 3  # peers named in one row, so a host with many probes cannot make an alert mail grow with them


@dataclass(frozen=True)
class Observed(InfraResult):
    """A result that records what the probe saw on the wire."""

    outcome: str = ""


def targets_by_probe(entries: list[object]) -> dict[str, tuple[str, str]]:
    """`{probe id: (kind, lower-cased host)}` for each `ping` and `tcp` entry that names one."""
    found: dict[str, tuple[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        probe_id, kind, host = entry.get("id"), entry.get("kind"), entry.get("host")
        if isinstance(probe_id, str) and isinstance(kind, str) and kind in _KINDS and isinstance(host, str) and host:
            found.setdefault(probe_id, (kind, host.lower()))
    return found


def add_sibling_context(results: list[InfraResult], targets: dict[str, tuple[str, str]]) -> list[InfraResult]:
    """`results` with each failing row explained by the probes of the other kind on its host; the order is kept."""
    by_host: dict[str, list[Observed]] = {}
    for result in results:
        target = targets.get(result.address)
        if target is not None and isinstance(result, Observed) and result.outcome not in ("", LOCAL):
            by_host.setdefault(target[1], []).append(result)
    out: list[InfraResult] = []
    for result in results:
        target = targets.get(result.address)
        if target is None or not isinstance(result, Observed) or result.status != "fail":
            out.append(_plain(result))
            continue
        wanted = "tcp" if target[0] == "ping" else "ping"
        peers = [o for o in by_host.get(target[1], []) if targets[o.address][0] == wanted]
        reading = _reading(result, target[0], peers)
        if reading is None:
            out.append(_plain(result))
            continue
        # The probes that drive the reading come first (a reply before silence), so the cut never hides them.
        listed = sorted(peers, key=lambda peer: peer.outcome == SILENT)
        seen = ", ".join(f"{peer.address} {_word(peer)}" for peer in listed[:MAX_LISTED])
        if len(peers) > MAX_LISTED:
            seen += f" and {len(peers) - MAX_LISTED} more"
        out.append(InfraResult(result.address, f"{result.detail}; same host: {seen}; {reading}", result.role, "fail"))
    return out


def _plain(result: InfraResult) -> InfraResult:
    """The result without the `outcome` field, so rows keep the shape every consumer (`asdict`) already sees."""
    return InfraResult(result.address, result.detail, result.role, result.status)


def _word(peer: Observed) -> str:
    return {ANSWERED: "ok", REFUSED: "refused", SILENT: "got no answer"}.get(peer.outcome, "failed")


def _reading(result: Observed, kind: str, peers: list[Observed]) -> str | None:
    """What the failing `result` means given the other kind's rows, or None when nothing sure can be said."""
    if result.outcome not in (REFUSED, SILENT) or not peers:
        return None
    answered = any(p.outcome == ANSWERED for p in peers)
    replied = any(p.outcome in (ANSWERED, REFUSED) for p in peers)  # a refusal is a reply too
    silent = all(p.outcome == SILENT for p in peers)
    if kind == "ping":  # no echo came back
        if replied:
            return "a TCP probe of this host got a reply while ping got none (ICMP may be filtered)"
        return "neither ping nor TCP got an answer: the host, or the path to it, may be down" if silent else None
    if result.outcome == REFUSED:
        if answered:
            return (
                "ping was answered but the TCP connection was refused: "
                "the service may be stopped, or another machine may hold the address"
            )
        return "the TCP connection was refused while ping got no reply (ICMP may be filtered)" if silent else None
    if answered:  # a silent port
        return (
            "ping was answered but the TCP probe got no response within the timeout: traffic may be broken or filtered"
        )
    return "neither ping nor this port got an answer: the host, or the path to it, may be down" if silent else None
