"""Must-not-reach tests (ARES-2634): who is tried, what is tried, and what the socket said.

Raw attempts only: the verdict is ares' ``judge_pair``. Nothing here dials off the box; the outcome
mapping is driven through a stand-in for ``dial_guard.open_vetted`` and, for the two outcomes a
real socket can produce locally, a listener and a closed port on 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
from dataclasses import dataclass

import pytest

from agent import dial_guard, reach_test
from agent.reach_test import (
    CONTROL_ADDRESSES,
    LIVENESS_PORTS,
    ReachOutcome,
    plan,
    run_reach_tests,
    spread_sample,
)

_NET = ipaddress.IPv4Network


@dataclass(frozen=True)
class _Rule:
    cidr: str
    ports: tuple[int, ...]
    hosts: tuple[str, ...] = ()


def _allow(_network: object) -> None:
    return None


def _addresses(values: list[ipaddress.IPv4Address]) -> list[str]:
    return [str(v) for v in values]


# --- who is tried -------------------------------------------------------------------------------


def test_a_spread_sample_reaches_both_ends_of_the_range_and_repeats_exactly() -> None:
    first = spread_sample(_NET("10.9.0.0/24"), 4, usable=lambda _a: True)
    again = spread_sample(_NET("10.9.0.0/24"), 4, usable=lambda _a: True)

    assert _addresses(first) == ["10.9.0.1", "10.9.0.85", "10.9.0.169", "10.9.0.254"]
    assert first == again  # deterministic: a re-run tests the same addresses


def test_a_spread_sample_walks_past_an_address_it_may_not_use() -> None:
    refused = {ipaddress.IPv4Address("10.9.0.1"), ipaddress.IPv4Address("10.9.0.254")}

    picked = spread_sample(_NET("10.9.0.0/24"), 4, usable=lambda a: a not in refused)

    assert ipaddress.IPv4Address("10.9.0.1") not in picked
    assert _addresses(picked)[0] == "10.9.0.2"
    assert len(picked) == 3  # the last pick has nowhere left to walk to inside the range


def test_a_sample_larger_than_the_range_is_every_usable_address() -> None:
    assert _addresses(spread_sample(_NET("10.9.0.0/30"), 16, usable=lambda _a: True)) == [
        "10.9.0.1",
        "10.9.0.2",
    ]


def test_centred_controls_stay_off_the_addresses_a_server_would_use() -> None:
    picked = spread_sample(_NET("10.9.0.0/24"), 3, usable=lambda _a: True, centred=True)

    assert _addresses(picked) == ["10.9.0.43", "10.9.0.128", "10.9.0.212"]


def test_named_hosts_are_tried_with_controls_the_operator_did_not_name() -> None:
    rule = _Rule(cidr="10.20.0.0/24", ports=(445,), hosts=("10.20.0.10", "10.20.0.11"))

    p = plan(rule, sample=16, exclude=[], refusal=_allow)

    assert p.sampled is False
    assert p.candidates[:2] == ("10.20.0.10", "10.20.0.11")
    controls = p.candidates[2:]
    assert len(controls) == CONTROL_ADDRESSES
    assert not set(controls) & set(rule.hosts)


def test_no_named_hosts_means_a_sample_of_the_requested_size() -> None:
    p = plan(_Rule(cidr="10.20.0.0/16", ports=(445,)), sample=8, exclude=[], refusal=_allow)

    assert p.sampled is True
    assert len(p.candidates) == 8
    assert p.candidates[0] == "10.20.0.1" and p.candidates[-1] == "10.20.255.254"


def test_the_liveness_set_is_tried_beside_the_rule_ports_without_repeating_them() -> None:
    p = plan(_Rule(cidr="10.20.0.0/24", ports=(445, 1433)), sample=4, exclude=[], refusal=_allow)

    assert p.rule_ports == (445, 1433)
    assert p.liveness_ports == tuple(port for port in LIVENESS_PORTS if port != 445)


def test_excluded_addresses_are_never_candidates() -> None:
    rule = _Rule(cidr="10.20.0.0/24", ports=(445,), hosts=("10.20.0.10", "10.20.0.200"))

    p = plan(rule, sample=16, exclude=[_NET("10.20.0.128/25")], refusal=_allow)

    assert "10.20.0.200" not in p.candidates
    assert "10.20.0.10" in p.candidates
    assert all(ipaddress.IPv4Address(c) not in _NET("10.20.0.128/25") for c in p.candidates)


def test_the_never_dial_list_holds_inside_a_must_not_reach_range() -> None:
    # Alibaba's metadata service sits inside CGNAT space, which a rule may name
    named = plan(
        _Rule(cidr="100.100.100.0/24", ports=(80,), hosts=("100.100.100.200",)),
        sample=4,
        exclude=[],
        refusal=_allow,
    )
    sampled = plan(
        _Rule(cidr="100.100.100.192/28", ports=(80,)), sample=32, exclude=[], refusal=_allow
    )

    assert "100.100.100.200" not in named.candidates
    assert "100.100.100.200" not in sampled.candidates
    assert len(sampled.candidates) == 13  # the /28's 14 hosts, less the one never dialled


def test_a_refused_rule_is_planned_with_its_reason_and_nothing_to_try() -> None:
    p = plan(
        _Rule(cidr="10.20.0.0/24", ports=(445,)),
        sample=4,
        exclude=[],
        refusal=lambda _network: "not inside ARES_NETWORKS (10.1.0.0/16)",
    )

    assert p.refused == "not inside ARES_NETWORKS (10.1.0.0/16)"
    assert p.candidates == ()


def test_an_ipv6_rule_is_refused_with_a_plain_reason() -> None:
    p = plan(
        _Rule(cidr="fd00:1::/64", ports=(445,)),
        sample=4,
        exclude=[],
        refusal=lambda network: dial_guard.segment_refusal(network, ceiling=None),
    )

    assert p.candidates == ()
    assert p.refused is not None and "IPv4" in p.refused


# --- what is tried, and what is reported --------------------------------------------------------


def _scripted(outcomes: dict[tuple[str, int], ReachOutcome], calls: list[tuple[str, int]]):
    async def connect(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
        calls.append((ip, port))
        await asyncio.sleep(0)
        return outcomes.get((ip, port), ReachOutcome.TIMEOUT), 7

    return connect


async def test_every_rule_reports_its_attempts_once_each_in_the_operators_order() -> None:
    calls: list[tuple[str, int]] = []
    rules = [
        _Rule(cidr="10.20.0.0/24", ports=(445,), hosts=("10.20.0.10",)),
        _Rule(cidr="10.30.0.0/24", ports=(1433,)),
    ]

    tests, complete = await run_reach_tests(
        rules,
        sample=2,
        exclude=[],
        refusal=_allow,
        deadline=float("inf"),
        connect=_scripted({("10.20.0.10", 445): ReachOutcome.OPEN}, calls),
    )

    assert complete is True
    assert [t.cidr for t in tests] == ["10.20.0.0/24", "10.30.0.0/24"]
    assert [t.sampled for t in tests] == [False, True]
    assert len(calls) == len(set(calls))  # never retried
    first = tests[0]
    # 445 is a liveness port too, and is tried once, as the rule's
    assert len(first.attempts) == (1 + CONTROL_ADDRESSES) * len({445, *LIVENESS_PORTS})
    opened = [a for a in first.attempts if a.outcome is ReachOutcome.OPEN]
    assert [(a.ip, a.port, a.elapsed_ms) for a in opened] == [("10.20.0.10", 445, 7)]


async def test_rule_ports_go_before_any_liveness_port() -> None:
    calls: list[tuple[str, int]] = []
    rules = [
        _Rule(cidr="10.20.0.0/24", ports=(445,)),
        _Rule(cidr="10.30.0.0/24", ports=(1433,)),
    ]

    await run_reach_tests(
        rules,
        sample=2,
        exclude=[],
        refusal=_allow,
        deadline=float("inf"),
        concurrency=1,
        connect=_scripted({}, calls),
    )

    ports = [port for _, port in calls]
    rule_part, liveness_part = ports[:4], ports[4:]
    assert sorted(set(rule_part)) == [445, 1433]
    assert 1433 not in liveness_part and len(liveness_part) == 2 * 6 + 2 * 5


async def test_a_refused_rule_still_reports_a_test_with_no_attempts() -> None:
    calls: list[tuple[str, int]] = []

    tests, complete = await run_reach_tests(
        [_Rule(cidr="10.20.0.0/24", ports=(445,))],
        sample=4,
        exclude=[],
        refusal=lambda _network: "not private IPv4 space",
        deadline=float("inf"),
        connect=_scripted({}, calls),
    )

    assert complete is True
    assert calls == []
    assert tests[0].refused == "not private IPv4 space"
    assert tests[0].attempts == []


async def test_the_deadline_stops_new_attempts_and_says_so() -> None:
    now = [0.0]
    calls: list[tuple[str, int]] = []

    async def connect(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
        calls.append((ip, port))
        now[0] += timeout  # every attempt waits out its whole timeout
        return ReachOutcome.TIMEOUT, int(timeout * 1000)

    tests, complete = await run_reach_tests(
        [_Rule(cidr="10.20.0.0/24", ports=(445,))],
        sample=4,
        exclude=[],
        refusal=_allow,
        deadline=10.0,
        concurrency=1,
        timeout=3.0,
        clock=lambda: now[0],
        connect=connect,
    )

    assert complete is False
    # 0, 3 and 6 leave a whole 3s attempt before 10; at 9 one no longer fits, so it never starts
    assert len(calls) == 3
    assert {port for _, port in calls} == {445}  # the rule port, which the verdict rests on
    assert len(tests[0].attempts) == 3


async def test_attempts_in_flight_never_exceed_the_concurrency() -> None:
    in_flight = 0
    peak = 0

    async def connect(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0)
        in_flight -= 1
        return ReachOutcome.REFUSED, 1

    await run_reach_tests(
        [_Rule(cidr="10.20.0.0/24", ports=(445,))],
        sample=16,
        exclude=[],
        refusal=_allow,
        deadline=float("inf"),
        concurrency=5,
        connect=connect,
    )

    assert peak == 5


# --- outcome mapping ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raised", "outcome"),
    [
        pytest.param(ConnectionRefusedError(), ReachOutcome.REFUSED, id="rst"),
        pytest.param(TimeoutError(), ReachOutcome.TIMEOUT, id="silence"),
        pytest.param(
            OSError(errno.ENETUNREACH, "Network unreachable"), ReachOutcome.UNREACHABLE, id="net"
        ),
        pytest.param(
            OSError(errno.EHOSTUNREACH, "No route to host"), ReachOutcome.UNREACHABLE, id="host"
        ),
        pytest.param(OSError(errno.EACCES, "Permission denied"), ReachOutcome.ERROR, id="other"),
        pytest.param(RuntimeError("boom"), ReachOutcome.ERROR, id="unexpected"),
    ],
)
async def test_each_socket_answer_maps_to_one_outcome(
    monkeypatch: pytest.MonkeyPatch, raised: BaseException, outcome: ReachOutcome
) -> None:
    async def open_vetted(_ip: str, _port: int, *, timeout: float):
        raise raised

    monkeypatch.setattr(reach_test.dial_guard, "open_vetted", open_vetted)

    got, elapsed = await reach_test.attempt("10.20.0.10", 445, timeout=1.0)

    assert got is outcome
    assert elapsed >= 0


async def test_an_address_the_guard_refuses_is_an_error_and_is_never_dialled() -> None:
    # the real open_vetted: loopback is refused before any socket exists
    outcome, _ = await reach_test.attempt("127.0.0.1", 1, timeout=0.5)

    assert outcome is ReachOutcome.ERROR


async def test_a_local_listener_is_open_and_a_closed_port_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # real sockets, on this box only: open_vetted refuses loopback by design, so the stand-in
    # connects to 127.0.0.1 in place of the private address the test names
    server = await asyncio.start_server(lambda _r, w: w.close(), "127.0.0.1", 0)
    listening = server.sockets[0].getsockname()[1]
    probe = await asyncio.start_server(lambda _r, w: w.close(), "127.0.0.1", 0)
    closed = probe.sockets[0].getsockname()[1]
    probe.close()
    await probe.wait_closed()
    ports = {445: listening, 446: closed}

    async def open_vetted(_ip: str, port: int, *, timeout: float):
        return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", ports[port]), timeout)

    monkeypatch.setattr(reach_test.dial_guard, "open_vetted", open_vetted)
    try:
        opened = await reach_test.attempt("10.20.0.10", 445, timeout=2.0)
        refused = await reach_test.attempt("10.20.0.10", 446, timeout=2.0)
    finally:
        server.close()
        await server.wait_closed()

    assert opened[0] is ReachOutcome.OPEN
    assert refused[0] is ReachOutcome.REFUSED


def test_the_outcome_vocabulary_matches_the_contract() -> None:
    # mirrors ReachOutcome in ares/domain/network_assessment.py
    assert [o.value for o in ReachOutcome] == ["open", "refused", "timeout", "unreachable", "error"]
