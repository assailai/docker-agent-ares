"""Mid-run probes (ARES-2635): the request, who gets which ports and checks, refusals, and the body.

Nothing here touches a real network. An autouse fixture replaces the TCP connect and the UDP
socket with ones that fail the test, and each test hands the probe the stand-in it means to use.
"""

from __future__ import annotations

import errno
import ipaddress
from collections.abc import Callable

import pytest

from agent import dial_guard, network_probe, udp_checks
from agent.network_probe import (
    NetworkProbeRequest,
    ProbeRefusal,
    ProbeRequestError,
    ProbeTarget,
    parse_request,
    plan_probe,
    run_probe,
)
from agent.reach_test import ReachOutcome
from agent.udp_checks import UdpCheckResult, UdpService, UdpState

_NET = ipaddress.IPv4Network


@pytest.fixture(autouse=True)
def _nothing_leaves_the_box(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_connect(ip: str, port: int, *_a: object, **_k: object) -> object:
        raise AssertionError(f"the test dialled {ip}:{port} without a stand-in")

    async def _no_socket(_factory: object, *, remote: object) -> object:
        raise AssertionError(f"the test opened a UDP socket (remote={remote}) without a stand-in")

    monkeypatch.setattr(dial_guard, "open_vetted", _no_connect)
    monkeypatch.setattr(udp_checks, "_open_datagram", _no_socket)


def _authorize_inside(*allowed: str) -> Callable[[str], ipaddress.IPv4Network]:
    networks = [_NET(a) for a in allowed]

    def authorize(cidr: str) -> ipaddress.IPv4Network:
        target = ipaddress.ip_network(cidr, strict=False)
        if target.version != 4:
            raise ValueError(f"only IPv4 ranges are supported, got {cidr}")
        if not any(target.subnet_of(net) for net in networks):
            raise ValueError(f"{target} is not inside ARES_NETWORKS ({', '.join(allowed)})")
        return target

    return authorize


def _probe(**fields: object) -> dict[str, object]:
    base: dict[str, object] = {
        "probe_id": "p-1",
        "hosts": ["10.5.0.10"],
        "tcp_ports": [445],
        "assessed": ["10.5.0.0/24"],
        "budget_seconds": 60,
    }
    return {**base, **fields}


# --- the request --------------------------------------------------------------------------------


def test_a_minimal_request_takes_the_defaults() -> None:
    request = parse_request(
        {"probe_id": "p-1", "hosts": ["10.5.0.10"], "tcp_ports": [445], "budget_seconds": 30}
    )

    assert request.udp == ()
    assert request.intrusive is False
    assert request.assessed == ()
    assert request.must_not_reach == ()


def test_a_full_request_is_normalized() -> None:
    request = parse_request(
        _probe(
            tcp_ports=[445, 22, 445],
            udp=["ssdp", "ntp", "ssdp"],
            assessed=["10.5.0.7/24", "10.5.0.0/24"],
            must_not_reach=[{"cidr": "10.9.0.0/24", "ports": [1433, 445], "label": "db"}],
        )
    )

    assert request.tcp_ports == (22, 445)
    assert request.udp == (UdpService.SSDP, UdpService.NTP)
    assert request.assessed == ("10.5.0.0/24",)
    assert request.must_not_reach[0].ports == (445, 1433)


def test_a_field_this_build_does_not_know_is_ignored_not_refused() -> None:
    assert parse_request(_probe(note="later")).probe_id == "p-1"


@pytest.mark.parametrize(
    ("probe", "fragment"),
    [
        pytest.param(None, "missing", id="absent"),
        pytest.param(["10.5.0.10"], "must be an object", id="not-an-object"),
        pytest.param({**_probe(), "probe_id": ""}, "probe_id", id="empty-id"),
        pytest.param(
            {k: v for k, v in _probe().items() if k != "budget_seconds"},
            "budget_seconds",
            id="no-budget",
        ),
        pytest.param(_probe(budget_seconds=0), "budget_seconds", id="budget-0"),
        pytest.param(_probe(budget_seconds=121), "120", id="budget-over-120"),
        pytest.param(_probe(hosts=[]), "hosts", id="no-hosts"),
        pytest.param(
            _probe(hosts=[f"10.5.0.{i}" for i in range(1, 18)]), "at most 16", id="17-hosts"
        ),
        pytest.param(_probe(tcp_ports=list(range(1, 34))), "at most 32", id="33-ports"),
        pytest.param(_probe(tcp_ports=[0]), "outside 1-65535", id="port-0"),
        pytest.param(_probe(tcp_ports=[True]), "integer", id="bool-port"),
        pytest.param(_probe(udp=["dns"]), "'ntp', 'ipmi', 'ssdp' or 'snmp'", id="unknown-check"),
        pytest.param(_probe(udp=["snmp"]), "intrusive", id="snmp-not-intrusive"),
        pytest.param(_probe(tcp_ports=[], udp=[]), "at least one", id="asks-nothing"),
        pytest.param(_probe(assessed=["8.8.8.0/24"]), "not an internal range", id="public"),
        pytest.param(_probe(assessed=["10.0.0.0/15"]), "at most 65536", id="wider-than-a-16"),
        pytest.param(
            _probe(must_not_reach=[{"cidr": "10.9.0.0/24", "ports": []}]), "ports", id="no-ports"
        ),
        pytest.param(
            _probe(must_not_reach=[{"cidr": "1.1.1.0/24", "ports": [53]}]),
            "not an internal range",
            id="public-rule",
        ),
    ],
)
def test_a_probe_this_agent_will_not_run_is_refused_with_a_plain_reason(
    probe: object, fragment: str
) -> None:
    with pytest.raises(ProbeRequestError) as raised:
        parse_request(probe)

    assert fragment in str(raised.value)
    assert "pydantic" not in str(raised.value)


# --- who gets what ------------------------------------------------------------------------------


def _plan(
    probe: dict[str, object],
    *,
    allowed: tuple[str, ...] = ("10.0.0.0/8",),
    ceiling: list[ipaddress.IPv4Network] | None = None,
) -> network_probe.ProbePlan:
    return plan_probe(
        NetworkProbeRequest.model_validate(probe),
        authorize=_authorize_inside(*allowed),
        ceiling=ceiling,
    )


def _reasons(refused: list[ProbeRefusal]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in refused:
        out.setdefault(item.target, []).append(item.reason)
    return out


def test_assessed_hosts_get_everything_and_must_not_reach_hosts_only_their_rule() -> None:
    plan = _plan(
        _probe(
            hosts=["10.5.0.10", "10.9.0.20", "10.7.0.1"],
            tcp_ports=[22, 445, 1433],
            udp=["ntp", "ipmi"],
            must_not_reach=[{"cidr": "10.9.0.0/24", "ports": [445, 3389]}],
        )
    )

    assert plan.targets == [
        ProbeTarget(
            ip="10.5.0.10", tcp_ports=(22, 445, 1433), udp=(UdpService.NTP, UdpService.IPMI)
        ),
        ProbeTarget(ip="10.9.0.20", tcp_ports=(445,), udp=()),
    ]
    reasons = _reasons(plan.refused)
    assert len(reasons["10.9.0.20"]) == 2
    assert reasons["10.9.0.20"][0].startswith("tcp 22, 1433 not tried")
    assert "(445, 3389)" in reasons["10.9.0.20"][0]
    assert reasons["10.9.0.20"][1] == (
        "udp ntp, ipmi not sent: no UDP check is sent into a must-not-reach range"
    )
    assert reasons["10.7.0.1"] == ["not inside an assessed or must-not-reach range of this probe"]


def test_a_must_not_reach_host_asked_for_none_of_its_rules_ports_is_not_dialled_at_all() -> None:
    plan = _plan(
        _probe(
            hosts=["10.9.0.20"],
            tcp_ports=[22],
            must_not_reach=[{"cidr": "10.9.0.0/24", "ports": [445]}],
        )
    )

    assert plan.targets == []
    assert [r.target for r in plan.refused] == ["10.9.0.20"]


def test_overlapping_rules_allow_the_ports_of_every_rule_that_covers_the_host() -> None:
    plan = _plan(
        _probe(
            hosts=["10.9.5.5"],
            tcp_ports=[22, 445, 1433],
            must_not_reach=[
                {"cidr": "10.9.0.0/16", "ports": [445]},
                {"cidr": "10.9.5.0/24", "ports": [1433]},
            ],
        )
    )

    assert plan.targets == [ProbeTarget(ip="10.9.5.5", tcp_ports=(445, 1433), udp=())]


def test_a_host_in_both_an_assessed_and_a_must_not_reach_range_is_assessed() -> None:
    plan = _plan(
        _probe(
            hosts=["10.5.0.10"],
            tcp_ports=[22, 445],
            must_not_reach=[{"cidr": "10.5.0.0/28", "ports": [445]}],
        )
    )

    assert plan.targets == [ProbeTarget(ip="10.5.0.10", tcp_ports=(22, 445), udp=())]


def test_an_assessed_range_this_agent_will_not_touch_refuses_its_hosts_with_the_reason() -> None:
    plan = _plan(_probe(hosts=["10.5.0.10"]), allowed=("10.6.0.0/16",))

    assert plan.targets == []
    (refusal,) = plan.refused
    assert refusal.target == "10.5.0.10"
    assert refusal.reason.startswith("inside assessed range 10.5.0.0/24")
    assert "not inside ARES_NETWORKS" in refusal.reason


def test_a_must_not_reach_range_outside_ares_networks_refuses_its_hosts() -> None:
    plan = _plan(
        _probe(hosts=["10.9.0.20"], must_not_reach=[{"cidr": "10.9.0.0/24", "ports": [445]}]),
        ceiling=[_NET("10.5.0.0/16")],
    )

    assert plan.targets == []
    (refusal,) = plan.refused
    assert refusal.reason.startswith("inside must-not-reach range 10.9.0.0/24")
    assert "ARES_NETWORKS" in refusal.reason


def test_a_never_dial_address_or_a_non_address_is_refused_and_duplicates_count_once() -> None:
    plan = _plan(
        _probe(
            hosts=["100.100.100.200", "fileserver", "10.5.0.10", " 10.5.0.10", "fd00::5"],
            assessed=["100.100.100.0/24", "10.5.0.0/24"],
        ),
        allowed=("100.64.0.0/10", "10.0.0.0/8"),
    )

    assert [t.ip for t in plan.targets] == ["10.5.0.10"]
    reasons = _reasons(plan.refused)
    assert "never dials" in reasons["100.100.100.200"][0]
    assert reasons["fileserver"] == ["not an IPv4 address"]
    assert reasons["fd00::5"] == ["not an IPv4 address"]


# --- running it ---------------------------------------------------------------------------------


def _scripted_connect(
    outcomes: dict[tuple[str, int], ReachOutcome], dialled: list[tuple[str, int]]
) -> Callable[..., object]:
    async def connect(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
        dialled.append((ip, port))
        return outcomes.get((ip, port), ReachOutcome.TIMEOUT), 12

    return connect


def _scripted_udp(sent: list[tuple[str, UdpService]]) -> udp_checks.Check:
    async def check(
        ip: str, service: UdpService, *, intrusive: bool, timeout: float
    ) -> UdpCheckResult:
        sent.append((ip, service))
        return UdpCheckResult(
            port=udp_checks.PORTS[service], service=service, state=UdpState.OPEN, detail="hi"
        )

    return check


async def test_the_complete_body_has_exactly_the_contracts_shape() -> None:
    dialled: list[tuple[str, int]] = []
    sent: list[tuple[str, UdpService]] = []
    request = parse_request(
        _probe(
            probe_id="probe-7",
            hosts=["10.5.0.10", "10.9.0.20", "8.8.8.8"],
            tcp_ports=[445],
            udp=["ipmi"],
            must_not_reach=[{"cidr": "10.9.0.0/24", "ports": [445]}],
        )
    )

    body = (
        await run_probe(
            request,
            authorize=_authorize_inside("10.0.0.0/8"),
            ceiling=None,
            connect=_scripted_connect({("10.5.0.10", 445): ReachOutcome.OPEN}, dialled),
            udp_check=_scripted_udp(sent),
        )
    ).as_wire()

    # field for field, the NET-PROBE-04 result
    assert set(body) == {"version", "probe_id", "tcp", "udp", "refused"}
    assert body["version"] == 1 and body["probe_id"] == "probe-7"
    assert body["tcp"] == [
        {"ip": "10.5.0.10", "port": 445, "outcome": "open", "ms": 12},
        {"ip": "10.9.0.20", "port": 445, "outcome": "timeout", "ms": 12},
    ]
    assert body["udp"] == [
        {"ip": "10.5.0.10", "port": 623, "service": "ipmi", "state": "open", "detail": "hi"}
    ]
    assert {r["target"] for r in body["refused"]} == {"10.9.0.20", "8.8.8.8"}
    assert all(set(r) == {"target", "reason"} for r in body["refused"])
    assert sorted(dialled) == [("10.5.0.10", 445), ("10.9.0.20", 445)]
    assert sent == [("10.5.0.10", UdpService.IPMI)]  # never into the must-not-reach range


async def test_what_the_budget_left_untried_is_named_in_refused() -> None:
    now = [0.0]

    async def slow(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
        now[0] += timeout
        return ReachOutcome.TIMEOUT, int(timeout * 1000)

    result = await run_probe(
        parse_request(_probe(tcp_ports=[22, 80, 445], budget_seconds=4)),
        authorize=_authorize_inside("10.0.0.0/8"),
        ceiling=None,
        clock=lambda: now[0],
        connect=slow,
    )

    # one 3 s connect fits a 4 s budget, and a second would not finish inside it
    assert [(a.port, a.ms) for a in result.tcp] == [(22, 3000)]
    (refusal,) = result.refused
    assert refusal.target == "10.5.0.10"
    assert refusal.reason == "not tried within the probe's 4s budget: tcp 80, tcp 445"


async def test_a_budget_spent_before_anything_starts_sends_nothing_and_says_so() -> None:
    ticks = iter([0.0])
    dialled: list[tuple[str, int]] = []
    sent: list[tuple[str, UdpService]] = []

    result = await run_probe(
        parse_request(_probe(udp=["ntp"])),
        authorize=_authorize_inside("10.0.0.0/8"),
        ceiling=None,
        clock=lambda: next(ticks, 1_000.0),  # the start, then long past the deadline
        connect=_scripted_connect({}, dialled),
        udp_check=_scripted_udp(sent),
    )

    assert dialled == [] and sent == []
    assert result.tcp == [] and result.udp == []
    assert [r.reason for r in result.refused] == [
        "not tried within the probe's 60s budget: tcp 445, udp ntp"
    ]


async def test_the_default_connect_goes_through_the_dial_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dialled: list[tuple[str, int]] = []

    async def open_vetted(ip: str, port: int, *, timeout: float) -> object:
        dialled.append((ip, port))
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(dial_guard, "open_vetted", open_vetted)

    result = await run_probe(
        parse_request(_probe()), authorize=_authorize_inside("10.0.0.0/8"), ceiling=None
    )

    assert dialled == [("10.5.0.10", 445)]
    assert [(a.outcome, a.ip) for a in result.tcp] == [(ReachOutcome.REFUSED, "10.5.0.10")]
