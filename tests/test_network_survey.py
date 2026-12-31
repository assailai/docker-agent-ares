"""The Network Assessment survey (ARES-2634): request validation, the sweep's classification,
domain controllers by DNS SRV, scope, budget, and the shape of the body ares parses.

Nothing here touches a real network. An autouse fixture replaces every way the survey could send a
packet (the sweep's connect, the reach test's connect, PTR, NetBIOS, the system resolver, a UDP
check's socket) with one that fails the test, and each test installs the stand-in it means to use.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable

import dns.asyncresolver
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rrset
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from agent import dial_guard, identify, network_survey, scan, udp_checks
from agent.network_survey import (
    DEFAULT_SURVEY_TCP_PORTS,
    NetworkSurveyRequest,
    SurveyLiveness,
    SurveyRequestError,
    SweepSettings,
    discover_domain_controllers,
    parse_request,
    run_survey,
)
from agent.reach_test import ReachOutcome
from agent.udp_checks import UdpCheckResult, UdpService, UdpState

_NET = ipaddress.IPv4Network


@pytest.fixture(autouse=True)
def _nothing_leaves_the_box(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_connect(ip: str, port: int, *_a: object, **_k: object) -> str:
        raise AssertionError(f"the test dialled {ip}:{port} without a stand-in")

    async def _no_name(ip: str, **_k: object) -> str | None:
        raise AssertionError(f"the test looked up a name for {ip} without a stand-in")

    def _no_resolver() -> object:
        raise AssertionError("the test used the system resolver")

    async def _no_socket(_factory: object, *, remote: object) -> object:
        raise AssertionError(f"the test opened a UDP socket (remote={remote}) without a stand-in")

    monkeypatch.setattr(scan, "_connect", _no_connect)
    monkeypatch.setattr(dial_guard, "open_vetted", _no_connect)
    monkeypatch.setattr(identify, "reverse_dns", _no_name)
    monkeypatch.setattr(identify, "netbios_name", _no_name)
    monkeypatch.setattr(network_survey, "_system_resolver", _no_resolver)
    monkeypatch.setattr(udp_checks, "_open_datagram", _no_socket)


def _topology(
    states: dict[tuple[str, int], str], probed: list[tuple[str, int]]
) -> Callable[..., object]:
    async def _connect(ip: str, port: int, _timeout: float) -> str:
        probed.append((ip, port))
        return states.get((ip, port), "down")

    return _connect


_QUIET = SweepSettings(
    concurrency=64, connect_timeout=0.5, discovery_timeout=0.5, reverse_dns=False, netbios=False
)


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


# --- the request --------------------------------------------------------------------------------


def test_a_minimal_request_takes_the_contracts_defaults() -> None:
    request = parse_request({"cidrs": ["10.5.0.7/24"]})

    assert request.cidrs == ("10.5.0.0/24",)  # host bits masked, as ares normalizes them
    assert request.tcp_ports == DEFAULT_SURVEY_TCP_PORTS
    assert request.liveness is SurveyLiveness.AUTO
    assert request.reach_sample == 16
    assert request.budget_seconds == 1_800
    assert request.must_not_reach == ()


def test_a_full_request_is_normalized_like_ares_normalizes_it() -> None:
    request = parse_request(
        {
            "cidrs": ["10.5.0.0/24", "10.5.0.0/24", "100.64.1.0/24"],
            "exclude": ["10.5.0.20", "10.5.0.20/32"],
            "tcp_ports": [445, 22, 445],
            "liveness": "skip",
            "domain": " Lab.Local. ",
            "must_not_reach": [
                {"cidr": "192.168.50.0/24", "ports": [1433, 445], "hosts": ["192.168.50.10"]}
            ],
            "reach_sample": 8,
            "budget_seconds": 600,
        }
    )

    assert request.cidrs == ("10.5.0.0/24", "100.64.1.0/24")
    assert request.exclude == ("10.5.0.20/32",)
    assert request.tcp_ports == (22, 445)
    assert request.liveness is SurveyLiveness.SKIP
    assert request.domain == "lab.local"
    assert request.must_not_reach[0].ports == (445, 1433)


def test_a_field_this_build_does_not_know_is_ignored_not_refused() -> None:
    # an ares that adds an optional field must not fail every survey on older agents
    assert parse_request({"cidrs": ["10.5.0.0/24"], "probe_udp": True}).cidrs == ("10.5.0.0/24",)


@pytest.mark.parametrize(
    ("survey", "fragment"),
    [
        pytest.param(None, "missing", id="absent"),
        pytest.param(["10.5.0.0/24"], "must be an object", id="not-an-object"),
        pytest.param({}, "cidrs", id="no-cidrs"),
        pytest.param({"cidrs": []}, "cidrs", id="empty-cidrs"),
        pytest.param({"cidrs": ["8.8.8.0/24"]}, "not an internal range", id="public"),
        pytest.param({"cidrs": ["10.0.0.0/15"]}, "at most 65536", id="wider-than-a-16"),
        pytest.param({"cidrs": ["not-a-cidr"]}, "not an IP address or CIDR", id="junk"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "tcp_ports": [0]}, "outside 1-65535", id="port-0"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "tcp_ports": [True]}, "integer", id="bool-port"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "tcp_ports": ["80"]}, "integer", id="string-port"),
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "tcp_ports": list(range(1, 1026))},
            "at most 1024",
            id="too-many-ports",
        ),
        pytest.param({"cidrs": ["10.5.0.0/24"], "budget_seconds": 59}, "60", id="budget-low"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "budget_seconds": 14_401}, "14400", id="budget-hi"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "reach_sample": 33}, "32", id="sample-high"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "liveness": "often"}, "liveness", id="liveness"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "domain": "lab..local"}, "DNS domain", id="domain"),
        pytest.param({"cidrs": ["10.5.0.0/24"], "exclude": ["nope"]}, "exclusion", id="exclusion"),
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "must_not_reach": [{"cidr": "10.9.0.0/24", "ports": []}]},
            "ports",
            id="rule-without-ports",
        ),
        pytest.param(
            {
                "cidrs": ["10.5.0.0/24"],
                "must_not_reach": [{"cidr": "10.9.0.0/24", "ports": [445], "hosts": ["10.8.0.1"]}],
            },
            "not inside 10.9.0.0/24",
            id="rule-host-outside-its-range",
        ),
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "must_not_reach": [{"cidr": "1.1.1.0/24", "ports": [53]}]},
            "not an internal range",
            id="public-rule",
        ),
    ],
)
def test_a_request_this_agent_will_not_run_is_refused_with_a_plain_reason(
    survey: object, fragment: str
) -> None:
    with pytest.raises(SurveyRequestError) as raised:
        parse_request(survey)

    assert fragment in str(raised.value)
    assert "pydantic" not in str(raised.value)  # no library boilerplate in a customer's reason


# --- domain controllers -------------------------------------------------------------------------


def _srv(text: str) -> object:
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SRV, text)


def _a(text: str) -> object:
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, text)


class _Resolver:
    """dnspython's async ``resolve``, answering from a script and recording what was asked."""

    def __init__(self, answers: dict[tuple[str, str], object]) -> None:
        self.answers = answers
        self.asked: list[tuple[str, str, float]] = []

    async def resolve(self, qname: str, rdtype: str, *, lifetime: float) -> object:
        self.asked.append((qname, rdtype, lifetime))
        answer = self.answers.get((qname, rdtype), dns.resolver.NXDOMAIN())
        if isinstance(answer, BaseException):
            raise answer
        return answer


async def test_domain_controllers_come_from_both_srv_records_with_their_addresses() -> None:
    resolver = _Resolver(
        {
            ("_ldap._tcp.dc._msdcs.lab.local.", "SRV"): [
                _srv("10 100 389 dc02.lab.local."),
                _srv("0 100 389 dc01.lab.local."),
                _srv("0 0 0 ."),  # "decidedly not offered": skipped, never looked up
            ],
            ("_kerberos._tcp.lab.local.", "SRV"): [_srv("0 100 88 dc01.lab.local.")],
            ("dc01.lab.local.", "A"): [_a("10.5.0.2"), _a("10.5.0.2"), _a("10.5.1.2")],
            ("dc02.lab.local.", "A"): dns.resolver.NoAnswer(),
        }
    )

    controllers, error = await discover_domain_controllers("lab.local", resolver=resolver)

    assert error is None
    assert [(c.name, c.port, c.record) for c in controllers] == [
        ("dc01.lab.local", 389, "_ldap._tcp.dc._msdcs.lab.local"),  # priority 0 before 10
        ("dc02.lab.local", 389, "_ldap._tcp.dc._msdcs.lab.local"),
        ("dc01.lab.local", 88, "_kerberos._tcp.lab.local"),
    ]
    assert controllers[0].addresses == ["10.5.0.2", "10.5.1.2"]
    assert controllers[1].addresses == []  # a name without an A record is still reported
    # absolute names only, so a resolv.conf search list can never rewrite the question
    assert all(qname.endswith(".") for qname, _, _ in resolver.asked)
    assert all(lifetime == network_survey.DNS_QUERY_LIFETIME for _, _, lifetime in resolver.asked)


async def test_a_lookup_that_finds_nothing_says_what_each_record_answered() -> None:
    resolver = _Resolver(
        {("_kerberos._tcp.lab.local.", "SRV"): dns.resolver.LifetimeTimeout(timeout=5.0, errors=[])}
    )

    controllers, error = await discover_domain_controllers("lab.local", resolver=resolver)

    assert controllers == []
    assert error == (
        "_ldap._tcp.dc._msdcs.lab.local: no such name; "
        "_kerberos._tcp.lab.local: the resolver did not answer in time"
    )


async def test_one_record_failing_is_not_an_error_when_the_other_answers() -> None:
    resolver = _Resolver(
        {
            ("_ldap._tcp.dc._msdcs.lab.local.", "SRV"): dns.resolver.NoNameservers(),
            ("_kerberos._tcp.lab.local.", "SRV"): [_srv("0 100 88 dc01.lab.local.")],
            ("dc01.lab.local.", "A"): [_a("10.5.0.2")],
        }
    )

    controllers, error = await discover_domain_controllers("lab.local", resolver=resolver)

    assert error is None
    assert [c.name for c in controllers] == ["dc01.lab.local"]


async def test_no_resolver_configuration_is_a_dns_error_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _unconfigured() -> object:
        raise dns.resolver.NoResolverConfiguration("no nameservers")

    monkeypatch.setattr(network_survey, "_system_resolver", _unconfigured)

    controllers, error = await discover_domain_controllers("lab.local")

    assert controllers == []
    assert error is not None and "no usable resolver configuration" in error


class _StubDns(asyncio.DatagramProtocol):
    """A DNS server on 127.0.0.1 answering from a zone in memory: dnspython's real wire path,
    end to end, without a packet leaving the box."""

    def __init__(self, zone: dict[tuple[str, str], list[str]]) -> None:
        self.zone = zone
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        query = dns.message.from_wire(data)
        reply = dns.message.make_response(query)
        question = query.question[0]
        key = (question.name.to_text(), dns.rdatatype.to_text(question.rdtype))
        if key in self.zone:
            reply.answer.append(
                dns.rrset.from_text_list(question.name, 60, "IN", key[1], self.zone[key])
            )
        else:
            reply.set_rcode(dns.rcode.NXDOMAIN)
        assert self.transport is not None
        self.transport.sendto(reply.to_wire(), addr)


async def test_domain_controllers_over_dnspythons_real_wire_path() -> None:
    zone = {
        ("_ldap._tcp.dc._msdcs.lab.local.", "SRV"): ["0 100 389 dc01.lab.local."],
        ("dc01.lab.local.", "A"): ["10.5.0.2"],
    }
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _StubDns(zone), local_addr=("127.0.0.1", 0)
    )
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.port = transport.get_extra_info("sockname")[1]
    try:
        controllers, error = await discover_domain_controllers(
            "lab.local", resolver=resolver, lifetime=2.0
        )
    finally:
        transport.close()

    assert error is None
    assert [(c.name, c.port, c.addresses) for c in controllers] == [
        ("dc01.lab.local", 389, ["10.5.0.2"])
    ]


# --- the sweep's classification -----------------------------------------------------------------


def test_port_states_count_what_did_not_answer_as_filtered() -> None:
    states = network_survey._PortStates([22, 80, 443, 445])
    states("10.5.0.10", 80, "open")
    states("10.5.0.10", 22, "closed")
    states("10.5.0.10", 443, "down")
    states("10.5.0.11", 8080, "closed")  # a liveness port nobody requested: up, nothing to list
    states("10.5.0.12", 80, "down")

    hosts = {h.ip: h for h in states.hosts()}

    assert set(hosts) == {"10.5.0.10", "10.5.0.11"}  # silence everywhere is not a host
    assert (hosts["10.5.0.10"].open, hosts["10.5.0.10"].closed) == ([80], [22])
    assert hosts["10.5.0.10"].filtered_count == 2
    assert (hosts["10.5.0.11"].open, hosts["10.5.0.11"].closed) == ([], [])
    assert hosts["10.5.0.11"].filtered_count == 4
    assert states.dropped == 0


def test_past_the_host_cap_a_host_with_an_open_port_takes_a_refusing_hosts_place() -> None:
    states = network_survey._PortStates([22, 80], limit=2, overflow=2)
    states("10.5.0.1", 22, "closed")  # kept, refusing
    states("10.5.0.2", 80, "open")  # kept, open
    states("10.5.0.3", 22, "closed")  # held aside: it may yet open a port
    states("10.5.0.3", 80, "open")  # it did: it takes 10.5.0.1's place
    states("10.5.0.4", 22, "closed")  # held aside, never opens anything

    hosts = {h.ip: h for h in states.hosts()}

    assert set(hosts) == {"10.5.0.2", "10.5.0.3"}
    # the refusal it gave before it opened a port was kept, so its filtered count is right
    assert (hosts["10.5.0.3"].open, hosts["10.5.0.3"].closed) == ([80], [22])
    assert hosts["10.5.0.3"].filtered_count == 0
    assert states.dropped == 2  # 10.5.0.1 given up, 10.5.0.4 never kept


async def test_the_survey_classifies_every_answering_host(monkeypatch: pytest.MonkeyPatch) -> None:
    probed: list[tuple[str, int]] = []
    states = {
        ("10.5.0.10", 80): "open",
        ("10.5.0.10", 22): "closed",
        ("10.5.0.10", 1433): "open",
        ("10.5.0.11", 8080): "closed",  # up on a liveness port only
        ("10.5.0.20", 80): "open",  # excluded: must never be dialled
    }
    monkeypatch.setattr(scan, "_connect", _topology(states, probed))
    request = NetworkSurveyRequest(
        cidrs=("10.5.0.0/24",), exclude=("10.5.0.20/32",), tcp_ports=(22, 80, 443, 1433)
    )

    result = await run_survey(
        request, authorize=_authorize_inside("10.0.0.0/8"), reach_ceiling=None, sweep=_QUIET
    )

    hosts = {h.ip: h for h in result.hosts}
    assert set(hosts) == {"10.5.0.10", "10.5.0.11"}
    assert (hosts["10.5.0.10"].open, hosts["10.5.0.10"].closed) == ([80, 1433], [22])
    assert hosts["10.5.0.10"].filtered_count == 1  # 443: probed, silent
    assert hosts["10.5.0.11"].filtered_count == 4
    assert result.hosts_scanned == 253  # 254 hosts in the /24, one excluded
    assert not any(ip == "10.5.0.20" for ip, _ in probed)
    assert result.budget_exhausted is False
    assert result.hosts_truncated is False


async def test_skip_sweeps_every_address_with_the_whole_port_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _topology({("10.5.0.3", 1433): "open"}, probed))
    request = NetworkSurveyRequest(
        cidrs=("10.5.0.0/29",), tcp_ports=(1433, 5432), liveness=SurveyLiveness.SKIP
    )

    result = await run_survey(
        request, authorize=_authorize_inside("10.0.0.0/8"), reach_ceiling=None, sweep=_QUIET
    )

    hosts = [f"10.5.0.{n}" for n in range(1, 7)]
    # no liveness pass: nothing but the requested ports, on every address
    assert sorted(probed) == sorted((ip, port) for ip in hosts for port in (1433, 5432))
    assert result.liveness is SurveyLiveness.SKIP
    assert [(h.ip, h.open, h.filtered_count) for h in result.hosts] == [("10.5.0.3", [1433], 1)]
    assert result.hosts_scanned == 6


async def test_the_never_dial_list_holds_inside_an_assessed_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _topology({}, probed))
    request = NetworkSurveyRequest(
        cidrs=("100.100.100.192/28",), tcp_ports=(80,), liveness=SurveyLiveness.SKIP
    )

    result = await run_survey(
        request, authorize=_authorize_inside("100.64.0.0/10"), reach_ceiling=None, sweep=_QUIET
    )

    assert probed and not any(ip == "100.100.100.200" for ip, _ in probed)
    assert result.hosts_scanned == 13


async def test_a_refused_range_is_reported_and_the_rest_still_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _topology({}, probed))
    request = NetworkSurveyRequest(
        cidrs=("10.5.0.0/30", "192.168.9.0/24", "fd00:1::/112"), tcp_ports=(80,)
    )

    result = await run_survey(
        request, authorize=_authorize_inside("10.0.0.0/8"), reach_ceiling=None, sweep=_QUIET
    )

    assert set(result.refused_cidrs) == {"192.168.9.0/24", "fd00:1::/112"}
    assert "ARES_NETWORKS" in result.refused_cidrs["192.168.9.0/24"]
    assert "only IPv4" in result.refused_cidrs["fd00:1::/112"]
    assert {ip for ip, _ in probed} == {"10.5.0.1", "10.5.0.2"}
    assert result.hosts_scanned == 2


async def test_a_spent_budget_stops_the_sweep_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _topology({}, probed))
    ticks = iter([0.0])

    def clock() -> float:
        return next(ticks, 10_000.0)  # the start, then long past the deadline

    result = await run_survey(
        NetworkSurveyRequest(cidrs=("10.5.0.0/24",), budget_seconds=60),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        clock=clock,
    )

    assert probed == []
    assert result.budget_exhausted is True
    assert result.hosts_scanned == 0


# --- reach tests, names and DNS inside a survey -------------------------------------------------


async def test_reach_tests_run_under_the_segment_rule_and_report_raw_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dialled: list[tuple[str, int]] = []

    async def open_vetted(ip: str, port: int, *, timeout: float):
        dialled.append((ip, port))
        raise ConnectionRefusedError

    monkeypatch.setattr(dial_guard, "open_vetted", open_vetted)
    monkeypatch.setattr(scan, "_connect", _topology({}, []))
    request = parse_request(
        {
            "cidrs": ["10.5.0.0/30"],
            "tcp_ports": [80],
            "reach_sample": 2,
            "must_not_reach": [
                {"cidr": "10.9.0.0/24", "ports": [445]},  # outside the assessed range: fine
                {"cidr": "192.168.50.0/24", "ports": [1433]},  # outside ARES_NETWORKS: refused
            ],
        }
    )

    result = await run_survey(
        request,
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=[_NET("10.0.0.0/8")],
        sweep=_QUIET,
    )

    tested, refused = result.reach_tests
    assert (tested.cidr, tested.sampled, tested.refused) == ("10.9.0.0/24", True, None)
    assert {a.outcome for a in tested.attempts} == {ReachOutcome.REFUSED}
    assert {ip for ip, _ in dialled} == {"10.9.0.1", "10.9.0.254"}
    assert refused.cidr == "192.168.50.0/24"
    assert refused.attempts == []
    assert refused.refused is not None and "ARES_NETWORKS" in refused.refused


async def test_names_are_looked_up_and_netbios_asked_only_where_smb_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    states = {("10.5.0.1", 445): "open", ("10.5.0.2", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _topology(states, []))
    asked_netbios: list[str] = []

    async def reverse_dns(ip: str, *, timeout: float) -> str | None:
        return {"10.5.0.1": "fs01.lab.local"}.get(ip)

    async def netbios_name(ip: str, *, timeout: float) -> str | None:
        asked_netbios.append(ip)
        return "FS01"

    monkeypatch.setattr(identify, "reverse_dns", reverse_dns)
    monkeypatch.setattr(identify, "netbios_name", netbios_name)
    sweep = SweepSettings(concurrency=64, connect_timeout=0.5, discovery_timeout=0.5)

    result = await run_survey(
        NetworkSurveyRequest(cidrs=("10.5.0.0/30",), tcp_ports=(80, 445)),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=sweep,
    )

    hosts = {h.ip: h for h in result.hosts}
    named = hosts["10.5.0.1"]
    assert (named.ptr_name, named.netbios_name) == ("fs01.lab.local", "FS01")
    assert (hosts["10.5.0.2"].ptr_name, hosts["10.5.0.2"].netbios_name) == (None, None)
    assert asked_netbios == ["10.5.0.1"]


async def test_a_failed_controller_lookup_sets_dns_error_and_the_survey_carries_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _topology({}, probed))

    result = await run_survey(
        NetworkSurveyRequest(cidrs=("10.5.0.0/30",), tcp_ports=(80,), domain="lab.local"),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        resolver=_Resolver({}),
    )

    assert result.domain_controllers == []
    assert result.dns_error is not None and "no such name" in result.dns_error
    assert probed  # the sweep still ran


async def test_a_controller_named_by_both_srv_records_is_counted_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The pr-2223 lab run logged "2 domain controller(s)" for its one DC: the LDAP and Kerberos
    records both name it. The wire keeps both answers; the log counts controllers."""
    monkeypatch.setattr(scan, "_connect", _topology({}, []))
    resolver = _Resolver(
        {
            ("_ldap._tcp.dc._msdcs.lab.local.", "SRV"): [_srv("0 100 389 dc01.lab.local.")],
            ("_kerberos._tcp.lab.local.", "SRV"): [_srv("0 100 88 dc01.lab.local.")],
            ("dc01.lab.local.", "A"): [_a("10.5.0.2")],
        }
    )

    with caplog.at_level("INFO", logger=network_survey.logger.name):
        result = await run_survey(
            NetworkSurveyRequest(cidrs=("10.5.0.0/30",), tcp_ports=(80,), domain="lab.local"),
            authorize=_authorize_inside("10.0.0.0/8"),
            reach_ceiling=None,
            sweep=_QUIET,
            resolver=resolver,
        )

    assert len(result.domain_controllers) == 2
    assert "found 1 domain controller(s) for lab.local in 2 SRV answer(s)" in caplog.text


async def test_progress_climbs_to_the_end_and_never_goes_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scan, "_connect", _topology({}, []))
    seen: list[int] = []

    await run_survey(
        NetworkSurveyRequest(cidrs=("10.5.0.0/26", "10.6.0.0/26"), tcp_ports=(80,)),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        on_progress=seen.append,
    )

    assert seen == sorted(set(seen))
    assert seen[-1] == 99  # 100 is the completion report's to set


# --- the body ares parses -----------------------------------------------------------------------


async def test_the_complete_body_has_exactly_the_contracts_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def open_vetted(ip: str, port: int, *, timeout: float):
        raise TimeoutError

    monkeypatch.setattr(dial_guard, "open_vetted", open_vetted)
    monkeypatch.setattr(scan, "_connect", _topology({("10.5.0.1", 80): "open"}, []))
    resolver = _Resolver(
        {
            ("_ldap._tcp.dc._msdcs.lab.local.", "SRV"): [_srv("0 100 389 dc01.lab.local.")],
            ("dc01.lab.local.", "A"): [_a("10.5.0.2")],
        }
    )
    request = parse_request(
        {
            "cidrs": ["10.5.0.0/30", "192.168.9.0/24"],
            "tcp_ports": [80, 445],
            "domain": "lab.local",
            "reach_sample": 1,
            "must_not_reach": [{"cidr": "10.9.0.0/24", "ports": [445], "label": "servers"}],
        }
    )

    body = (
        await run_survey(
            request,
            authorize=_authorize_inside("10.0.0.0/8"),
            reach_ceiling=None,
            sweep=_QUIET,
            resolver=resolver,
        )
    ).as_wire()

    # field for field, ares/domain/network_assessment.py NetworkSurveyResult and its parts
    assert set(body) == {
        "version",
        "hosts",
        "hosts_truncated",
        "hosts_scanned",
        "liveness",
        "domain_controllers",
        "dns_error",
        "reach_tests",
        "refused_cidrs",
        "budget_exhausted",
    }
    assert body["version"] == 1
    assert body["liveness"] == "auto"
    assert body["hosts"] == [
        {
            "ip": "10.5.0.1",
            "open": [80],
            "closed": [],
            "filtered_count": 1,
            "netbios_name": None,
            "ptr_name": None,
            "udp_services": [],
        }
    ]
    assert body["domain_controllers"] == [
        {
            "name": "dc01.lab.local",
            "port": 389,
            "addresses": ["10.5.0.2"],
            "record": "_ldap._tcp.dc._msdcs.lab.local",
        }
    ]
    assert body["dns_error"] is None
    (test,) = body["reach_tests"]
    assert set(test) == {"cidr", "sampled", "attempts", "refused"}
    assert set(test["attempts"][0]) == {"ip", "port", "outcome", "elapsed_ms"}
    assert {a["outcome"] for a in test["attempts"]} == {"timeout"}
    assert list(body["refused_cidrs"]) == ["192.168.9.0/24"]
    assert body["hosts_scanned"] == 2


# --- UDP checks inside a survey (ARES-2635) -----------------------------------------------------


def test_a_request_names_its_udp_checks_once_each_and_is_not_intrusive_by_default() -> None:
    request = parse_request({"cidrs": ["10.5.0.0/24"], "udp": ["ssdp", "ntp", "ssdp"]})

    assert request.udp == (UdpService.SSDP, UdpService.NTP)
    assert request.intrusive is False
    assert parse_request({"cidrs": ["10.5.0.0/24"]}).udp == ()
    intrusive = parse_request({"cidrs": ["10.5.0.0/24"], "udp": ["snmp"], "intrusive": True})
    assert intrusive.udp == (UdpService.SNMP,)


@pytest.mark.parametrize(
    ("survey", "fragment"),
    [
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "udp": ["dns"]},
            "'ntp', 'ipmi', 'ssdp' or 'snmp'",
            id="unknown-check",
        ),
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "udp": ["snmp"]}, "intrusive", id="snmp-not-intrusive"
        ),
        pytest.param(
            {"cidrs": ["10.5.0.0/24"], "udp": ["snmp"], "intrusive": "yes"},
            "boolean",
            id="intrusive-not-a-bool",
        ),
        pytest.param({"cidrs": ["10.5.0.0/24"], "udp": "ntp"}, "udp", id="udp-not-a-list"),
    ],
)
def test_a_udp_request_this_agent_will_not_run_is_refused(survey: object, fragment: str) -> None:
    with pytest.raises(SurveyRequestError) as raised:
        parse_request(survey)

    assert fragment in str(raised.value)


def _udp_answers(
    sent: list[tuple[str, UdpService, bool]], *, open_on: set[tuple[str, UdpService]]
) -> udp_checks.Check:
    async def check(
        ip: str, service: UdpService, *, intrusive: bool, timeout: float
    ) -> UdpCheckResult:
        sent.append((ip, service, intrusive))
        state = UdpState.OPEN if (ip, service) in open_on else UdpState.NO_RESPONSE
        return UdpCheckResult(port=udp_checks.PORTS[service], service=service, state=state)

    return check


async def test_udp_checks_go_to_the_hosts_that_answered_and_ride_on_each_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a /28 where .10 serves 80 and .11 only refuses 22; nothing else answers
    states = {("10.5.0.11", 22): "closed", ("10.5.0.10", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _topology(states, []))
    sent: list[tuple[str, UdpService, bool]] = []
    request = parse_request(
        {
            "cidrs": ["10.5.0.0/28"],
            "tcp_ports": [22, 80],
            "udp": ["ntp", "snmp"],
            "intrusive": True,
        }
    )

    result = await run_survey(
        request,
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        udp_check=_udp_answers(sent, open_on={("10.5.0.10", UdpService.NTP)}),
    )

    # then only the two answering hosts are checked, the one with an open port first
    assert sent == [
        ("10.5.0.10", UdpService.NTP, True),
        ("10.5.0.10", UdpService.SNMP, True),
        ("10.5.0.11", UdpService.NTP, True),
        ("10.5.0.11", UdpService.SNMP, True),
    ]
    hosts = {h.ip: h for h in result.hosts}
    assert [(u.service, u.state) for u in hosts["10.5.0.10"].udp_services] == [
        (UdpService.NTP, UdpState.OPEN),
        (UdpService.SNMP, UdpState.NO_RESPONSE),
    ]
    assert result.budget_exhausted is False
    wire = result.as_wire()
    assert wire["version"] == 1  # the field is additive, so the wire version stays
    assert wire["hosts"][0]["udp_services"][0] == {
        "port": 123,
        "service": "ntp",
        "state": "open",
        "detail": None,
    }


async def test_a_survey_with_no_answering_host_sends_no_udp_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scan, "_connect", _topology({}, []))
    sent: list[tuple[str, UdpService, bool]] = []

    result = await run_survey(
        parse_request({"cidrs": ["10.5.0.0/29"], "tcp_ports": [80], "udp": ["ipmi"]}),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        udp_check=_udp_answers(sent, open_on=set()),
    )

    assert sent == [] and result.hosts == []


async def test_the_sweep_leaves_the_udp_checks_their_share_of_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    budgets: list[float] = []

    async def _scan(
        _cidr: str, _ports: object, *, budget_seconds: float, **_kwargs: object
    ) -> list[dict]:
        budgets.append(budget_seconds)
        return []

    monkeypatch.setattr(scan, "scan_cidr", _scan)
    for udp in ([], ["ntp"]):
        await run_survey(
            parse_request({"cidrs": ["10.5.0.0/24"], "budget_seconds": 600, "udp": udp}),
            authorize=_authorize_inside("10.0.0.0/8"),
            reach_ceiling=None,
            sweep=_QUIET,
            clock=lambda: 0.0,
        )

    assert budgets == [600.0, 540.0]


async def test_udp_checks_the_budget_cuts_short_say_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "_connect", _topology({("10.5.0.1", 80): "open"}, []))
    now = [0.0]

    async def slow(ip: str, service: UdpService, *, intrusive: bool, timeout: float):
        now[0] += 30.0  # each check takes half the budget
        return UdpCheckResult(port=udp_checks.PORTS[service], service=service, state=UdpState.OPEN)

    result = await run_survey(
        parse_request(
            {
                "cidrs": ["10.5.0.0/30"],
                "tcp_ports": [80],
                "udp": ["ntp", "ipmi", "ssdp"],
                "budget_seconds": 60,
            }
        ),
        authorize=_authorize_inside("10.0.0.0/8"),
        reach_ceiling=None,
        sweep=_QUIET,
        clock=lambda: now[0],
        udp_check=slow,
    )

    (host,) = result.hosts
    assert [u.service for u in host.udp_services] == [UdpService.NTP, UdpService.IPMI]
    assert result.budget_exhausted is True
