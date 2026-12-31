"""The Network Assessment survey: the one ``network_survey`` task a run queues first (ARES-2634).

A Network Assessment is an internal network pentest whose every packet leaves from this agent.
Before the engine starts, ares queues one survey task. The agent runs it on the customer's network
and reports raw results, in up to five parts:

1. **A TCP connect sweep** of the assessed ranges: per address that answered, the ports that
   accepted and the ports that refused, and a count of the rest (filtered: nothing came back). It
   is the discovery sweep from :mod:`agent.scan`, told to report every classification.
2. **Domain controller discovery**, when a domain is given: the ``_ldap._tcp.dc._msdcs`` and
   ``_kerberos._tcp`` SRV records on this agent's own resolver, which is the one that knows the
   customer's internal zones.
3. **Names** for the hosts that answered: PTR from this agent's resolver, and a NetBIOS node-status
   query to hosts with 137, 139 or 445 open. Both follow the ``ARES_IDENTIFY_*`` switches.
4. **Must-not-reach tests** (:mod:`agent.reach_test`): connection attempts from this segment to
   ranges and ports the operator says it must NOT reach. Raw outcomes only; ares decides every
   verdict (``judge_pair``), never this agent.
5. **UDP checks** (:mod:`agent.udp_checks`, ARES-2635), when the request names any (``udp``): NTP,
   IPMI, SSDP and, on an intrusive run only, SNMP, sent to the hosts that answered the sweep and
   reported on each host as ``udp_services``. Never into a must-not-reach range.

Scope. Each assessed range goes through the scan task's own ``_authorized_target`` (ARES_NETWORKS
when set, otherwise what this agent detected for itself); a range it refuses lands in
``refused_cidrs`` with the reason and the rest of the survey still runs. Must-not-reach ranges are
held to :func:`agent.dial_guard.segment_refusal` instead (private IPv4, inside ARES_NETWORKS when
set), because a segmentation test is by definition about ranges outside this agent's segment.
Excluded addresses are never dialled by any part, and neither is anything on the dial guard's
never-dial list (100.100.100.200 inside a CGNAT range, say).

Time. Everything happens inside ``budget_seconds``. The parts run one after another, cheapest and
most decisive first: DNS, then the reach tests (at most half the budget), then the sweep (leaving a
tenth for names, and a tenth for UDP checks when there are any), then names, then UDP checks. One
after another rather than together, so the sweep's thousands of connects cannot crowd out a reach
attempt and turn a reachable port into a timeout, which ``judge_pair`` would read as BLOCKED. When
the budget runs out mid-sweep, mid-reach or mid-UDP the result says so (``budget_exhausted``) and
reports what was done. The sweep checks the clock between chunks, as the scan task does, so the
last chunk it starts may finish a little past the budget.

Nothing here sends a name of its own: no client name, no user agent, no identifying value. A
NetBIOS node-status request asks the host for its names and offers none, the DNS queries name only
the customer's domain, a TCP connect carries no payload, and the UDP checks are standard requests
with random transaction ids (the SNMP one offers the community ``public``, and only when the run is
intrusive).

The wire shape is defined in ares' ``ares/domain/network_assessment.py``; this module mirrors
``NetworkSurveyRequest`` and ``NetworkSurveyResult`` field for field, and the two must change
together. Unknown request fields are ignored rather than refused, so an ares that adds an optional
field does not fail every survey on agents that predate it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from array import array
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

import dns.asyncresolver
import dns.exception
import dns.resolver
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from agent import dial_guard, identify, scan, udp_checks
from agent.reach_test import ReachTest, run_reach_tests
from agent.udp_checks import UdpCheckResult, UdpService

logger = logging.getLogger("ares.agent.network_survey")

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# ── what a request may ask for (mirrors ares/domain/network_assessment.py) ───────────────────

#: the internal ranges a Network Assessment may name. IPv6 ULA is valid in a request; this agent
#: then refuses it as a range (it sweeps IPv4 only) without failing the rest of the survey.
_ASSESSABLE_V4: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)
_ASSESSABLE_V6: Final[tuple[ipaddress.IPv6Network, ...]] = (ipaddress.IPv6Network("fc00::/7"),)
MAX_PORT: Final = 65_535
MAX_DNS_LABEL: Final = 63
MAX_CIDR_ADDRESSES: Final = 65_536
MAX_ASSESSED_CIDRS: Final = 16
MAX_MUST_NOT_REACH: Final = 32
MAX_PAIR_PORTS: Final = 20
MAX_PAIR_HOSTS: Final = 32
MAX_SURVEY_PORTS: Final = 1_024
MAX_SURVEY_HOSTS: Final = 65_536
DEFAULT_REACH_SAMPLE: Final = 16
DEFAULT_SURVEY_TCP_PORTS: Final[tuple[int, ...]] = (
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 464, 512, 513, 514, 593,
    636, 873, 902, 1433, 1521, 2049, 2375, 2376, 3268, 3269, 3306, 3389, 5000, 5432, 5480, 5900,
    5985, 5986, 6379, 6443, 8006, 8080, 8443, 8888, 9200, 9443, 10250, 11211, 27017,
)  # fmt: skip

# ── what a result may carry, so ares never refuses a whole report over one field ─────────────

MAX_DOMAIN_CONTROLLERS: Final = 64
MAX_DC_ADDRESSES: Final = 32
MAX_REASON: Final = 300
MAX_NETBIOS_NAME: Final = 64
MAX_PTR_NAME: Final = 512
MAX_DNS_NAME: Final = 253

# ── how the survey spends its budget ─────────────────────────────────────────────────────────

#: the reach tests may spend at most this share of the budget, so a rule set whose every
#: candidate is silent on every port cannot starve the sweep
REACH_BUDGET_SHARE: Final = 0.5
#: what the sweep leaves for naming, when naming is on
NAMING_RESERVE_SHARE: Final = 0.1
#: what the sweep and naming leave for the UDP checks, when the request names any
UDP_RESERVE_SHARE: Final = 0.1
#: wall clock for the whole domain-controller lookup, and for any one DNS query inside it
DNS_PHASE_SECONDS: Final = 30.0
DNS_QUERY_LIFETIME: Final = 5.0
#: hosts named at once: the discovery scan's bound, which also caps how many PTR lookups can
#: occupy asyncio's shared thread pool (see identify.reverse_dns)
NAMING_CONCURRENCY: Final = scan.IDENTITY_CONCURRENCY
#: TCP ports whose answer makes a NetBIOS node-status query worth sending
NETBIOS_TCP_PORTS: Final = frozenset({137, 139, 445})
#: the SRV records a domain's controllers are found by, most specific first
SRV_RECORDS: Final[tuple[str, ...]] = ("_ldap._tcp.dc._msdcs.{domain}", "_kerberos._tcp.{domain}")
#: answering hosts held aside once MAX_SURVEY_HOSTS are kept, waiting to show an open port (see
#: _PortStates). Larger than any one chunk of the sweep, whose probes all land together.
_OVERFLOW_HOSTS: Final = 4_096

# where each part sits on the task's progress bar
_BAND_DNS: Final = (0, 2)
_BAND_REACH: Final = (2, 15)
_BAND_SWEEP: Final = (15, 90)
_BAND_NAMES: Final = (90, 95)
_BAND_UDP: Final = (95, 99)


class SurveyRequestError(ValueError):
    """The task's ``tool_config["survey"]`` is not a survey this agent will run; says why."""


class SurveyLiveness(StrEnum):
    """Whether the sweep first checks which addresses are up (mirrors the contract's enum).

    ``AUTO`` sweeps the port list only on addresses that answered the liveness set; ``SKIP``
    sweeps every address with the whole list.
    """

    AUTO = "auto"
    SKIP = "skip"


def parse_network(raw: str) -> _Network:
    """A CIDR (or a bare address, read as a host network), host bits tolerated and masked."""
    return ipaddress.ip_network(raw.strip(), strict=False)


def _is_assessable(network: _Network) -> bool:
    if isinstance(network, ipaddress.IPv4Network):
        return any(network.subnet_of(allowed) for allowed in _ASSESSABLE_V4)
    return any(network.subnet_of(allowed) for allowed in _ASSESSABLE_V6)


def validated_cidr(raw: str, *, max_addresses: int | None) -> str:
    try:
        network = parse_network(raw)
    except ValueError as exc:
        raise ValueError(f"{raw!r} is not an IP address or CIDR") from exc
    if not _is_assessable(network):
        raise ValueError(
            f"{network} is not an internal range: a Network Assessment names RFC1918, CGNAT "
            "(100.64.0.0/10) or IPv6 ULA (fc00::/7) addresses only"
        )
    if max_addresses is not None and network.num_addresses > max_addresses:
        raise ValueError(
            f"{network} has {network.num_addresses} addresses; one range may cover at most "
            f"{max_addresses} (a /16). Split it into several ranges."
        )
    return str(network)


def valid_port(port: int) -> int:
    if not 1 <= port <= MAX_PORT:
        raise ValueError(f"port {port} is outside 1-65535")
    return port


# StrictInt and StrictStr throughout: pydantic's lax mode reads True as port 1 and "80" as 80,
# and neither is what was sent. The agent is the last check before a packet leaves.


class MustNotReach(BaseModel):
    """One rule about this agent's segment: it must not reach these ports in this range."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    cidr: StrictStr
    ports: tuple[StrictInt, ...] = Field(min_length=1, max_length=MAX_PAIR_PORTS)
    hosts: tuple[StrictStr, ...] = Field(default=(), max_length=MAX_PAIR_HOSTS)
    label: StrictStr = Field(default="", max_length=80)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, value: str) -> str:
        return validated_cidr(value, max_addresses=None)

    @field_validator("ports")
    @classmethod
    def _ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(sorted({valid_port(p) for p in value}))

    @model_validator(mode="after")
    def _hosts_inside(self) -> MustNotReach:
        network = parse_network(self.cidr)
        for host in self.hosts:
            try:
                address = ipaddress.ip_address(host.strip())
            except ValueError as exc:
                raise ValueError(f"{host!r} is not an IP address") from exc
            if address not in network:
                raise ValueError(f"{address} is not inside {network}")
        return self


class NetworkSurveyRequest(BaseModel):
    """What a ``network_survey`` task asks for; rides the task's ``tool_config["survey"]``."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    cidrs: tuple[StrictStr, ...] = Field(min_length=1, max_length=MAX_ASSESSED_CIDRS)
    exclude: tuple[StrictStr, ...] = Field(default=(), max_length=256)
    tcp_ports: tuple[StrictInt, ...] = Field(
        default=DEFAULT_SURVEY_TCP_PORTS, min_length=1, max_length=MAX_SURVEY_PORTS
    )
    liveness: SurveyLiveness = SurveyLiveness.AUTO
    domain: StrictStr | None = Field(default=None, max_length=MAX_DNS_NAME)
    must_not_reach: tuple[MustNotReach, ...] = Field(default=(), max_length=MAX_MUST_NOT_REACH)
    reach_sample: StrictInt = Field(default=DEFAULT_REACH_SAMPLE, ge=1, le=MAX_PAIR_HOSTS)
    budget_seconds: StrictInt = Field(default=1_800, ge=60, le=14_400)
    #: the UDP checks to send to every host that answered the sweep (ARES-2635)
    udp: tuple[UdpService, ...] = Field(default=(), max_length=16)
    #: an intrusive run, which is the only kind that may offer SNMP a community string
    intrusive: StrictBool = False

    @model_validator(mode="after")
    def _udp_allowed(self) -> NetworkSurveyRequest:
        udp_checks.requested_checks(self.udp, intrusive=self.intrusive)
        return self

    @field_validator("udp")
    @classmethod
    def _udp(cls, value: tuple[UdpService, ...]) -> tuple[UdpService, ...]:
        return tuple(dict.fromkeys(value))

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(validated_cidr(v, max_addresses=MAX_CIDR_ADDRESSES) for v in value)
        )

    @field_validator("exclude")
    @classmethod
    def _exclude(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        out: list[str] = []
        for raw in value:
            try:
                out.append(str(parse_network(raw)))
            except ValueError as exc:
                raise ValueError(f"exclusion {raw!r} is not an IP address or CIDR") from exc
        return tuple(dict.fromkeys(out))

    @field_validator("tcp_ports")
    @classmethod
    def _ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(sorted({valid_port(p) for p in value}))

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().strip(".").lower()
        if not cleaned:
            return None
        labels = cleaned.split(".")
        if any(not label or len(label) > MAX_DNS_LABEL for label in labels) or not all(
            ch.isalnum() or ch in "-_" for label in labels for ch in label
        ):
            raise ValueError(f"{value!r} is not a DNS domain name")
        return cleaned


def parse_request(raw: object) -> NetworkSurveyRequest:
    """The survey a task asks for, or :class:`SurveyRequestError` with a reason a person can read.

    Validated as strictly as ares validates it before sending, because the agent is the last
    thing between the instruction and the customer's network and does not assume the sender got
    it right.
    """
    if raw is None:
        raise SurveyRequestError("tool_config.survey is missing")
    if not isinstance(raw, dict):
        raise SurveyRequestError(f"tool_config.survey must be an object, got {type(raw).__name__}")
    try:
        return NetworkSurveyRequest.model_validate(raw)
    except ValidationError as exc:
        raise SurveyRequestError(plain_errors(exc)) from None


def plain_errors(exc: ValidationError, *, subject: str = "survey") -> str:
    """The first few validation errors as one line, without pydantic's boilerplate."""
    errors = exc.errors()
    parts = []
    for error in errors[:3]:
        where = ".".join(str(part) for part in error["loc"]) or subject
        message = str(error["msg"]).removeprefix("Value error, ")
        parts.append(f"{where}: {message}")
    more = len(errors) - len(parts)
    return "; ".join(parts) + (f" (and {more} more)" if more > 0 else "")


# ── the result (the task complete body's "survey") ───────────────────────────────────────────


class SurveyHost(BaseModel):
    """One address that answered the sweep: the ports it accepted and refused, the rest counted."""

    ip: str
    open: list[int] = []
    closed: list[int] = []
    filtered_count: int = 0
    netbios_name: str | None = None
    ptr_name: str | None = None
    #: the UDP checks sent to this host, one result each, in the order the request named them
    udp_services: list[UdpCheckResult] = []


class DomainController(BaseModel):
    """A domain controller found through DNS SRV on this agent's resolver."""

    name: str
    port: int
    addresses: list[str] = []
    #: which SRV record named it, e.g. `_ldap._tcp.dc._msdcs.lab.local`
    record: str = ""


class NetworkSurveyResult(BaseModel):
    """What the agent reports when its survey completes. ``version`` is the wire version."""

    version: int = 1
    hosts: list[SurveyHost] = []
    #: more hosts answered than MAX_SURVEY_HOSTS; the ones with an open port were kept first
    hosts_truncated: bool = False
    hosts_scanned: int = 0
    liveness: SurveyLiveness = SurveyLiveness.AUTO
    domain_controllers: list[DomainController] = []
    dns_error: str | None = None
    reach_tests: list[ReachTest] = []
    refused_cidrs: dict[str, str] = {}
    budget_exhausted: bool = False

    def as_wire(self) -> dict[str, Any]:
        """The JSON body ares parses as ``NetworkSurveyResult``."""
        return self.model_dump(mode="json")


@dataclass(frozen=True, slots=True)
class SweepSettings:
    """The parts of this agent's configuration the survey runs under (see agent.config)."""

    concurrency: int
    connect_timeout: float
    discovery_timeout: float
    max_hosts: int = scan.MAX_HOSTS
    chunk_prefix: int = scan.CHUNK_PREFIX
    reverse_dns: bool = True
    netbios: bool = True
    dns_timeout: float = 2.0
    netbios_timeout: float = 1.0


# ── domain controllers ───────────────────────────────────────────────────────────────────────


def _system_resolver() -> Any:
    """dnspython on this agent's ``/etc/resolv.conf``: the resolver that knows the customer's
    internal zones. Raises when there is no resolver configuration at all."""
    return dns.asyncresolver.Resolver()


def _dns_failure(record: str, exc: BaseException) -> str:
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return f"{record}: no such name"
    if isinstance(exc, dns.resolver.NoAnswer):
        return f"{record}: no SRV record"
    if isinstance(exc, (dns.resolver.LifetimeTimeout, TimeoutError)):
        return f"{record}: the resolver did not answer in time"
    if isinstance(exc, dns.resolver.NoNameservers):
        return f"{record}: every nameserver failed to answer"
    return f"{record}: {exc or type(exc).__name__}"


async def _addresses(resolver: Any, name: str, *, lifetime: float) -> list[str]:
    """The A records of one SRV target, or none when they will not resolve."""
    try:
        answer = await resolver.resolve(f"{name}.", "A", lifetime=lifetime)
    except (dns.exception.DNSException, OSError, TimeoutError) as exc:
        logger.debug("Domain controller %s has no usable A record: %s", name, exc)
        return []
    return list(dict.fromkeys(str(rr.address) for rr in answer))[:MAX_DC_ADDRESSES]


async def discover_domain_controllers(
    domain: str,
    *,
    resolver: Any | None = None,
    lifetime: float = DNS_QUERY_LIFETIME,
) -> tuple[list[DomainController], str | None]:
    """The domain's controllers by SRV, with their A records, and why the lookup failed if it did.

    The error is set only when no controller was found at all, and says what each record
    answered. Nothing here dials a controller: the answers are reported, and the engine decides.
    """
    if resolver is None:
        try:
            resolver = _system_resolver()
        except (dns.exception.DNSException, OSError) as exc:
            return [], f"this agent has no usable resolver configuration: {exc}"[:MAX_REASON]
    found: list[tuple[str, int, str]] = []
    failures: list[str] = []
    for template in SRV_RECORDS:
        record = template.format(domain=domain)
        try:
            answer = await resolver.resolve(f"{record}.", "SRV", lifetime=lifetime)
        except (dns.exception.DNSException, OSError, TimeoutError) as exc:
            failures.append(_dns_failure(record, exc))
            continue
        for rr in sorted(answer, key=lambda rr: (rr.priority, -rr.weight, str(rr.target))):
            name = str(rr.target).rstrip(".")
            if not name or len(name) > MAX_DNS_NAME:
                continue  # a target of "." says the service is decidedly not offered here
            found.append((name, int(rr.port), record))
    found = list(dict.fromkeys(found))[:MAX_DOMAIN_CONTROLLERS]
    names = sorted({name for name, _, _ in found})
    resolved = await asyncio.gather(
        *(_addresses(resolver, name, lifetime=lifetime) for name in names)
    )
    by_name = dict(zip(names, resolved, strict=True))
    controllers = [
        DomainController(name=name, port=port, addresses=by_name[name], record=record)
        for name, port, record in found
    ]
    if controllers:
        return controllers, None
    return [], ("; ".join(failures) or "no domain controller found")[:MAX_REASON]


# ── the sweep's per-port answers ─────────────────────────────────────────────────────────────


@dataclass(slots=True)
class _Answers:
    open: array = field(default_factory=lambda: array("H"))
    closed: array = field(default_factory=lambda: array("H"))


class _PortStates:
    """The requested ports each address accepted or refused, as the sweep classifies them.

    Silence is not recorded: every address that answered was probed on every requested port (the
    liveness pass decides only WHICH addresses get the whole list, and a chunk once started always
    finishes), so a host's filtered count is what is left over. Memory therefore tracks the hosts
    that answered, not the addresses swept, at two bytes a port. A host that answered only on a
    liveness port nobody requested is still a host that answered: it is kept, with every requested
    port counted as filtered.

    At most ``limit`` hosts are kept, hosts with an open port first, which is what the contract
    asks for and what matters when a firewall answers RST for a whole range: once the limit is
    reached, a host that refused everything so far gives up its place to a new one that opened a
    port. A new host is held aside (up to ``overflow`` of them) until it opens a port or is
    dropped, so a host that refused a few ports before opening one keeps every answer.
    """

    def __init__(
        self,
        ports: Sequence[int],
        *,
        limit: int = MAX_SURVEY_HOSTS,
        overflow: int = _OVERFLOW_HOSTS,
    ) -> None:
        self._requested = frozenset(ports)
        self._limit = limit
        self._overflow_limit = overflow
        self._kept: dict[str, _Answers] = {}
        # kept hosts with no open port yet, oldest first: the ones that give up a place
        self._refusing: OrderedDict[str, None] = OrderedDict()
        self._overflow: OrderedDict[str, _Answers] = OrderedDict()
        self._dropped = 0

    def __call__(self, ip: str, port: int, state: str) -> None:
        if state not in ("open", "closed"):
            return
        answers = self._kept.get(ip)
        if answers is None and len(self._kept) < self._limit:
            answers = self._kept[ip] = _Answers()
        if answers is not None:
            self._record(answers, port=port, state=state)
            if answers.open:
                self._refusing.pop(ip, None)
            else:
                self._refusing[ip] = None
            return
        held = self._overflow.get(ip)
        if held is None:
            if len(self._overflow) >= self._overflow_limit:
                self._overflow.popitem(last=False)
                self._dropped += 1
            held = self._overflow[ip] = _Answers()
        self._record(held, port=port, state=state)
        if held.open and self._refusing:
            victim, _ = self._refusing.popitem(last=False)
            del self._kept[victim]
            self._dropped += 1
            self._kept[ip] = self._overflow.pop(ip)

    def _record(self, answers: _Answers, *, port: int, state: str) -> None:
        if port in self._requested:
            (answers.open if state == "open" else answers.closed).append(port)

    @property
    def dropped(self) -> int:
        """Answering hosts left out of the result: given up for an open one, or never kept."""
        return self._dropped + len(self._overflow)

    def hosts(self) -> list[SurveyHost]:
        total = len(self._requested)
        out = []
        for ip in sorted(self._kept, key=ipaddress.IPv4Address):
            answers = self._kept[ip]
            accepted = sorted(set(answers.open))
            refused = sorted(set(answers.closed) - set(accepted))
            out.append(
                SurveyHost(
                    ip=ip,
                    open=accepted,
                    closed=refused,
                    filtered_count=max(0, total - len(accepted) - len(refused)),
                )
            )
        return out


# ── the survey ───────────────────────────────────────────────────────────────────────────────


class _Bar:
    """Maps each part's own progress onto its band of the task's bar, never moving backwards."""

    def __init__(self, report: Callable[[int], None]) -> None:
        self._report = report
        self._last = -1

    def at(self, band: tuple[int, int], fraction: float) -> None:
        low, high = band
        percent = low + int((high - low) * min(max(fraction, 0.0), 1.0))
        if percent > self._last:
            self._last = percent
            self._report(percent)


def _ipv4(values: Iterable[str]) -> list[ipaddress.IPv4Network]:
    return [net for net in map(parse_network, values) if isinstance(net, ipaddress.IPv4Network)]


async def _name_hosts(
    hosts: list[SurveyHost],
    *,
    sweep: SweepSettings,
    deadline: float,
    clock: Callable[[], float],
    bar: _Bar,
) -> None:
    """PTR and NetBIOS names for the hosts that answered, in bounded batches, until the deadline.

    NetBIOS goes only to hosts with 137, 139 or 445 open. A PTR lookup is a question to this
    agent's resolver, not to the host, so every answering host gets one.
    """
    if not hosts or not (sweep.reverse_dns or sweep.netbios):
        return

    async def ptr(host: SurveyHost) -> None:
        if sweep.reverse_dns:
            name = await identify.reverse_dns(host.ip, timeout=sweep.dns_timeout)
            if name:
                host.ptr_name = name[:MAX_PTR_NAME]

    async def netbios(host: SurveyHost) -> None:
        if sweep.netbios and NETBIOS_TCP_PORTS.intersection(host.open):
            name = await identify.netbios_name(host.ip, timeout=sweep.netbios_timeout)
            if name:
                host.netbios_name = name[:MAX_NETBIOS_NAME]

    for index in range(0, len(hosts), NAMING_CONCURRENCY):
        if clock() >= deadline:
            logger.warning(
                "Survey time is spent after naming %d of %d host(s); the rest are reported "
                "without a name.",
                index,
                len(hosts),
            )
            return
        batch = hosts[index : index + NAMING_CONCURRENCY]
        await asyncio.gather(
            *(ptr(host) for host in batch),
            *(netbios(host) for host in batch),
            return_exceptions=True,
        )
        bar.at(_BAND_NAMES, (index + len(batch)) / len(hosts))


async def _check_udp(
    hosts: list[SurveyHost],
    *,
    request: NetworkSurveyRequest,
    deadline: float,
    clock: Callable[[], float],
    bar: _Bar,
    check: udp_checks.Check,
) -> bool:
    """Send the requested UDP checks to the hosts that answered and attach each result to its host.

    Hosts with an open TCP port go first and hosts that only refused after them, so a deadline
    that cuts the checks short drops the hosts least likely to serve anything. Returns whether
    every check ran.
    """
    tiers = ([host for host in hosts if host.open], [host for host in hosts if not host.open])
    jobs = [(host, service) for tier in tiers for service in request.udp for host in tier]
    if not jobs:
        return True
    logger.info(
        "Survey sending %d UDP check(s) (%s) to %d host(s)",
        len(jobs),
        ", ".join(request.udp),
        len(hosts),
    )
    results, complete = await udp_checks.run_checks(
        [(host.ip, service) for host, service in jobs],
        intrusive=request.intrusive,
        deadline=deadline,
        clock=clock,
        check=check,
        on_progress=lambda done, total: bar.at(_BAND_UDP, done / total),
    )
    for (host, _), result in zip(jobs, results, strict=True):
        if result is not None:
            host.udp_services.append(result)
    return complete


async def run_survey(
    request: NetworkSurveyRequest,
    *,
    authorize: Callable[[str], ipaddress.IPv4Network],
    reach_ceiling: Sequence[_Network] | None,
    sweep: SweepSettings,
    on_progress: Callable[[int], None] | None = None,
    clock: Callable[[], float] = time.monotonic,
    resolver: Any | None = None,
    udp_check: udp_checks.Check = udp_checks.run_check,
) -> NetworkSurveyResult:
    """Run one survey and return what it found. See the module docstring for the parts and order.

    ``authorize`` is the scan task's scope check (``agent.main._authorized_target``): the network
    a range may be swept as, or ValueError saying why not. ``reach_ceiling`` is ARES_NETWORKS,
    parsed, for :func:`agent.dial_guard.segment_refusal` (None when it is unset). UDP checks go
    only to hosts the sweep found, which are inside an authorized range by construction.
    """
    started = clock()
    deadline = started + request.budget_seconds
    bar = _Bar(on_progress or (lambda _percent: None))
    result = NetworkSurveyResult(liveness=request.liveness)
    exclude = _ipv4(request.exclude)

    # which assessed ranges this agent will sweep at all
    allowed: list[ipaddress.IPv4Network] = []
    for cidr in request.cidrs:
        try:
            allowed.append(authorize(cidr))
        except ValueError as exc:
            result.refused_cidrs[cidr] = str(exc)[:MAX_REASON]
            logger.warning("Survey will not sweep %s: %s", cidr, exc)
    networks = list(ipaddress.collapse_addresses(allowed))

    # 1. domain controllers, from this agent's own resolver
    if request.domain:
        try:
            controllers, error = await asyncio.wait_for(
                discover_domain_controllers(request.domain, resolver=resolver),
                timeout=max(0.1, min(DNS_PHASE_SECONDS, deadline - clock())),
            )
        except TimeoutError:
            controllers, error = [], "the domain controller lookup did not finish in time"
        result.domain_controllers = controllers
        result.dns_error = error
        # one controller is named by both SRV records (LDAP and Kerberos), so count names
        logger.info(
            "Survey found %d domain controller(s) for %s in %d SRV answer(s)%s",
            len({c.name.lower() for c in controllers}),
            request.domain,
            len(controllers),
            f" ({error})" if error else "",
        )
    bar.at(_BAND_DNS, 1.0)

    # 2. must-not-reach tests: raw attempts, judged by ares
    if request.must_not_reach:
        tests, complete = await run_reach_tests(
            request.must_not_reach,
            sample=request.reach_sample,
            exclude=exclude,
            refusal=lambda network: dial_guard.segment_refusal(network, ceiling=reach_ceiling),
            deadline=min(deadline, started + request.budget_seconds * REACH_BUDGET_SHARE),
            clock=clock,
            on_progress=lambda done, total: bar.at(_BAND_REACH, done / total),
        )
        result.reach_tests = tests
        result.budget_exhausted |= not complete
    bar.at(_BAND_REACH, 1.0)

    # 3. the sweep, one authorized range after another, sharing what is left of the budget
    naming = sweep.reverse_dns or sweep.netbios
    naming_deadline = deadline - (request.budget_seconds * UDP_RESERVE_SHARE if request.udp else 0)
    sweep_deadline = naming_deadline - (
        request.budget_seconds * NAMING_RESERVE_SHARE if naming else 0
    )
    states = _PortStates(request.tcp_ports)
    total = sum(net.num_addresses for net in networks) or 1
    covered = 0
    hosts_left = sweep.max_hosts
    for network in networks:
        remaining = sweep_deadline - clock()
        if remaining <= 0:
            logger.warning(
                "Survey time is spent; %s and any range after it were not swept.", network
            )
            result.budget_exhausted = True
            break
        if hosts_left <= 0:
            reason = f"this agent's ARES_SCAN_MAX_HOSTS ({sweep.max_hosts}) was used up first"
            result.refused_cidrs[str(network)] = reason
            logger.warning("Survey will not sweep %s: %s", network, reason)
            continue
        stats = scan.SweepStats()
        base, size = covered, network.num_addresses

        async def on_sweep(percent: int, *, base: int = base, size: int = size) -> None:
            bar.at(_BAND_SWEEP, (base + size * percent / 100) / total)

        logger.info("Survey sweeping %s across %d port(s)", network, len(request.tcp_ports))
        await scan.scan_cidr(
            str(network),
            request.tcp_ports,
            timeout=sweep.connect_timeout,
            discovery_timeout=sweep.discovery_timeout,
            concurrency=sweep.concurrency,
            max_hosts=hosts_left,
            chunk_prefix=sweep.chunk_prefix,
            budget_seconds=remaining,
            on_progress=on_sweep,
            exclude=[*exclude, *dial_guard.never_dialled_within(network)],
            skip_liveness=request.liveness is SurveyLiveness.SKIP,
            on_probe=states,
            stats=stats,
        )
        result.hosts_scanned += stats.addresses
        result.budget_exhausted |= stats.stopped_early
        hosts_left -= stats.addresses
        covered += size
    bar.at(_BAND_SWEEP, 1.0)
    result.hosts = states.hosts()
    if states.dropped:
        result.hosts_truncated = True
        logger.warning(
            "Survey found more than %d answering hosts; kept those with an open port first and "
            "left out %d.",
            MAX_SURVEY_HOSTS,
            states.dropped,
        )

    # 4. names for what answered, leaving the UDP checks their share
    await _name_hosts(result.hosts, sweep=sweep, deadline=naming_deadline, clock=clock, bar=bar)
    bar.at(_BAND_NAMES, 1.0)

    # 5. UDP checks on what answered, with whatever time is left
    if request.udp:
        complete = await _check_udp(
            result.hosts, request=request, deadline=deadline, clock=clock, bar=bar, check=udp_check
        )
        result.budget_exhausted |= not complete
    bar.at(_BAND_UDP, 1.0)
    return result
