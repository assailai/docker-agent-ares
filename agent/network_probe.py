"""Mid-run probes for a Network Assessment (ARES-2635): a few ports and UDP checks on a few hosts.

While a Network Assessment runs, its engine sometimes needs a fact only this agent can establish
from where it sits: is 1433 open on that database from here, does that BMC answer IPMI. The
harness asks for a probe, ares checks it against the stored launch and queues one ``network_probe``
task on this agent, and the run waits for the answer (at most 180 seconds). A probe is small by
contract: at most 16 hosts and 32 TCP ports, inside a budget of 1 to 120 seconds.

What is tried, per host:

* **A host inside an assessed range** (one that passes the scan task's own scope rule,
  ``agent.main._authorized_target``) gets every requested TCP port and every requested UDP check.
* **A host inside a must-not-reach range** (one that passes
  :func:`agent.dial_guard.segment_refusal`) gets only the requested TCP ports that range's rule
  names, and no UDP check at all: a segmentation test asks whether a forbidden port is reachable,
  and nothing more is sent into a range the operator says this segment must not reach.
* **Anything else**, and anything on the dial guard's never-dial list, is not touched and is
  reported in ``refused`` with the reason. So are the ports and checks a host was asked for and
  did not get, and whatever the budget left untried.

What is reported. Raw outcomes, as the survey reports them: per TCP attempt the reach test's own
outcome (``open``, ``refused``, ``timeout``, ``unreachable``, ``error``) and the milliseconds it
took, per UDP check :mod:`agent.udp_checks`' ``open``, ``closed`` or ``no_response``. What any of
it means for the run is decided by ares.

Every TCP connect goes through :func:`agent.dial_guard.open_vetted` (via
:func:`agent.reach_test.attempt`), and every UDP check through :func:`agent.udp_checks.destination`,
so a never-dial address is refused at the socket even if planning missed it.

The wire shape is defined in ares' ``ares/domain/network_assessment.py``: the request rides the
task's ``tool_config["probe"]`` and the result the complete body's ``probe``. Unknown request
fields are ignored, as the survey ignores them, so an ares that adds an optional field does not
fail every probe on agents that predate it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final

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

from agent import dial_guard, network_survey, reach_test, udp_checks
from agent.reach_test import ReachOutcome
from agent.udp_checks import UdpService, UdpState

logger = logging.getLogger("ares.agent.network_probe")

MAX_PROBE_HOSTS: Final = 16
MAX_PROBE_TCP_PORTS: Final = 32
MAX_PROBE_BUDGET: Final = 120
MAX_PROBE_ID: Final = 128
#: connects in flight at once. Low: a probe may run while a survey sweeps, and both draw on the
#: same file descriptors and the same path
PROBE_TCP_CONCURRENCY: Final = 32
PROBE_UDP_CONCURRENCY: Final = 16
#: how long one connect waits, as a must-not-reach attempt does, unless the budget is shorter
PROBE_TCP_TIMEOUT: Final = reach_test.REACH_TIMEOUT
MAX_REASON: Final = network_survey.MAX_REASON

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ProbeRequestError(ValueError):
    """The task's ``tool_config["probe"]`` is not a probe this agent will run; says why."""


# ── the request (the task's tool_config["probe"]) ────────────────────────────────────────────


class ProbeRule(BaseModel):
    """One must-not-reach rule of the run: in this range, only these ports may be tried."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    cidr: StrictStr
    ports: tuple[StrictInt, ...] = Field(min_length=1, max_length=network_survey.MAX_PAIR_PORTS)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, value: str) -> str:
        return network_survey.validated_cidr(value, max_addresses=None)

    @field_validator("ports")
    @classmethod
    def _ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(sorted({network_survey.valid_port(p) for p in value}))


class NetworkProbeRequest(BaseModel):
    """What a ``network_probe`` task asks for. Hosts are plain strings here and judged one by one
    when the probe is planned, so one bad host is refused on its own rather than failing the rest.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    probe_id: StrictStr = Field(min_length=1, max_length=MAX_PROBE_ID)
    hosts: tuple[StrictStr, ...] = Field(min_length=1, max_length=MAX_PROBE_HOSTS)
    tcp_ports: tuple[StrictInt, ...] = Field(default=(), max_length=MAX_PROBE_TCP_PORTS)
    udp: tuple[UdpService, ...] = Field(default=(), max_length=16)
    intrusive: StrictBool = False
    assessed: tuple[StrictStr, ...] = Field(
        default=(), max_length=network_survey.MAX_ASSESSED_CIDRS
    )
    must_not_reach: tuple[ProbeRule, ...] = Field(
        default=(), max_length=network_survey.MAX_MUST_NOT_REACH
    )
    budget_seconds: StrictInt = Field(ge=1, le=MAX_PROBE_BUDGET)

    @field_validator("tcp_ports")
    @classmethod
    def _ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(sorted({network_survey.valid_port(p) for p in value}))

    @field_validator("udp")
    @classmethod
    def _udp(cls, value: tuple[UdpService, ...]) -> tuple[UdpService, ...]:
        return tuple(dict.fromkeys(value))

    @field_validator("assessed")
    @classmethod
    def _assessed(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                network_survey.validated_cidr(v, max_addresses=network_survey.MAX_CIDR_ADDRESSES)
                for v in value
            )
        )

    @model_validator(mode="after")
    def _asks_something_allowed(self) -> NetworkProbeRequest:
        if not self.tcp_ports and not self.udp:
            raise ValueError("a probe must ask for at least one TCP port or UDP check")
        udp_checks.requested_checks(self.udp, intrusive=self.intrusive)
        return self


def parse_request(raw: object) -> NetworkProbeRequest:
    """The probe a task asks for, or :class:`ProbeRequestError` with a reason a person can read."""
    if raw is None:
        raise ProbeRequestError("tool_config.probe is missing")
    if not isinstance(raw, dict):
        raise ProbeRequestError(f"tool_config.probe must be an object, got {type(raw).__name__}")
    try:
        return NetworkProbeRequest.model_validate(raw)
    except ValidationError as exc:
        raise ProbeRequestError(network_survey.plain_errors(exc, subject="probe")) from None


# ── the result (the task complete body's "probe") ────────────────────────────────────────────


class ProbeTcpAttempt(BaseModel):
    """One connect the probe made."""

    ip: str
    port: int
    outcome: ReachOutcome
    ms: int


class ProbeUdpCheck(BaseModel):
    """One UDP check the probe sent."""

    ip: str
    port: int
    service: UdpService
    state: UdpState
    detail: str | None = None


class ProbeRefusal(BaseModel):
    """Something the probe was asked for and did not do, and why."""

    target: str
    reason: str


class NetworkProbeResult(BaseModel):
    """What the agent reports when a probe completes. ``version`` is the wire version."""

    version: int = 1
    probe_id: str
    tcp: list[ProbeTcpAttempt] = []
    udp: list[ProbeUdpCheck] = []
    refused: list[ProbeRefusal] = []

    def as_wire(self) -> dict[str, Any]:
        """The JSON body ares parses as the probe result."""
        return self.model_dump(mode="json")


# ── who gets what ────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ProbeTarget:
    """One host the probe will try, with the ports and checks it may try there."""

    ip: str
    tcp_ports: tuple[int, ...]
    udp: tuple[UdpService, ...]


@dataclass(slots=True)
class ProbePlan:
    """The hosts the probe tries and everything it was asked for and will not do."""

    targets: list[ProbeTarget]
    refused: list[ProbeRefusal]


def _ports_text(ports: Sequence[int]) -> str:
    return ", ".join(str(p) for p in ports)


def _refusal(target: str, reason: str) -> ProbeRefusal:
    return ProbeRefusal(target=target, reason=reason[:MAX_REASON])


def plan_probe(
    request: NetworkProbeRequest,
    *,
    authorize: Callable[[str], ipaddress.IPv4Network],
    ceiling: Sequence[_Network] | None,
) -> ProbePlan:
    """Who the probe tries and with what, after this agent's scope rules (see the module
    docstring). ``authorize`` is ``agent.main._authorized_target``; ``ceiling`` is ARES_NETWORKS,
    parsed, for :func:`agent.dial_guard.segment_refusal` (None when it is unset)."""
    assessed: list[ipaddress.IPv4Network] = []
    assessed_refused: list[tuple[_Network, str]] = []
    for cidr in request.assessed:
        try:
            assessed.append(authorize(cidr))
        except ValueError as exc:
            assessed_refused.append((network_survey.parse_network(cidr), str(exc)))
    rules: list[tuple[ipaddress.IPv4Network, tuple[int, ...]]] = []
    rules_refused: list[tuple[_Network, str]] = []
    for rule in request.must_not_reach:
        network = network_survey.parse_network(rule.cidr)
        reason = dial_guard.segment_refusal(network, ceiling=ceiling)
        if reason is None and isinstance(network, ipaddress.IPv4Network):
            rules.append((network, rule.ports))
        else:
            rules_refused.append((network, reason or f"{network} is not an IPv4 range"))

    plan = ProbePlan(targets=[], refused=[])
    seen: set[ipaddress.IPv4Address] = set()
    for raw in request.hosts:
        try:
            address = ipaddress.IPv4Address(raw.strip())
        except ValueError:
            plan.refused.append(_refusal(raw, "not an IPv4 address"))
            continue
        if address in seen:
            continue
        seen.add(address)
        ip = str(address)
        forbidden = dial_guard.forbidden_class(ip)
        if forbidden is not None:
            plan.refused.append(_refusal(ip, dial_guard.literal_refusal(ip, forbidden)))
            continue
        if any(address in network for network in assessed):
            plan.targets.append(ProbeTarget(ip=ip, tcp_ports=request.tcp_ports, udp=request.udp))
            continue
        matched = [ports for network, ports in rules if address in network]
        if not matched:
            plan.refused.append(
                _refusal(ip, _outside(address, assessed_refused, rules_refused))
            )
            continue
        allowed = sorted({port for ports in matched for port in ports})
        tried = tuple(p for p in request.tcp_ports if p in allowed)
        skipped = [p for p in request.tcp_ports if p not in allowed]
        if skipped:
            plan.refused.append(
                _refusal(
                    ip,
                    f"tcp {_ports_text(skipped)} not tried: {ip} is in a must-not-reach range, "
                    f"where only the rule's ports ({_ports_text(allowed)}) are tried",
                )
            )
        if request.udp:
            plan.refused.append(
                _refusal(
                    ip,
                    f"udp {', '.join(request.udp)} not sent: no UDP check is sent into a "
                    "must-not-reach range",
                )
            )
        if tried:
            plan.targets.append(ProbeTarget(ip=ip, tcp_ports=tried, udp=()))
    return plan


def _outside(
    address: ipaddress.IPv4Address,
    assessed_refused: Sequence[tuple[_Network, str]],
    rules_refused: Sequence[tuple[_Network, str]],
) -> str:
    """Why a host in no range this agent accepted is not tried, naming the range that refused it."""
    for network, reason in assessed_refused:
        if address in network:
            return f"inside assessed range {network}, which this agent will not touch: {reason}"
    for network, reason in rules_refused:
        if address in network:
            return (
                f"inside must-not-reach range {network}, which this agent will not test: {reason}"
            )
    return "not inside an assessed or must-not-reach range of this probe"


# ── running it ───────────────────────────────────────────────────────────────────────────────


async def _attempt_all(
    jobs: Sequence[tuple[str, int]],
    *,
    deadline: float,
    timeout: float,
    concurrency: int,
    clock: Callable[[], float],
    connect: reach_test.Connect,
) -> list[ProbeTcpAttempt | None]:
    """One connect per job, in job order, None where the deadline came first. A connect starts
    only while a full ``timeout`` still fits before ``deadline``, as a must-not-reach attempt
    does."""
    results: list[ProbeTcpAttempt | None] = [None] * len(jobs)
    queue = iter(range(len(jobs)))

    async def worker() -> None:
        # one shared iterator: next() never awaits, so no two workers take the same job
        for index in queue:
            if deadline - clock() < timeout:
                return
            ip, port = jobs[index]
            outcome, elapsed = await connect(ip, port, timeout=timeout)
            results[index] = ProbeTcpAttempt(ip=ip, port=port, outcome=outcome, ms=elapsed)

    if jobs:
        await asyncio.gather(*(worker() for _ in range(min(len(jobs), max(1, concurrency)))))
    return results


async def run_probe(
    request: NetworkProbeRequest,
    *,
    authorize: Callable[[str], ipaddress.IPv4Network],
    ceiling: Sequence[_Network] | None,
    clock: Callable[[], float] = time.monotonic,
    connect: reach_test.Connect = reach_test.attempt,
    udp_check: udp_checks.Check = udp_checks.run_check,
) -> NetworkProbeResult:
    """Run one probe inside its budget and return what it saw. TCP connects and UDP checks run
    side by side, so neither can spend the whole budget before the other starts."""
    deadline = clock() + request.budget_seconds
    plan = plan_probe(request, authorize=authorize, ceiling=ceiling)
    tcp_jobs = [(t.ip, port) for t in plan.targets for port in t.tcp_ports]
    udp_jobs = [(t.ip, service) for t in plan.targets for service in t.udp]
    tcp_results, (udp_results, _) = await asyncio.gather(
        _attempt_all(
            tcp_jobs,
            deadline=deadline,
            timeout=min(PROBE_TCP_TIMEOUT, request.budget_seconds),
            concurrency=PROBE_TCP_CONCURRENCY,
            clock=clock,
            connect=connect,
        ),
        udp_checks.run_checks(
            udp_jobs,
            intrusive=request.intrusive,
            deadline=deadline,
            timeout=min(udp_checks.UDP_TIMEOUT, request.budget_seconds),
            concurrency=PROBE_UDP_CONCURRENCY,
            clock=clock,
            check=udp_check,
        ),
    )
    result = NetworkProbeResult(probe_id=request.probe_id, refused=plan.refused)
    untried: dict[str, list[str]] = {}
    for (ip, port), made in zip(tcp_jobs, tcp_results, strict=True):
        if made is None:
            untried.setdefault(ip, []).append(f"tcp {port}")
            continue
        result.tcp.append(made)
    for (ip, service), checked in zip(udp_jobs, udp_results, strict=True):
        if checked is None:
            untried.setdefault(ip, []).append(f"udp {service}")
            continue
        result.udp.append(
            ProbeUdpCheck(
                ip=ip,
                port=checked.port,
                service=checked.service,
                state=checked.state,
                detail=checked.detail,
            )
        )
    for ip, missing in untried.items():
        result.refused.append(
            _refusal(
                ip,
                f"not tried within the probe's {request.budget_seconds}s budget: "
                f"{', '.join(missing)}",
            )
        )
    return result
