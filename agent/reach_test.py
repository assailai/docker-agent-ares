"""Must-not-reach tests for the Network Assessment survey (ARES-2634): raw attempts, never verdicts.

An operator states that this agent's segment must NOT reach some ports in some range ("the guest
VLAN must not reach 445 on the servers"). This module tries, once per address and port, and
reports exactly what the socket said. It decides nothing: whether a pair is reached, blocked or
unproven is ``judge_pair`` in ares' ``ares/domain/network_assessment.py``, so the rule can change
without an agent release and the agent, the harness and the report can never disagree about it.

How one rule becomes attempts:

* **Who is tried.** The hosts the operator named, when there are any (``sampled`` is False), plus
  up to :data:`CONTROL_ADDRESSES` addresses from the same range that were not named. The controls
  are what make a device answering for every address visible: ``judge_pair`` reads a test where
  nearly every probed address opened as "could not tell", and it can only see that if addresses
  nobody claimed were probed too. With no named hosts, a deterministic spread of ``reach_sample``
  usable addresses across the range is tried instead (``sampled`` is True).
* **What is tried.** One connect per port in the rule, plus one on each port of
  :data:`LIVENESS_PORTS` the rule does not already name. ``judge_pair`` uses every attempt to
  decide which hosts are up and only the rule's ports for the verdict, so silence on a rule port
  can be told apart from silence everywhere.
* **What is reported.** The outcome of the socket and how long it took, never retried: an
  accepted handshake is ``open``, an RST ``refused``, silence ``timeout``, an ICMP or local
  no-route ``unreachable``, anything else ``error``.

What may be dialled. A must-not-reach range lies outside this agent's own segment by design, so
the detected networks cannot bound it. :func:`agent.dial_guard.segment_refusal` does instead
(private IPv4 only, inside ARES_NETWORKS when that is set), the caller hands that rule in as
``refusal``, and a refused rule yields a test with ``refused`` set and no attempts. Inside an
accepted range, excluded addresses and anything on the dial guard's never-dial list are skipped,
and every connect still goes through :func:`agent.dial_guard.open_vetted`, which re-checks the
literal at the socket.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from agent import dial_guard
from agent.dial_guard import ConnectFailure

logger = logging.getLogger("ares.agent.reach_test")

#: connects in flight at once, across every rule. Far below the sweep's: these are deliberate
#: attempts at a segment the operator says is closed, and their timing is part of the evidence.
REACH_CONCURRENCY = 64
#: how long one attempt waits before it counts as silence
REACH_TIMEOUT = 3.0
#: ports tried on every candidate besides the rule's own, so a host can be proven up: SSH, web,
#: Windows RPC and SMB, and RDP cover nearly every machine an internal range holds
LIVENESS_PORTS: tuple[int, ...] = (22, 80, 135, 443, 445, 3389)
#: addresses added beside the named hosts so a device answering for every address shows up
CONTROL_ADDRESSES = 3
#: the longest reason a refused test carries (the contract's ``ReachTest.refused``)
MAX_REFUSAL = 300
#: how far one sample position walks forward past excluded or never-dial addresses before it
#: gives up, so a mostly excluded /8 costs a bounded loop rather than millions of steps
_MAX_WALK = 4096

_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ReachOutcome(StrEnum):
    """What one connection attempt saw. Raw, decided by the socket, never inferred.

    Mirrors ``ReachOutcome`` in ares' ``ares/domain/network_assessment.py``.
    """

    OPEN = "open"  # the TCP handshake completed
    REFUSED = "refused"  # an RST came back: something answered, nothing listens on the port
    TIMEOUT = "timeout"  # nothing came back within the attempt's time budget
    UNREACHABLE = "unreachable"  # an ICMP net/host unreachable, or no route on the agent
    ERROR = "error"  # anything else: the attempt says nothing about the path


_OUTCOME_FOR: dict[ConnectFailure, ReachOutcome] = {
    ConnectFailure.REFUSED: ReachOutcome.REFUSED,
    ConnectFailure.TIMEOUT: ReachOutcome.TIMEOUT,
    ConnectFailure.NET_UNREACHABLE: ReachOutcome.UNREACHABLE,
    ConnectFailure.HOST_UNREACHABLE: ReachOutcome.UNREACHABLE,
    ConnectFailure.ERROR: ReachOutcome.ERROR,
}


class ReachAttempt(BaseModel):
    """One connection attempt made for a must-not-reach rule (the contract's ``ReachAttempt``)."""

    model_config = ConfigDict(frozen=True)

    ip: str
    port: int
    outcome: ReachOutcome
    #: milliseconds until the outcome
    elapsed_ms: int | None = None


class ReachTest(BaseModel):
    """Every attempt made for one must-not-reach rule (the contract's ``ReachTest``)."""

    cidr: str
    #: True when the operator named no hosts and the range was sampled
    sampled: bool = False
    attempts: list[ReachAttempt] = []
    #: why no attempt was made at all (this agent's scope rule refused the range, say)
    refused: str | None = None


class Rule(Protocol):
    """What a test needs from one must-not-reach rule (``network_survey.MustNotReach`` is one)."""

    @property
    def cidr(self) -> str: ...

    @property
    def ports(self) -> tuple[int, ...]: ...

    @property
    def hosts(self) -> tuple[str, ...]: ...


Connect = Callable[..., Awaitable[tuple[ReachOutcome, int]]]


# ── who is tried ─────────────────────────────────────────────────────────────────────────────


def _usable_bounds(network: ipaddress.IPv4Network) -> tuple[int, int]:
    """The first and last host address of ``network``, as integers (all of a /31 or /32)."""
    first, last = int(network.network_address), int(network.broadcast_address)
    if network.prefixlen < 31:
        first, last = first + 1, last - 1
    return first, last


def spread_sample(
    network: ipaddress.IPv4Network,
    count: int,
    *,
    usable: Callable[[ipaddress.IPv4Address], bool],
    centred: bool = False,
) -> list[ipaddress.IPv4Address]:
    """``count`` addresses spread evenly across ``network``'s hosts, the same ones on every run.

    End to end by default, so a sample of a /24 includes .1 and .254, where routers and servers
    sit and a reach test is most likely to find a host to prove anything with. ``centred`` puts
    each pick in the middle of its share of the range instead, which is what control addresses
    want: an address nobody would choose for a server answering is the signal of a box answering
    for everything. A pick that lands on an address ``usable`` rejects walks forward to the next
    one, never past the next pick's share, so the spread survives exclusions.
    """
    first, last = _usable_bounds(network)
    size = last - first + 1
    if count <= 0 or size <= 0:
        return []
    if count >= size:
        starts = list(range(first, last + 1))
        width = 1
    elif centred:
        starts = [first + ((2 * i + 1) * size) // (2 * count) for i in range(count)]
        width = max(1, size // count)
    elif count == 1:
        starts = [first]
        width = size
    else:
        starts = [first + (i * (size - 1)) // (count - 1) for i in range(count)]
        width = max(1, size // count)
    chosen: list[ipaddress.IPv4Address] = []
    taken: set[int] = set()
    for start in starts:
        for value in range(start, min(last, start + min(width, _MAX_WALK) - 1) + 1):
            if value in taken:
                continue
            address = ipaddress.IPv4Address(value)
            if usable(address):
                chosen.append(address)
                taken.add(value)
                break
    return sorted(chosen)


@dataclass(frozen=True, slots=True)
class _Plan:
    """One rule's candidates and ports, or the reason it is not tested at all."""

    cidr: str
    sampled: bool
    candidates: tuple[str, ...] = ()
    rule_ports: tuple[int, ...] = ()
    liveness_ports: tuple[int, ...] = ()
    refused: str | None = None


def _dialable(address: ipaddress.IPv4Address, exclude: Sequence[ipaddress.IPv4Network]) -> bool:
    return dial_guard.forbidden_class(str(address)) is None and not any(
        address in net for net in exclude
    )


def plan(
    rule: Rule,
    *,
    sample: int,
    exclude: Sequence[ipaddress.IPv4Network],
    refusal: Callable[[_IPNetwork], str | None],
) -> _Plan:
    """Who and what one rule tries, after this agent's scope rules (see the module docstring)."""
    try:
        network = ipaddress.ip_network(rule.cidr.strip(), strict=False)
    except ValueError:
        return _Plan(cidr=rule.cidr, sampled=False, refused=f"{rule.cidr!r} is not a CIDR")
    named = bool(rule.hosts)
    reason = refusal(network)
    if reason is not None or not isinstance(network, ipaddress.IPv4Network):
        why = reason or f"{network} is an IPv6 range; this agent tests IPv4 ranges only"
        return _Plan(cidr=rule.cidr, sampled=not named, refused=why[:MAX_REFUSAL])

    def usable(address: ipaddress.IPv4Address) -> bool:
        return _dialable(address, exclude)

    if named:
        hosts: list[ipaddress.IPv4Address] = []
        for raw in rule.hosts:
            try:
                address = ipaddress.ip_address(raw.strip())
            except ValueError:
                continue  # the request validator already refuses these; never dial a guess
            if not isinstance(address, ipaddress.IPv4Address) or address in hosts:
                continue
            if address not in network or not usable(address):
                # excluded, or on the never-dial list: skipped, never dialled
                logger.info(
                    "Must-not-reach %s: not trying %s (excluded, or never dialled)",
                    network,
                    address,
                )
                continue
            hosts.append(address)
        controls = spread_sample(
            network,
            CONTROL_ADDRESSES,
            usable=lambda a: usable(a) and a not in hosts,
            centred=True,
        )
        candidates = [*hosts, *controls]
    else:
        candidates = spread_sample(network, sample, usable=usable)
    rule_ports = tuple(sorted(set(rule.ports)))
    return _Plan(
        cidr=rule.cidr,
        sampled=not named,
        candidates=tuple(str(a) for a in candidates),
        rule_ports=rule_ports,
        liveness_ports=tuple(p for p in LIVENESS_PORTS if p not in rule_ports),
    )


# ── what is tried ────────────────────────────────────────────────────────────────────────────


async def attempt(ip: str, port: int, *, timeout: float) -> tuple[ReachOutcome, int]:
    """One connect to ``ip:port`` and what it said, with the milliseconds it took. Never retried.

    Through :func:`agent.dial_guard.open_vetted`, so a never-dial address is refused at the socket
    even if a caller forgot to skip it; that reads as ``error``, since nothing was sent.
    """
    started = time.monotonic()
    try:
        _, writer = await dial_guard.open_vetted(ip, port, timeout=timeout)
    except dial_guard.Refused:
        return ReachOutcome.ERROR, int((time.monotonic() - started) * 1000)
    except Exception as exc:  # noqa: BLE001 - whatever the socket raised is the evidence
        outcome = _OUTCOME_FOR[dial_guard.connect_failure(exc)]
        return outcome, int((time.monotonic() - started) * 1000)
    elapsed = int((time.monotonic() - started) * 1000)
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    return ReachOutcome.OPEN, elapsed


async def run_reach_tests(
    rules: Sequence[Rule],
    *,
    sample: int,
    exclude: Sequence[ipaddress.IPv4Network],
    refusal: Callable[[_IPNetwork], str | None],
    deadline: float,
    concurrency: int = REACH_CONCURRENCY,
    timeout: float = REACH_TIMEOUT,
    clock: Callable[[], float] = time.monotonic,
    connect: Connect = attempt,
    on_progress: Callable[[int, int], None] | None = None,
) -> tuple[list[ReachTest], bool]:
    """One :class:`ReachTest` per rule, in the operator's order, and whether every attempt ran.

    Every rule's attempts share one pool of ``concurrency`` workers. The rule ports of every rule
    go first and the liveness ports after, so a test the deadline cuts short keeps the attempts
    its verdict rests on. An attempt starts only while a full ``timeout`` still fits before
    ``deadline``: a shortened wait would report ``timeout`` for silence it did not wait out, and
    ``judge_pair`` reads silence on a live host as BLOCKED. ``on_progress(done, total)`` is told
    as attempts finish.
    """
    plans = [plan(rule, sample=sample, exclude=exclude, refusal=refusal) for rule in rules]
    jobs: list[tuple[int, str, int]] = []
    for index, p in enumerate(plans):
        jobs.extend((index, ip, port) for ip in p.candidates for port in p.rule_ports)
    for index, p in enumerate(plans):
        jobs.extend((index, ip, port) for ip in p.candidates for port in p.liveness_ports)
    results: list[ReachAttempt | None] = [None] * len(jobs)
    queue = iter(range(len(jobs)))
    done = 0
    cut = False

    async def worker() -> None:
        nonlocal done, cut
        # one shared iterator: the event loop is single-threaded and next() never awaits, so no
        # two workers take the same job
        for index in queue:
            if deadline - clock() < timeout:
                cut = True
                return
            _, ip, port = jobs[index]
            outcome, elapsed = await connect(ip, port, timeout=timeout)
            results[index] = ReachAttempt(ip=ip, port=port, outcome=outcome, elapsed_ms=elapsed)
            done += 1
            if on_progress is not None:
                on_progress(done, len(jobs))

    if jobs:
        await asyncio.gather(*(worker() for _ in range(min(len(jobs), max(1, concurrency)))))
    tests = [ReachTest(cidr=p.cidr, sampled=p.sampled, refused=p.refused) for p in plans]
    for (index, _, _), made in zip(jobs, results, strict=True):
        if made is not None:
            tests[index].attempts.append(made)
    if cut:
        logger.warning(
            "Must-not-reach tests ran out of time after %d of %d attempt(s); the rest were not "
            "made.",
            done,
            len(jobs),
        )
    return tests, not cut
