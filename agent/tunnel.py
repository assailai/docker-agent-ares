"""Data-plane tunnel client: the agent side of the multiplexed WebSocket.

While an internal hunt is running (the heartbeat says ``tunnel_required``), the agent
holds one outbound WebSocket to ares. ares opens logical streams over it to internal
hosts; the agent dials each one locally and relays the bytes.

Two kinds of destination are authorized, and the agent is the one that decides:

* an **IP literal** must fall inside the agent's own registered networks, exactly as it
  always has, so a discovered host can only be reached inside the ranges this agent was
  registered for. Two exact widenings exist beside that: an address an operator put in this
  agent's scope, and an address inside a range a running Network Assessment names (the
  heartbeat's ``scoped_networks``, ARES-2634), which this agent accepts only in private IPv4 space
  and under ARES_NETWORKS when that is set;
* a **hostname** is resolved *here*, on the agent's resolver (that is the whole point: the
  name may only exist on the customer's internal DNS, and split-horizon DNS would give ares
  the wrong answer). The dial then goes to the address we checked, never back through the
  resolver, so a second lookup cannot swap the destination out from under the check.

Every address a name resolves to passes :mod:`agent.dial_guard` first, however the name was
approved: loopback, link-local, cloud metadata, unspecified, multicast and broadcast addresses
are dropped before anything else looks at the answer, and the connect itself re-checks the
literal it is given. ares approves a name, not the answer the name gives later, so without this
a name whose DNS moved after approval (a rebinding answer, or split-horizon) could point an
approved login host at this host's cloud metadata endpoint (ARES-2308).

Approval alone is not enough either: how a name was approved bounds where it may
point (see :class:`HostApproval` and :func:`globally_routable`). A name somebody
actually chose - an address in this agent's scope, or the named target of a running
hunt - may resolve into private space, since that is a deliberate statement about one
destination. A pattern (``*``, or a domain suffix) matches names nobody enumerated, so
it carries no such intent and the address it resolves to has to earn the dial by being
publicly routable. Otherwise an approved login domain becomes a route into a private
segment this agent never registered for.

Every OPEN_ERR reason starts with a machine code (``"refused: ..."``, see
:class:`TunnelDialError`), so ares can hand the harness a SOCKS reply that tells a closed port from
a filtered one. ares reads only what comes before the first colon and treats anything it does not
know as ``error``, so an older ares reading the full text and a newer one reading an older agent's
free text both keep working.

The frame format mirrors ``ares/infra/net/tunnel.py`` byte for byte; the two repos must
change it together.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import ssl
import struct
import time
from collections import Counter
from collections.abc import Iterable
from enum import Enum, StrEnum

import websockets

from agent import dial_guard
from agent.dial_guard import ConnectFailure, Forbidden, Refused, Unresolved, summarize_addresses
from agent.hostpins import HostPins

logger = logging.getLogger("ares.agent.tunnel")

_OPEN = 1
_OPEN_OK = 2
_OPEN_ERR = 3
_DATA = 4
_CLOSE = 5
_HEADER = struct.Struct(">BQ")
_RELAY_CHUNK = 65536
# The largest incoming WebSocket message this agent will assemble. ``max_size=None`` turned the
# library's 1 MiB cap off, and every message is assembled into one bytes object before this
# module's framing runs, so the remote peer chose the allocation. 4 MiB is about 64x the real
# maximum frame (a 9-byte header plus a _RELAY_CHUNK payload); anything over it closes the
# connection instead of being buffered, and the supervisor reconnects.
_MAX_WS_MESSAGE = 4 * 1024 * 1024
# How long ONE address may take to connect. A silently black-holed address consumes all of it
# (the kernel never hears a refusal), so this is also the cost of trying a dead first record.
_DIAL_TIMEOUT = 10.0
# The whole-OPEN connect budget, across every resolved address. Bounds the "try the next record"
# loop so a name with several dead addresses cannot spend ``_DIAL_TIMEOUT`` on each: the first gets
# the full per-address timeout, the rest share what is left. ares waits longer than
# ``_RESOLVE_TIMEOUT + _DIAL_BUDGET`` for the reply (``ares/infra/net/tunnel.py``), so the agent
# always answers before ares gives up, which is what turns a dial failure from a bare "timed out"
# into the real reason.
_DIAL_BUDGET = 12.0
# The longest OPEN_ERR reason the agent sends back. The reason is for an operator reading ares'
# logs, not a payload, so it is bounded; a resolver error or an address summary is well under this.
_MAX_ERR_REASON = 300
# How long one destination lookup may take on this agent's resolver.
#
# 5.0 was too tight and cost a customer hours. glibc walks the nameservers in
# ``/etc/resolv.conf`` IN ORDER at roughly five seconds each, so a name the FIRST server will not
# answer only resolves once the resolver falls through to the second: a 5s cap gives up in the
# middle of that first server's own timeout and never sees the answer that was coming. The host's
# shell waits it out and succeeds, which is exactly why "but I can curl it from the box" and "the
# agent says it cannot resolve" were both true at once.
#
# 15.0 clears a two-server fallback with margin. It is an upper bound, not a delay: a name that
# resolves normally still returns in milliseconds, and a name that is genuinely dead still fails
# fast with NXDOMAIN rather than burning the budget.
_RESOLVE_TIMEOUT = 15.0
# How long ares waits for our OPEN reply (``_OPEN_TIMEOUT_DEFAULT`` in ares/infra/net/tunnel.py).
# Our own worst case for one OPEN, ``_RESOLVE_TIMEOUT + _DIAL_BUDGET``, MUST stay under it, or a
# slow-but-answered dial lands after ares has given up and reads as its timeout rather than our
# reason. Named so ``test_open_budget_stays_under_ares_timeout`` pins it; the two repos move together.
_ARES_OPEN_TIMEOUT_S = 30.0
_RECONNECT_BACKOFF_MIN = 1.0
_RECONNECT_BACKOFF_MAX = 30.0
# how long the tunnel stays up after the last hunt that needs it ends. A hunt on a local model
# dials in bursts between model calls, and closing between them would cost a reconnect per call.
_TUNNEL_IDLE_GRACE_S = 120.0
# Startup rehearsal of the data plane (see probe). Bounded so a network that blackholes the
# upgrade costs one slow startup rather than hanging the agent before it comes online.
_PROBE_TIMEOUT = 15.0
_ROLLUP_INTERVAL = 60.0  # seconds between rollups of the repeats that were not logged in full
# Distinct hosts explained in full before the log falls back to counting. The page under test decides
# what the browser dials, so a page referencing a thousand third parties would otherwise still cost a
# thousand WARNING lines.
_HOSTS_REPORTED_MAX = 50


class TunnelDialError(StrEnum):
    """Why an OPEN failed, as the code that prefixes its OPEN_ERR reason (3.20.0, ARES-2634).

    Mirrors ``TunnelDialError`` in ares' ``ares/domain/network_assessment.py``. ares maps the code
    to the SOCKS5 reply the harness sees, which is how a connect scan through the tunnel tells a
    closed port (``refused``) from a filtered one (``timeout``). The dial outcomes share their
    values with :class:`agent.dial_guard.ConnectFailure`.
    """

    REFUSED = "refused"
    TIMEOUT = "timeout"
    NET_UNREACHABLE = "net_unreachable"
    HOST_UNREACHABLE = "host_unreachable"
    DENIED = "denied"  # this agent's own scope rule refused the destination
    DNS_FAILURE = "dns_failure"
    ERROR = "error"


# When several addresses were tried and each failed differently, the code reported is the one that
# says the most about the destination: an RST proves a host answered, an ICMP host-unreachable
# proves the network is there, net-unreachable proves a router answered, and silence proves
# nothing. A refusal by this agent's own guard is about the agent, not the path, so it only wins
# over an error.
_DIAL_ERROR_PRECEDENCE: tuple[TunnelDialError, ...] = (
    TunnelDialError.REFUSED,
    TunnelDialError.HOST_UNREACHABLE,
    TunnelDialError.NET_UNREACHABLE,
    TunnelDialError.TIMEOUT,
    TunnelDialError.DENIED,
    TunnelDialError.ERROR,
)


def most_informative(codes: Iterable[TunnelDialError]) -> TunnelDialError:
    """The code that says the most about a destination, from every address tried (see above)."""
    seen = set(codes)
    for code in _DIAL_ERROR_PRECEDENCE:
        if code in seen:
            return code
    return TunnelDialError.ERROR


def _dial_error(failure: ConnectFailure) -> TunnelDialError:
    return TunnelDialError(failure.value)


def _encode(opcode: int, stream_id: int, payload: bytes = b"") -> bytes:
    return _HEADER.pack(opcode, stream_id) + payload


def _decode(frame: bytes) -> tuple[int, int, bytes]:
    opcode, stream_id = _HEADER.unpack_from(frame)
    return opcode, stream_id, frame[_HEADER.size :]


def tunnel_url(base_url: str) -> str:
    """Derive the WebSocket tunnel URL from the control-plane base URL."""
    ws = base_url.rstrip("/")
    if ws.startswith("https://"):
        ws = "wss://" + ws[len("https://") :]
    elif ws.startswith("http://"):
        ws = "ws://" + ws[len("http://") :]
    return f"{ws}/api/v1/agent/tunnel"


async def probe(url: str, token: str, *, ssl_context: ssl.SSLContext | None) -> None:
    """Open the tunnel, prove the upgrade works, and close it again. Raises if it does not.

    The data plane is only opened while a hunt is running, so without this an operator does not
    find out that their network blocks the WebSocket upgrade until the first real assessment,
    which is the worst possible moment. ares authenticates the upgrade on the agent token alone
    and does not require a running hunt, so this is a true rehearsal of the real thing.

    It is a real tunnel while it lasts, so ares briefly lists this agent as reachable. That window
    is the length of one handshake and it opens before the serve loop starts, i.e. before this
    agent would ever have carried a hunt, so nothing can be routed into it and lost. Sending no
    frames keeps it unambiguous: ares sees a connect and a clean close, never a stream.
    """
    context = ssl_context if url.startswith("wss://") else None
    async with websockets.connect(
        url,
        additional_headers={"Authorization": f"Bearer {token}"},
        ssl=context,
        open_timeout=_PROBE_TIMEOUT,
        close_timeout=_PROBE_TIMEOUT,
    ):
        pass  # the upgrade completing is the whole result


def explain_probe_failure(exc: BaseException) -> str:
    """What to actually do about a failed probe, or "" when we have nothing specific to add.

    An HTTP status where a 101 belongs is the signature worth naming: it means something spoke
    HTTP back to us, so we reached a server and it declined to upgrade. On a network that
    inspects TLS that is usually the proxy rather than ares.
    """
    if isinstance(exc, websockets.exceptions.InvalidStatus):
        status = exc.response.status_code
        if status in (401, 403):
            # Genuinely ambiguous: ares answers 403 when it rejects the token (Starlette turns a
            # close-before-accept into one), and a proxy refusing an upgrade usually answers 403
            # too. Rather than guess, hand over the discriminator.
            return (
                " Either ares rejected the agent token on the upgrade, or something in the path "
                "refused it. The control-plane line above tells you which: if that succeeded, "
                "the same token is good, so the upgrade is being blocked or its Authorization "
                "header stripped, most likely by a proxy."
            )
        return (
            f" Something answered with HTTP {status} where a 101 upgrade belongs, so the "
            "WebSocket was refused rather than the connection blocked. A proxy that inspects "
            "TLS often needs WebSocket upgrades allowed explicitly for this host."
        )
    if isinstance(exc, TimeoutError):
        return (
            " The upgrade timed out. Traffic reached the network but nothing completed the "
            "handshake, which is what a proxy silently dropping WebSocket upgrades looks like."
        )
    return ""


def normalize_host(host: str) -> str:
    """Comparable form of a hostname: lowercase, no trailing root dot."""
    return host.strip().rstrip(".").lower()


def parse_llm_host(entry: str) -> tuple[str, int] | None:
    """Parse one pushed model endpoint (``host:port``), or None when malformed.

    ares pushes exactly one endpoint per local BYOM provider on a live hunt
    (ARES-2424). A malformed entry widens nothing: it is dropped here, and the
    registered-network rule remains the only way in.
    """
    host, sep, port_raw = entry.strip().rpartition(":")
    host = host.strip("[]")
    if not sep or not host:
        return None
    try:
        port = int(port_raw)
    except ValueError:
        return None
    if not (0 < port < 65536):
        return None
    return normalize_host(host), port


def is_ip_literal(value: str) -> bool:
    """Whether ``value`` is already an address, so nothing needs resolving."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# What ares pushes to mean "any hostname, for as long as this stays on the list". It is sent only
# while an interactive login is parked waiting for a human, and withdrawn the moment that window
# closes, because a federated sign-in visits hosts nobody can enumerate in advance: the operator's
# browser is handed to an identity provider, bounced through whatever asset CDNs the login page
# pulls from, and handed back. Enumerating those was a guessing game the customer always lost.
#
# It widens NAMES ONLY, and only as far as public address space. An IP literal is still bounded by
# the registered networks below; a name it approves is still resolved on this agent's own resolver,
# and the address that comes back must still be globally routable, because a pattern matching
# everything says nothing about which destination was intended. Loopback, link-local, private and
# other special-use space stay unreachable through it.
ANY_HOST = "*"


class HostApproval(Enum):
    """How ares approved a name, because how broadly it was approved bounds where it may point.

    An exact name is a destination somebody chose, so it is trusted the way an operator-scoped
    address is. A suffix or ``*`` matches names nobody enumerated in advance, proving nothing about
    intent, so :func:`globally_routable` has to vouch for the address instead. The wider the
    pattern, the narrower the address privilege.
    """

    NONE = "none"
    EXACT = "exact"
    SUFFIX = "suffix"
    WILDCARD = "wildcard"


# narrowest first. A host can match several entries at once - ares pushes ``*`` alongside the run's
# real target while an interactive login is parked - and the narrowest match is the one that
# describes what was actually intended, so it is the one that decides.
_APPROVAL_PRECEDENCE = (HostApproval.EXACT, HostApproval.SUFFIX, HostApproval.WILDCARD)


def _entry_matches(host: str, raw: str) -> HostApproval:
    """How one allowed-hosts entry matches ``host``.

    Three forms, in the order an operator would expect:

    * ``*`` - any hostname (see :data:`ANY_HOST`).
    * ``*.example.com`` / ``.example.com`` - that domain and anything under it. Exact-match-only
      was a silent hole: ares ships ``okta.com``, ``auth0.com``, ``pingone.com`` and friends as
      built-in identity providers, but every real tenant is ``acme.okta.com``, so none of them ever
      matched anything and the entries did nothing at all.
    * anything else - an exact hostname.

    A suffix entry never matches the bare label it is a suffix of by accident: ``.okta.com`` covers
    ``acme.okta.com`` and ``okta.com``, but never ``notokta.com``.
    """
    needle = normalize_host(host)
    entry = normalize_host(raw)
    if not needle or not entry:
        return HostApproval.NONE
    if entry == ANY_HOST:
        return HostApproval.WILDCARD
    if entry.startswith("*."):
        entry = entry[1:]  # "*.example.com" -> ".example.com"
    if entry.startswith("."):
        domain = entry.lstrip(".")
        if domain and (needle == domain or needle.endswith(f".{domain}")):
            return HostApproval.SUFFIX
        return HostApproval.NONE
    return HostApproval.EXACT if needle == entry else HostApproval.NONE


def host_approval(host: str, allowed_hosts: Iterable[str]) -> HostApproval:
    """How ares approved ``host`` for a running assessment, or :attr:`HostApproval.NONE`.

    Every entry is considered, not just the first that matches, because the answer has to be the
    narrowest way this host was approved. ``{"*", "intranet.acme.local"}`` is a real and common
    set - the wildcard for the login detour, the exact name for the target - and grading that host
    as a wildcard match would refuse the very destination the hunt is for.
    """
    matched = {_entry_matches(host, raw) for raw in allowed_hosts}
    for kind in _APPROVAL_PRECEDENCE:
        if kind in matched:
            return kind
    return HostApproval.NONE


def globally_routable(address: str) -> bool:
    """Whether a *pattern*-approved name is allowed to resolve here: the public internet only.

    Fails closed on anything that will not parse. ``is_global`` is the right primitive because it
    carries the special-use registries - False for loopback, link-local (169.254/16, so cloud
    metadata), RFC 1918, CGNAT, the unspecified address and the reserved test/benchmark ranges -
    unlike ``is_private``, which :func:`agent.reachability.is_private_v4` documents as unreliable.

    Multicast is excluded explicitly because ``is_global`` is **True** for it in both families
    (``224.0.0.1``, ``ff02::1``). A tunnel has no business dialling a group address, and
    ``is_global`` alone would have left that open.
    """
    # canonical_address reduces an IPv4-mapped answer to the IPv4 address it is, because
    # ``::ffff:169.254.169.254`` judged as IPv6 looks globally routable.
    parsed = dial_guard.canonical_address(address)
    if parsed is None:
        return False
    return parsed.is_global and not parsed.is_multicast


class RefusalLog:
    """Collapses repeated refusals into one full line per host plus a periodic rollup.

    A browser driven through the tunnel re-dials its vendor's telemetry and the target page's
    third-party assets on every page load, so one assessment refuses the same handful of hosts
    hundreds of times. Logged once per dial, that buries the refusal an operator actually needs to
    see (a dial at something they did not expect). So a host is reported in full the first time it is
    refused, up to ``_HOSTS_REPORTED_MAX`` distinct hosts, and everything after that is counted into
    a rollup instead.
    """

    def __init__(self) -> None:
        self._reported: set[str] = set()
        self._suppressed: Counter[str] = Counter()
        self._last_rollup = time.monotonic()

    def record(self, host: str, reason: str) -> None:
        unseen = host not in self._reported
        if unseen and len(self._reported) < _HOSTS_REPORTED_MAX:
            self._reported.add(host)
            logger.warning("refused tunnel target: %s", reason)
        else:
            self._suppressed[host] += 1
        if time.monotonic() - self._last_rollup >= _ROLLUP_INTERVAL:
            self.flush()

    def flush(self) -> None:
        """Report the repeats counted since the last rollup, then reset the clock.

        Called on the interval and again at close, so the final batch is never lost. ``_reported``
        deliberately survives a flush: a host already explained in full should not be explained
        again on the next one.
        """
        self._last_rollup = time.monotonic()
        if not self._suppressed:
            return
        logger.info(
            "refused %d further tunnel dial(s) to %d host(s): %s",
            sum(self._suppressed.values()),
            len(self._suppressed),
            ", ".join(f"{host} x{n}" for host, n in self._suppressed.most_common()),
        )
        self._suppressed.clear()


class TunnelClient:
    """One connected WebSocket. Lives for as long as the connection; reconnect is the
    manager's job.

    ``allowed_hosts`` is shared with the :class:`TunnelManager` and mutated in place as the
    heartbeat pushes a new set, so a hunt starting or ending never costs a reconnect.
    """

    def __init__(
        self,
        url: str,
        token: str,
        allowed_networks: list[str],
        allowed_hosts: set[str],
        *,
        scoped_hosts: set[str] | None = None,
        llm_hosts: set[tuple[str, int]] | None = None,
        scoped_networks: list[ipaddress.IPv4Network] | None = None,
        ssl_context: ssl.SSLContext | None,
        pins: HostPins | None = None,
        networks_are_ceiling: bool = False,
    ) -> None:
        self._url = url
        self._token = token
        self._ssl_context = ssl_context
        self._allowed = [ipaddress.ip_network(n, strict=False) for n in allowed_networks]
        # Whether ``allowed_networks`` came from ARES_NETWORKS. When it did it is a ceiling, the
        # same one scan tasks are held to, and nothing ares pushes reaches past it. Without this
        # the tunnel was the one way round an operator's pin.
        self._networks_are_ceiling = networks_are_ceiling
        self._allowed_hosts = allowed_hosts
        # Shared with the manager and mutated in place, exactly like ``allowed_hosts``: an address
        # added in the dashboard reaches a live tunnel on the next beat, without a reconnect.
        self._scoped_hosts = scoped_hosts if scoped_hosts is not None else set()
        # exact local-model endpoints (host, port) ares pushed for live hunts, shared and
        # mutated in place like the sets above (ARES-2424).
        self._llm_hosts = llm_hosts if llm_hosts is not None else set()
        # the ranges of the Network Assessments running through this agent (ARES-2634), already
        # held to dial_guard.segment_refusal by the manager. Shared and replaced in place like the
        # sets above, so a run starting or ending reaches a live tunnel on the next beat.
        self._scoped_networks = scoped_networks if scoped_networks is not None else []
        self._pins = pins if pins is not None else HostPins()
        self._writers: dict[int, asyncio.StreamWriter] = {}
        # One in-flight OPEN per stream id, so a slow dial no longer blocks the frames behind it:
        # each OPEN runs in its own task and a CLOSE arriving first cancels it (see ``_handle``).
        self._opening: dict[int, asyncio.Task[None]] = {}
        self._ws: websockets.ClientConnection | None = None
        self._refusals = RefusalLog()

    def _in_allowed_networks(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False  # fail closed: an address we cannot parse is never "inside"
        return any(ip in net for net in self._allowed)

    def _in_scoped_networks(self, address: str) -> bool:
        """Whether an IP literal lies in a range a running Network Assessment names.

        Literals only, by construction: a name never reaches this, so a scoped range widens which
        ADDRESSES may be dialled and never which names may resolve there.
        """
        parsed = dial_guard.canonical_address(address)
        if not isinstance(parsed, ipaddress.IPv4Address):
            return False
        return any(parsed in net for net in self._scoped_networks)

    def _in_operator_scope(self, host: str) -> bool:
        """Whether an operator put this exact destination in the agent's scope in the dashboard.

        EXACT match only, deliberately, and that is the difference between this and
        :func:`host_approved` beside it. That one implements a per-run widening that understands
        wildcards and domain suffixes, because an interactive login visits hosts nobody can list in
        advance. This is a standing statement about one address a person typed, so it grants that
        address and nothing adjacent to it: no suffix, no wildcard, no "and anything under it".
        """
        return normalize_host(host) in self._scoped_hosts

    def _outside_operator_ceiling(self, addresses: list[str]) -> list[str]:
        """The addresses ARES_NETWORKS forbids, or an empty list when it does not forbid any.

        Always empty when no ARES_NETWORKS was set: the networks are then the agent's own
        detection, which moves on its own and was never a decision.

        The ceiling is a statement about which INTERNAL segments this agent may reach, not a block
        on the public internet. An approval route may legitimately admit a globally routable host
        that is nowhere near the pinned networks, an interactive-login endpoint (Okta, Entra, a CDN)
        being the case the exact-name rule was written for (ARES-2308). So a globally routable
        address is never "outside the ceiling": only non-public addresses the pin does not cover are
        refused, which is exactly "keep the agent off other internal segments".
        """
        if not self._networks_are_ceiling:
            return []
        return [
            value
            for value in addresses
            if not globally_routable(value) and not self._in_allowed_networks(value)
        ]

    def _unevidenced(self, addresses: list[str]) -> list[str]:
        """Addresses this agent needs its own evidence for and does not have any.

        ULA and CGNAT, where the cloud providers park the metadata endpoints
        :mod:`agent.dial_guard` may not know about yet. See ``needs_local_evidence``.
        """
        return [
            value
            for value in addresses
            if dial_guard.needs_local_evidence(value) and not self._in_allowed_networks(value)
        ]

    def _locally_refused(
        self, host: str, addresses: list[str], *, assessed_range: bool = False
    ) -> None:
        """Raise :class:`Refused` when this agent's own configuration forbids these addresses.

        Runs on every approval route, before any of them can admit an address: both rules are
        statements by this box, and nothing ares pushes outranks either.

        ``assessed_range`` is set for an IP literal inside a running Network Assessment's range,
        and it waives the evidence rule alone. Those ranges were already held to private IPv4 and
        ARES_NETWORKS when the heartbeat delivered them, the same rule the survey's reach test
        dials them under, and the known CGNAT metadata endpoint stays refused by the dial guard.
        The ceiling below still applies.
        """
        if outside := self._outside_operator_ceiling(addresses):
            raise Refused(
                f"{host} resolves to {summarize_addresses(outside)}, outside the networks this "
                f"agent is pinned to ({', '.join(str(net) for net in self._allowed)}); "
                "ARES_NETWORKS is a ceiling, so nothing pushed from ares reaches past it"
            )
        if assessed_range:
            return
        if unevidenced := self._unevidenced(addresses):
            raise Refused(
                f"{host} resolves to {summarize_addresses(unevidenced)}, which is unique-local or "
                "carrier-grade NAT space this agent has no evidence it can reach; that space "
                "holds the cloud metadata endpoints, so being named in a pushed scope or by a "
                "running assessment is not on its own enough to dial it"
            )

    def _loopback_permitted(self, host: str) -> bool:
        """Whether ``host`` may be dialled although the dial guard calls it loopback.

        Only as an IP literal inside this agent's own registered networks.
        ``ARES_SCAN_SCOPE=host-all`` puts 127.0.0.1/32 there so a host-networked agent can assess
        services bound to the host's localhost, and an explicit ``ARES_NETWORKS`` is the operator's
        word too: both are settings on this box rather than anything ares pushed, and a literal has
        no DNS answer to rebind. Reachability discovery never adds loopback, so nothing else can.

        A NAME never reaches loopback however it resolves, and neither does an address that is only
        in the scope ares pushed.
        """
        return is_ip_literal(host) and self._in_allowed_networks(host)

    def _is_llm_destination(self, host: str, port: int) -> bool:
        return (normalize_host(host), port) in self._llm_hosts

    async def _llm_addresses(self, host: str, port: int) -> list[str]:
        """Re-vet one pushed model endpoint at dial time (ARES-2424).

        The push names one host on one port for one hunt; this agent still
        decides whether that endpoint may be dialled. The dial guard runs
        first (no loopback, link-local, metadata, multicast, however pushed),
        then every surviving address must sit inside this agent's own
        registered networks: a model outside them was never this agent's to
        reach, and the push alone does not widen that. Nothing beyond the
        exact pushed host and port is authorized by this path.
        """
        if is_ip_literal(host):
            forbidden = dial_guard.forbidden_class(host)
            if forbidden is Forbidden.LOOPBACK and self._loopback_permitted(host):
                forbidden = None
            if forbidden is not None:
                raise Refused(dial_guard.literal_refusal(host, forbidden))
            if not self._in_allowed_networks(host):
                raise Refused(
                    f"model endpoint {host} is outside this agent's registered networks"
                )
            return [str(dial_guard.canonical_address(host))]
        vetted = dial_guard.vet(host, await self._resolve(host, port))
        outside = [a for a in vetted.addresses if not self._in_allowed_networks(a)]
        if outside:
            raise Refused(
                f"model endpoint {host} resolves to {summarize_addresses(outside)}, outside "
                "this agent's registered networks; refusing the pushed model host"
            )
        if vetted.dropped:
            self._refusals.record(host, vetted.drop_note(host))
        return list(vetted.addresses)

    async def _approved_addresses(self, host: str, port: int) -> list[str]:
        """Every address that may be dialled for ``host``, in resolution order, or raise
        :class:`Refused`.

        The dial guard (:mod:`agent.dial_guard`) goes first and holds whatever comes after it: no
        destination reaches loopback, link-local, cloud metadata, unspecified, multicast or
        broadcast space, however it was approved. The one exception is loopback as an IP literal
        inside the registered networks (see :meth:`_loopback_permitted`).

        An IP literal must be inside the registered networks, or be one an operator put in this
        agent's scope by hand. That second clause exists because the two halves are decided in
        different places: the agent bounds an address by the networks IT detected, while the scope
        is what ares was told, and an operator can legitimately add an address the agent's own
        detection never reached. Without it a scan finds such a host and the tunnel then refuses to
        dial it, which reads as a machine that exists and cannot be assessed. It widens by exact
        address only (see :meth:`_in_operator_scope`), so it can never open a network.

        A third clause admits a literal inside a range a running Network Assessment names
        (:meth:`_in_scoped_networks`). That one does open a network, which is why the manager only
        keeps a range :func:`agent.dial_guard.segment_refusal` accepts: private IPv4, inside
        ARES_NETWORKS when that is set. It replaces itself on every beat and empties when no
        assessment is running, so it lasts exactly as long as the runs that named it.

        A hostname is resolved here, ONCE, and the guard drops every address it forbids before the
        authority for dialling the name is weighed against what is left. Strongest first:

        * every address inside the registered networks - allowed, as it always has been;
        * an exact host an operator put in this agent's scope - allowed wherever the guard lets it
          resolve, private space included, because that is a person naming one destination on
          purpose;
        * an exact name ares pushed for a running hunt - likewise: the assessment names its target,
          and that target is routinely an internal name that split-horizon DNS answers with a
          private address;
        * a pattern ares pushed - ``*`` or a domain suffix - allowed only if every address it
          resolved to is globally routable. A pattern matches names nobody enumerated, so it is no
          evidence that a particular destination was intended, and it must not become a route into
          a private segment this agent never registered for.

        The guard runs before the exact-name rule on purpose. ares approves a NAME, not the answer
        that name will give at dial time, so an exact approval says nothing about where the name
        points by the time it is dialled: a login host whose DNS was moved after approval would
        otherwise be dialled at 169.254.169.254 on the strength of having been named (ARES-2308).

        Every remaining address has to pass the pattern rule, not only the one that gets dialled:
        whoever controls the DNS answer controls its order, so approving a mixed reply and then
        taking the first record would be the same as not checking. The guard can filter a mixed
        answer instead of refusing it only because nothing it drops is ever dialled.

        A pushed local-model endpoint short-circuits ALL of the above, before the first line of
        it: :meth:`_llm_addresses` answers instead, and it is strictly tighter (no operator-scope
        widening, registered networks only). See :meth:`_is_llm_destination`.

        Returning concrete addresses (not the name) is what keeps the check and the connect on the
        same destination. ALL of them are returned, in the resolver's order, so ``_open`` can try
        the next when the first is dead: a name whose first A record is black-holed, or whose AAAA
        record leads a v4-only agent nowhere, used to cost the whole dial on that one address and
        then fail, while the record that would have answered sat untried right behind it.
        """
        if self._is_llm_destination(host, port):
            return await self._llm_addresses(host, port)
        if is_ip_literal(host):
            forbidden = dial_guard.forbidden_class(host)
            if forbidden is Forbidden.LOOPBACK and self._loopback_permitted(host):
                forbidden = None
            if forbidden is not None:
                raise Refused(dial_guard.literal_refusal(host, forbidden))
            assessed_range = self._in_scoped_networks(host)
            if (
                not self._in_allowed_networks(host)
                and not self._in_operator_scope(host)
                and not assessed_range
            ):
                raise Refused(
                    f"{host} is outside this agent's registered networks, is not in its scope, "
                    "and is not in a range a running network assessment names"
                )
            canonical = str(dial_guard.canonical_address(host))
            self._locally_refused(host, [canonical], assessed_range=assessed_range)
            return [canonical]
        vetted = dial_guard.vet(host, await self._resolve(host, port))
        addresses = self._authorize_resolved(host, list(vetted.addresses))
        if vetted.dropped:
            # reported only once the name is otherwise allowed, so a refusal that follows is never
            # swallowed by the collapsing log as a repeat of this host.
            self._refusals.record(host, vetted.drop_note(host))
        return addresses

    def _authorize_resolved(self, host: str, addresses: list[str]) -> list[str]:
        """``addresses`` if the way ``host`` was approved covers all of them, else :class:`Refused`.

        Takes what the dial guard left, never a raw answer (see :meth:`_approved_addresses`).
        """
        if all(self._in_allowed_networks(value) for value in addresses):
            return addresses
        # Everything below widens past the registered networks, so the local limits come first.
        self._locally_refused(host, addresses)
        approval = host_approval(host, self._allowed_hosts)
        # a destination somebody named on purpose: an operator's standing scope entry, or the exact
        # target of this run. either may legitimately be an internal host on a private address.
        if self._in_operator_scope(host) or approval is HostApproval.EXACT:
            return addresses
        if approval is HostApproval.NONE:
            raise Refused(
                f"{host} resolves outside this agent's registered networks "
                f"({summarize_addresses(addresses)}), is not in this agent's scope, and is not an "
                "approved target of a running assessment"
            )
        unroutable = [value for value in addresses if not globally_routable(value)]
        if unroutable:
            raise Refused(
                f"{host} is approved for this assessment by {approval.value} match only, and "
                f"resolves to {summarize_addresses(unroutable)}, which is not public address "
                "space; a pattern that matches names nobody listed cannot reach loopback, "
                "link-local, private or reserved destinations. Add the exact host to this "
                "agent's scope if it is genuinely a target."
            )
        return addresses

    async def _resolve(self, host: str, port: int) -> list[str]:
        """Addresses for ``host`` from one resolution: a static pin if one exists, else this agent's
        resolver (see :func:`agent.dial_guard.lookup`). Raw, so the caller must vet them.

        Reads ``_RESOLVE_TIMEOUT`` at call time, so the cross-repo budget stays defined here, beside
        the ares timeout it has to stay under.
        """
        return await dial_guard.lookup(host, port, timeout=_RESOLVE_TIMEOUT, pins=self._pins)

    async def run(self) -> None:
        # The same context the control plane verifies with (agent.tlsconf), so the two halves of
        # the agent can never disagree about which CAs are trusted. A plain ws:// URL has no TLS
        # to configure.
        ssl_context = self._ssl_context if self._url.startswith("wss://") else None
        async with websockets.connect(
            self._url,
            additional_headers={"Authorization": f"Bearer {self._token}"},
            ssl=ssl_context,
            max_size=_MAX_WS_MESSAGE,
        ) as ws:
            self._ws = ws
            logger.info("tunnel connected")
            try:
                async for message in ws:
                    if not isinstance(message, bytes):
                        continue
                    try:
                        await self._handle(message)
                    except Exception as exc:  # noqa: BLE001 - one bad frame must not drop the tunnel
                        logger.warning("error handling tunnel frame: %s", exc)
            finally:
                self._refusals.flush()  # so the last batch of repeats is never lost
                for opening in list(self._opening.values()):
                    opening.cancel()
                self._opening.clear()
                for writer in self._writers.values():
                    writer.close()
                self._writers.clear()

    async def _handle(self, frame: bytes) -> None:
        opcode, stream_id, payload = _decode(frame)
        if opcode == _OPEN:
            # In its OWN task, so one slow dial (up to _RESOLVE_TIMEOUT + _DIAL_BUDGET) no longer
            # holds up every DATA, CLOSE and other OPEN queued behind it on the single read loop.
            task = asyncio.create_task(self._open(stream_id, payload))
            self._opening[stream_id] = task
            task.add_done_callback(lambda _t, sid=stream_id: self._opening.pop(sid, None))
        elif opcode == _DATA:
            writer = self._writers.get(stream_id)
            if writer is not None:
                writer.write(payload)
                await writer.drain()
        elif opcode == _CLOSE:
            # A CLOSE for a stream still opening means ares gave up first: cancel the dial so the
            # task does not later send an OPEN_OK/OPEN_ERR for a stream ares has abandoned.
            opening = self._opening.pop(stream_id, None)
            if opening is not None:
                opening.cancel()
            writer = self._writers.pop(stream_id, None)
            if writer is not None:
                writer.close()

    async def _open(self, stream_id: int, payload: bytes) -> None:
        """Dial one OPEN and ALWAYS answer: OPEN_OK on success, else OPEN_ERR with the reason.

        Every exit sends exactly one reply, the unexpected-exception case included, because a
        silently dropped OPEN is what left ares waiting out its whole budget and then reporting a
        bare "timed out" for what was really a refusal, a dead address or a resolver failure. The
        reason rides the OPEN_ERR payload so ares can log WHY (``ares/infra/net/tunnel.py`` decodes
        it); an older ares ignores the extra bytes, so this stays wire-compatible.

        The reason opens with a :class:`TunnelDialError` code: a name that did not resolve is
        ``dns_failure``, a destination this agent's own rules refuse is ``denied``, and a dial that
        failed carries what the socket said (see :meth:`_dial_and_relay`).
        """
        try:
            target = json.loads(payload)
            host, port = str(target["host"]), int(target["port"])
        except (ValueError, KeyError, TypeError) as exc:
            logger.warning("ignoring malformed OPEN frame: %s", exc)
            await self._fail_open(
                stream_id, f"malformed OPEN frame: {exc}", code=TunnelDialError.ERROR
            )
            return
        try:
            addresses = await self._approved_addresses(host, port)
        except Unresolved as exc:
            self._refusals.record(host, str(exc))
            await self._fail_open(stream_id, str(exc), code=TunnelDialError.DNS_FAILURE)
            return
        except Refused as exc:
            self._refusals.record(host, str(exc))
            await self._fail_open(stream_id, str(exc), code=TunnelDialError.DENIED)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - resolution must never escape without a reply
            logger.warning("tunnel could not resolve %s: %s", host, exc)
            await self._fail_open(
                stream_id,
                f"{host} could not be resolved on this agent: {exc}",
                code=TunnelDialError.ERROR,
            )
            return
        await self._dial_and_relay(
            stream_id=stream_id,
            host=host,
            port=port,
            addresses=addresses,
            loopback_ok=self._loopback_permitted(host),
        )

    async def _dial_and_relay(
        self,
        stream_id: int,
        host: str,
        port: int,
        addresses: list[str],
        *,
        loopback_ok: bool = False,
    ) -> None:
        """Connect to the first address that answers within the shared budget, else OPEN_ERR.

        Every connect goes through :func:`agent.dial_guard.open_vetted`, which takes an IP literal
        only and re-checks it, so the address dialled is always one the guard has judged.

        Each failed address contributes the code its failure says (refused, timeout, net or host
        unreachable), and the OPEN_ERR carries the most informative of them
        (:func:`most_informative`).
        """
        deadline = time.monotonic() + _DIAL_BUDGET
        failures: list[str] = []
        codes: list[TunnelDialError] = []
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failures.append(f"{address}: out of connect budget")
                codes.append(TunnelDialError.TIMEOUT)
                break
            try:
                reader, writer = await dial_guard.open_vetted(
                    address,
                    port,
                    timeout=min(_DIAL_TIMEOUT, remaining),
                    loopback_ok=loopback_ok,
                )
            except asyncio.CancelledError:
                raise
            except Refused as exc:
                # unreachable through _approved_addresses, which already vetted every address; kept
                # so a future caller that skips it is refused at the socket rather than dialled.
                logger.warning("tunnel refused to dial %s:%d for %s: %s", address, port, host, exc)
                failures.append(f"{address}: {exc}")
                codes.append(TunnelDialError.DENIED)
                continue
            except (OSError, asyncio.TimeoutError) as exc:
                reason = str(exc) or type(exc).__name__
                logger.info("tunnel dial to %s:%d failed: %s", address, port, reason)
                failures.append(f"{address}: {reason}")
                codes.append(_dial_error(dial_guard.connect_failure(exc)))
                continue
            if address != host:
                logger.info("tunnel dialed %s:%d for %s", address, port, host)
            self._writers[stream_id] = writer
            await self._send(_encode(_OPEN_OK, stream_id))
            asyncio.create_task(self._relay_to_ares(stream_id, reader))
            return
        summary = "; ".join(failures) or "no address resolved"
        code = most_informative(codes) if codes else TunnelDialError.DNS_FAILURE
        await self._fail_open(
            stream_id, f"could not connect to {host}:{port} ({summary})", code=code
        )

    async def _fail_open(self, stream_id: int, reason: str, *, code: TunnelDialError) -> None:
        """Send one OPEN_ERR carrying ``"<code>: <reason>"`` (bounded, UTF-8) back to ares.

        The code leads so the bound can never cut it off: a long reason loses its tail instead.
        """
        payload = f"{code.value}: {reason}"[:_MAX_ERR_REASON].encode("utf-8", "replace")
        await self._send(_encode(_OPEN_ERR, stream_id, payload))

    async def _relay_to_ares(self, stream_id: int, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                data = await reader.read(_RELAY_CHUNK)
                if not data:
                    break
                await self._send(_encode(_DATA, stream_id, data))
        except OSError:
            pass
        finally:
            self._writers.pop(stream_id, None)
            await self._send(_encode(_CLOSE, stream_id))

    async def _send(self, frame: bytes) -> None:
        if self._ws is not None:
            try:
                await self._ws.send(frame)
            except websockets.ConnectionClosed:
                pass


class TunnelManager:
    """Opens the tunnel while a hunt needs it and tears it down when it does not.

    Driven by the heartbeat: ``sync(tunnel_required, allowed_hosts)`` each beat. While required,
    a supervisor keeps a ``TunnelClient`` connected, reconnecting with backoff if the socket
    drops; when no longer required, it is cancelled. The pushed host set is updated in place, so
    the live client sees the current one without reconnecting.
    """

    def __init__(
        self,
        url: str,
        token: str,
        allowed_networks: list[str],
        *,
        ssl_context: ssl.SSLContext | None,
        pins: HostPins | None = None,
        idle_seconds: float = _TUNNEL_IDLE_GRACE_S,
        networks_are_ceiling: bool = False,
    ) -> None:
        self._url = url
        self._token = token
        self._allowed_networks = allowed_networks
        # Passed to every client this manager builds: see TunnelClient.
        self._networks_are_ceiling = networks_are_ceiling
        self._idle_seconds = idle_seconds
        self._stop_task: asyncio.Task[None] | None = None
        self._llm_hosts: set[tuple[str, int]] = set()
        self._allowed_hosts: set[str] = set()
        # The addresses an operator put in this agent's scope in the dashboard. Held apart from
        # _allowed_hosts because they authorize differently: this set is matched exactly and holds
        # across runs, that one understands wildcards and lasts as long as a hunt does.
        self._scoped_hosts: set[str] = set()
        # the ranges of running Network Assessments (ARES-2634), and the ones this agent refused
        # from the last beat with why, kept so each change is logged once rather than every beat.
        self._scoped_networks: list[ipaddress.IPv4Network] = []
        self._refused_scoped_networks: dict[str, str] = {}
        self._ssl_context = ssl_context
        self._pins = pins if pins is not None else HostPins()
        self._task: asyncio.Task[None] | None = None

    def set_networks(self, networks: list[str]) -> None:
        """Replace the networks an IP literal is bounded by, as reachability discovery learns more.

        Takes effect on the next tunnel connection rather than on a live one: a connected client
        parsed the list when it was built. That is a window of one reconnect against a re-detection
        cadence measured in hours, and the alternative (re-parsing every CIDR on every dial) buys
        nothing an operator would notice.
        """
        if self._networks_are_ceiling:
            # _redetect_loop does not run when ARES_NETWORKS is set; refusing here as well means
            # no later caller can quietly widen the ceiling. Nothing SHOULD call this while pinned,
            # so a call that would actually change the list is a bug upstream, not a quiet no-op.
            if networks != self._allowed_networks:
                logger.warning(
                    "ignoring an attempt to change the tunnel's pinned networks from %s to %s; "
                    "ARES_NETWORKS is a ceiling and nothing widens it",
                    ", ".join(self._allowed_networks) or "none",
                    ", ".join(networks) or "none",
                )
            return
        if networks == self._allowed_networks:
            return
        logger.info("tunnel allowed networks: %s", ", ".join(networks) or "none")
        self._allowed_networks = list(networks)

    def sync(
        self,
        required: bool,
        *,
        allowed_hosts: Iterable[str] = (),
        scoped_hosts: Iterable[str] = (),
        llm_hosts: Iterable[str] = (),
        scoped_networks: Iterable[str] = (),
    ) -> None:
        self._sync_scoped_networks(scoped_networks)
        scoped = {normalize_host(h) for h in scoped_hosts if h and h.strip()}
        if scoped != self._scoped_hosts:
            logger.info("tunnel scoped hosts: %s", ", ".join(sorted(scoped)) or "none")
        self._scoped_hosts.clear()
        self._scoped_hosts.update(scoped)
        pushed = {normalize_host(h) for h in allowed_hosts if h and h.strip()}
        if pushed != self._allowed_hosts:
            # name the wildcard for what it means. "tunnel hostname destinations: *" reads like a
            # formatting bug in a log an operator may be asked to send us.
            shown = (
                "any host (interactive login in progress)"
                if ANY_HOST in pushed
                else ", ".join(sorted(pushed)) or "none"
            )
            logger.info("tunnel hostname destinations: %s", shown)
        self._allowed_hosts.clear()
        self._allowed_hosts.update(pushed)
        llm = {parsed for raw in llm_hosts if (parsed := parse_llm_host(raw)) is not None}
        if llm != self._llm_hosts:
            logger.info(
                "tunnel model endpoints: %s",
                ", ".join(sorted(f"{h}:{p}" for h, p in llm)) or "none",
            )
        self._llm_hosts.clear()
        self._llm_hosts.update(llm)
        running = self._task is not None and not self._task.done()
        if required:
            self._cancel_idle_stop()
            if not running:
                logger.info("internal hunt active; opening data-plane tunnel")
                self._task = asyncio.create_task(self._supervise())
        elif running:
            self._schedule_idle_stop()

    def _ceiling(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None:
        """ARES_NETWORKS as dial_guard.segment_refusal wants it: None when the networks are this
        agent's own detection, and the parsed pin otherwise (empty when none of it parses)."""
        if not self._networks_are_ceiling:
            return None
        parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for value in self._allowed_networks:
            try:
                parsed.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue
        return parsed

    def _sync_scoped_networks(self, values: Iterable[str]) -> None:
        """Replace the assessed ranges with the ones this beat named, keeping only what this agent
        accepts (:func:`agent.dial_guard.segment_refusal`).

        Replaced, never accumulated: a beat that names nothing (no Network Assessment running, or a
        control plane too old to send the field) empties the set, so a range is dialable for as
        long as a run names it and not a beat longer. Anything that does not parse is dropped, so a
        bad field can only narrow what the tunnel dials.
        """
        ceiling = self._ceiling()
        kept: list[ipaddress.IPv4Network] = []
        refused: dict[str, str] = {}
        for raw in values:
            text = raw.strip() if isinstance(raw, str) else ""
            if not text:
                continue
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                refused[text] = "not a CIDR"
                continue
            reason = dial_guard.segment_refusal(network, ceiling=ceiling)
            if reason is not None:
                refused[text] = reason
            elif isinstance(network, ipaddress.IPv4Network) and network not in kept:
                kept.append(network)
        if kept != self._scoped_networks:
            logger.info(
                "tunnel network assessment ranges: %s",
                ", ".join(str(net) for net in kept) or "none",
            )
        if refused and refused != self._refused_scoped_networks:
            logger.warning(
                "not dialling network assessment range(s) this agent refuses: %s",
                "; ".join(f"{value} ({why})" for value, why in refused.items()),
            )
        self._refused_scoped_networks = refused
        self._scoped_networks[:] = kept

    def _schedule_idle_stop(self) -> None:
        """Close the tunnel after the idle grace, unless a hunt needs it again first (ARES-2424)."""
        if self._stop_task is not None and not self._stop_task.done():
            return
        logger.info(
            "no hunt active; closing data-plane tunnel in %.0fs unless needed again",
            self._idle_seconds,
        )
        try:
            self._stop_task = asyncio.create_task(self._stop_after_idle())
        except RuntimeError:  # no running loop to wait on, so close now as before the grace
            self.stop()

    def _cancel_idle_stop(self) -> None:
        if self._stop_task is not None and not self._stop_task.done():
            self._stop_task.cancel()
        self._stop_task = None

    async def _stop_after_idle(self) -> None:
        await asyncio.sleep(self._idle_seconds)
        # drop the handle before stop(), which cancels whatever _stop_task holds: otherwise
        # this very task cancels itself on the way out and reads as cancelled, not finished.
        self._stop_task = None
        self.stop()

    def stop(self) -> None:
        self._cancel_idle_stop()
        if self._task is not None:
            self._task.cancel()
            self._task = None

    async def _supervise(self) -> None:
        backoff = _RECONNECT_BACKOFF_MIN
        while True:
            try:
                await TunnelClient(
                    self._url,
                    self._token,
                    self._allowed_networks,
                    self._allowed_hosts,
                    networks_are_ceiling=self._networks_are_ceiling,
                    scoped_hosts=self._scoped_hosts,
                    llm_hosts=self._llm_hosts,
                    scoped_networks=self._scoped_networks,
                    ssl_context=self._ssl_context,
                    pins=self._pins,
                ).run()
                backoff = _RECONNECT_BACKOFF_MIN  # clean close; the next reconnect starts fresh
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - reconnect on any transport error
                logger.warning("tunnel disconnected: %s; reconnecting in %.0fs", exc, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, _RECONNECT_BACKOFF_MAX)
