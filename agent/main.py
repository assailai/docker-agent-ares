"""Ares Docker Agent: headless, zero-touch control-plane client.

One command runs it: ``docker run -e ARES_TOKEN=... assailai/ares-agent``. The agent
auto-detects its internal LAN(s), registers over HTTPS, then heartbeats and polls for scan
tasks. When an internal hunt is running it opens an outbound data-plane tunnel so ares can
reach the discovered internal hosts. There is no web UI and no interactive setup; logs
narrate each step so an operator can self-diagnose.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import resource
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from agent import (
    control_plane,
    netdetect,
    network_probe,
    network_survey,
    reach_schedule,
    reachability,
    scan,
    tlsconf,
)
from agent.config import settings
from agent.control_plane import TaskType
from agent.health.system_metrics import read_cpu_percent, read_memory_percent
from agent.hostpins import HostPins
from agent.identify import IdentityProbe
from agent.kubeinfo import KubeApi, KubeConfigError, KubernetesEvidence, safe_collect
from agent.progress import ProgressReporter
from agent.state import AgentState, fingerprint, load_state, save_state
from agent.tunnel import (
    TunnelManager,
    explain_probe_failure,
    tunnel_url,
)
from agent.tunnel import probe as tunnel_probe  # aliased: bare "probe" says too little here

logger = logging.getLogger("ares.agent")


_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class _AuthInvalidated(Exception):
    """The control plane rejected our agent token past the retry threshold.

    Raised out of the heartbeat loop so :func:`run` can drop the stale identity and
    re-enroll with ARES_TOKEN, rather than 401-looping forever on dead credentials.
    """

# scan concurrency resolved at startup against the file-descriptor budget (see
# _resolve_scan_limits); per-connect timeouts + range breadth come from settings.
_scan_limits = {"concurrency": 512, "reach_concurrency": 512}
# The pin table built at startup, shared with the identity phase so a discovered address can be
# named from the host's own /etc/hosts. Module-level for the same reason as _scan_limits: a scan
# task is driven by the poll loop and does not carry run()'s locals.
_host_pins: HostPins | None = None
# file-descriptor target so high scan concurrency has enough sockets (headroom left for the
# control-plane client and the data-plane tunnel).
_FD_TARGET = 65536
_FD_RESERVE = 256
# floor so a tiny fd budget still leaves the scanner usable.
_MIN_CONCURRENCY = 64
_REGISTER_RETRY_SECONDS = 10
# Consecutive 401s on the heartbeat before we attempt to re-enroll. A single 401 can be a
# momentary blip (a load balancer mid-rollover); a streak means the stored agent token was
# rejected for real (stale kept-volume creds or a decommissioned agent). The re-enroll it
# triggers is non-destructive (see _reenroll), so the streak only needs to filter blips, not
# to prove a decommission: a transient 401 on a healthy agent recovers on its own.
_REENROLL_AFTER_UNAUTHORIZED = 3
# How long to wait before serving again after a re-enroll attempt failed (the registration
# token is spent, or Ares was unreachable). Paces the retry so a decommissioned agent idles
# quietly instead of busy-looping, without ever exiting the process (which would hand the
# restart cadence to Docker and risk a fast restart storm).
_REENROLL_RETRY_SECONDS = 60
# The hosts, exactly, for which a plaintext or unverified ARES_URL is acceptable. A closed list
# of literals, matched whole, because this gate decides whether certificates are checked at all.
# It used to be substring and suffix tests ("staging" in host, .local, .assailai.com), each of
# which let an attacker assert "this is a dev box" with a name of their own.
_INSECURE_OK_HOSTS = (
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "ares-api",  # the compose/k3d service name a local ares-v2 serves on
    "staging.ares.assailai.com",  # the ares-v2 staging control plane
    "sidewinder-staging.ares.assailai.com",  # the Sidewinder staging control plane
    "peregrine.ares.assailai.com",
)
# The one pattern, anchored and fully spelled out: the per-PR preview environments, which ares-v2
# serves at pr-<n>.preview.ares.assailai.com (one single label under the preview wildcard zone).
# Anchored at both ends so it is that host and nothing adjacent to it, not a suffix test on
# .assailai.com, which would cover a wildcard record somebody adds later.
_INSECURE_OK_PATTERN = re.compile(r"^pr-\d+\.preview\.ares\.assailai\.com$")
# The networks reachability discovery last worked out, reported on every beat and refreshed on the
# cadence in ARES_REACH_REFRESH_SECONDS. Module state for the same reason _cadence is: the heartbeat
# loop and the re-detection task both need it, and threading it through every call between them
# would touch a dozen signatures to move one list.
_reachable: dict[str, list[str]] = {"networks": []}
# The ceiling scan tasks are held to when ARES_NETWORKS is unset: every network this agent has
# worked out for itself since it started, seeded in ``run`` before any task can arrive.
#
# It only ever widens, which is what makes enforcing it safe: re-detection narrows as well as
# widens, so holding a task to the latest answer alone would refuse a legitimate scan whenever a
# task and a re-detect crossed.
_scope_bound: dict[str, list[_Network]] = {"networks": []}
# cadence the server hands back at register / heartbeat (sane defaults until then).
_cadence = {"heartbeat": 30, "poll": 5}
# set while the dashboard has this agent paused, as the last heartbeat reported (ARES-1700): no task
# is polled for, and a running scan is cancelled and handed back. An Event rather than a flag so a
# scan can be raced against it without polling. Module state for the same reason _cadence is. An
# Event binds to the first loop that waits on it, which is the one serving loop the agent runs.
_paused = asyncio.Event()

# Set once any heartbeat has been answered, so the reachability loop can tell "the dashboard has not
# said yet" from "this control plane is too old to say". See _redetect_loop.
_beat_answered = asyncio.Event()
# Whether the last heartbeat said this control plane can filter a poll by task type ("probe_poll":
# true, ARES-2635). While it can, the poll loop runs scans and surveys in the background and keeps
# claiming probes beside them; while it cannot, the loop keeps its old shape and claims nothing
# while it works. Module state for the same reason _cadence is. A beat without the field turns it
# off, so a control plane rolled back to before the filter is never sent one.
_probe_poll = {"on": False}
# the control plane's AgentMode.PAUSED, as it arrives on the heartbeat's operational_mode.
_PAUSED_MODE = "paused"
# captured at import (process start) so heartbeats can report uptime since connect.
_AGENT_START_MONOTONIC = time.monotonic()
# monotonic times of the last successful control-plane contact (heartbeat or task poll) and the
# last healthcheck-marker write. The watchdog compares last_contact to decide the agent has gone
# dark; last_marker_at throttles the marker file so it does not churn /data on every poll.
_liveness = {"last_contact": time.monotonic(), "last_marker_at": 0.0}
# how often the watchdog checks liveness (well below max_offline_seconds, so the exit is timely).
_WATCHDOG_INTERVAL_SECONDS = 30
# rewrite the healthcheck marker at most this often: the watchdog uses the in-memory clock, so the
# file only needs to stay fresh enough for the probe's max_offline_seconds grace window.
_MARKER_MIN_INTERVAL_SECONDS = 30
# bound on the threadpool-dispatched CPU sample: a pool starved by hung DNS lookups must never
# wedge the heartbeat, so the sample is skipped past this timeout.
_CPU_SAMPLE_TIMEOUT_SECONDS = 5


def _configure_logging() -> None:
    """Configure logging so ``ARES_LOG_LEVEL`` only ever raises the verbosity of *our* loggers.

    The level is deliberately NOT handed to ``basicConfig``: that sets the **root** level, which
    would turn on DEBUG for every dependency too. ``websockets`` logs each frame it sends and
    receives at DEBUG (``protocol.py``: ``logger.debug("< %s", frame)``), and a frame's repr renders
    the payload as hex - which for the data-plane tunnel is the customer's own relayed traffic, in
    plaintext whenever the target speaks http. An operator raising the log level to debug their
    agent must never start dumping that.

    Root stays at INFO so third-party DEBUG records are dropped at their own logger; ``ares.*`` gets
    the configured level. This works because the root *handler* is left at NOTSET, so a DEBUG record
    admitted by ``ares.agent`` still reaches it.
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("ares").setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))


def _resolve_scan_limits() -> None:
    """Raise the file-descriptor soft limit so high scan concurrency has enough sockets, then clamp
    the effective concurrency to what that budget allows (reserving headroom for the control-plane
    client and the tunnel). Degrades gracefully: if the limit cannot be raised, concurrency simply
    tracks whatever the current budget is."""
    soft = 1024
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = _FD_TARGET if hard == resource.RLIM_INFINITY else min(_FD_TARGET, hard)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
    except (OSError, ValueError) as exc:
        logger.debug("could not raise file-descriptor limit: %s", exc)
    budget = soft - _FD_RESERVE
    concurrency = max(_MIN_CONCURRENCY, min(settings.scan_concurrency, budget))
    _scan_limits["concurrency"] = concurrency
    # The reachability probe opens sockets from the same budget and would otherwise ask for its
    # configured concurrency regardless of how many the container actually has, which is the same
    # EMFILE the clamp above exists to prevent. It is bounded separately (and lower by default)
    # because it reaches across the whole private space rather than one advertised network.
    _scan_limits["reach_concurrency"] = max(
        _MIN_CONCURRENCY, min(settings.reach_concurrency, budget)
    )
    logger.info(
        "Scan concurrency=%d, reachability concurrency=%d (file-descriptor soft limit=%d)",
        concurrency,
        _scan_limits["reach_concurrency"],
        soft,
    )


def _insecure_allowed(base_url: str) -> bool:
    """Whether this URL may run without a verified certificate, or over plaintext at all.

    Exact membership, so a host qualifies by being named rather than by resembling something
    named. Production is denied by simply not being on the list.
    """
    host = urlparse(base_url).hostname or ""
    return host in _INSECURE_OK_HOSTS or bool(_INSECURE_OK_PATTERN.fullmatch(host))


def _is_plaintext(base_url: str) -> bool:
    """Whether this control-plane URL carries no TLS at all (so the tunnel derives ``ws://``)."""
    return (urlparse(base_url).scheme or "").lower() != "https"


def _server_name(resp: dict) -> str | None:
    """The label ares assigned this agent, or None from a control plane too old to send one.

    Worth reading rather than assuming ARES_AGENT_NAME: at enrollment the name chosen in the
    deploy wizard *overrides* what the agent reports, so the dashboard can legitimately show
    something the operator never typed into the install command.
    """
    name = resp.get("name")
    return name.strip() if isinstance(name, str) and name.strip() else None


async def _register(state: AgentState, networks: list[str]) -> AgentState:
    logger.info("Registering with %s (networks=%s)", settings.base_url, networks or "none")
    presented = settings.token.get_secret_value()
    resp = await control_plane.register(settings, networks=networks, name=settings.agent_name)
    state.agent_id = resp["agent_id"]
    state.agent_token = resp["agent_token"]
    # Bind the identity to the token that minted it. This is the whole point of the field: on a
    # later start it separates an ordinary restart (same token, keep serving) from an operator
    # re-running the installer with the token for a *different* agent. See _enroll.
    state.registration_token_fingerprint = fingerprint(presented)
    _cadence["heartbeat"] = resp.get("heartbeat_interval_seconds", _cadence["heartbeat"])
    _cadence["poll"] = resp.get("poll_interval_seconds", _cadence["poll"])
    save_state(settings.state_path, state)
    name = _server_name(resp)
    logger.info("Registered as agent %s%s", state.agent_id, f' ("{name}")' if name else "")
    return state


def _tls_hint(exc: BaseException) -> str:
    """The remedy for a rejected certificate, or "" for any other failure."""
    return tlsconf.verification_hint(
        exc, insecure=settings.insecure, ca_bundle=settings.ca_bundle
    )


async def _preflight(state: AgentState, ssl_context: ssl.SSLContext) -> None:
    """Exercise both planes at startup and say plainly whether each one works.

    The control plane proves itself by being used. The data plane does not: it is only opened
    while a hunt is running, so a network that permits our HTTPS but blocks WebSocket upgrades
    looks completely healthy right up until the first assessment, and then fails in the middle of
    it. Rehearsing it here moves that discovery to enrollment, where an operator is watching.

    Never fatal. An agent that can reach the control plane is still useful (it enrolls, heartbeats
    and reports), and refusing to start would turn a degraded deployment into no deployment. The
    log is loud instead, and the serve loop carries on.

    Its beat is also the first chance to hear the dashboard's "Rescan automatically" setting, and it
    lands before the reachability loop decides whether to probe at start. Read here, an agent with
    rescans off restarts without a probe; read only from the serve loop's first beat, it would race
    that decision. When this beat fails, the setting stored from the last run stands.
    """
    token = state.agent_token or ""
    try:
        resp = await control_plane.heartbeat(settings, token)
        # Worth its own line even though registration just succeeded: that used the one-time
        # registration token, and this is the first proof the long-lived agent token works.
        logger.info("Preflight: control plane OK (%s)", settings.base_url)
        _apply_auto_rescan(resp.get("auto_rescan"), state=state)
        _probe_poll["on"] = resp.get("probe_poll") is True
    except (httpx.HTTPError, OSError) as exc:
        logger.error("Preflight: control plane FAILED: %s%s", _reason(exc), _tls_hint(exc))

    url = tunnel_url(settings.base_url)
    try:
        await tunnel_probe(url, token, ssl_context=ssl_context)
        logger.info("Preflight: data-plane tunnel OK (%s)", url)
    except Exception as exc:  # noqa: BLE001 - a probe must never be the thing that stops the agent
        logger.error(
            "Preflight: data-plane tunnel FAILED: %s.%s%s Hunts that reach into your network "
            "need this; the agent will keep running and retry when one starts.",
            exc,
            _tls_hint(exc),
            explain_probe_failure(exc),
        )


def _reason(exc: BaseException) -> str:
    """What went wrong, for a log line. httpx's timeouts (ConnectTimeout, ReadTimeout, ...) carry
    no message, so logging the exception alone printed "heartbeat failing (attempt 1): " with
    nothing after it, which is the one moment an operator needs the reason (ARES-1725). The type
    name says it when the message does not."""
    return str(exc) or type(exc).__name__


def _log_repeated_failure(what: str, failures: int, exc: Exception) -> None:
    """Surface sustained trouble without spamming the log: the first failure and every
    tenth after it are WARNING (visible at the default INFO level); the rest stay DEBUG.
    The caller logs the matching recovery once the call succeeds again."""
    if failures == 1 or failures % 10 == 0:
        logger.warning(
            "%s failing (attempt %d): %s%s", what, failures, _reason(exc), _tls_hint(exc)
        )
    else:
        logger.debug("%s failed (attempt %d): %s", what, failures, _reason(exc))


async def _resolve_networks(*, probe: bool = True) -> list[str]:
    """The CIDRs this agent advertises and scans, from whichever source the operator chose.

    ARES_NETWORKS wins outright: an explicit list is a decision, and nothing should widen or
    second-guess it. Otherwise the configured scope decides, and the default one (``reachable``)
    adds the routing table, the neighbour table and an active probe of private space on top of the
    attached subnets, so an agent finds the 10.x estate it can reach rather than only the /16 its
    own interface sits in. ``probe=False`` leaves that last source out, so nothing is sent.

    Never raises: discovery is best-effort, and an agent that cannot work out its networks must
    still enroll (it can be given them in the dashboard) rather than fail to start.
    """
    override = settings.network_overrides()
    if override:
        return override
    attached = netdetect.scan_targets(settings.scan_scope)
    if settings.scan_scope != netdetect.REACHABLE_SCOPE:
        return attached
    return await reachability.discover(
        attached=attached,
        probe=probe and settings.reach_probe,
        concurrency=_scan_limits["reach_concurrency"],
        budget_seconds=settings.reach_budget_seconds,
        timeout=settings.scan_discovery_timeout,
    )


def _allowed_hosts(value: object) -> list[str]:
    """The hostname destinations ares named on this heartbeat, ignoring anything malformed.

    A bad field must never cost us the tunnel, and it must never *widen* the allowlist either:
    anything that is not a list of strings degrades to "no pushed hosts", which leaves the
    registered-network rule as the only way in."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _write_update_target(version: str) -> None:
    """Record the version the companion updater should move this agent to.

    The updater is a separate, privileged container that reads this from the shared data
    dir and applies it (recreate / rolling update); the agent itself never touches the
    container runtime. Best-effort: if the shared dir is not mounted (no updater deployed),
    log at debug and carry on."""
    path = settings.update_target_path
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": version}))
        tmp.replace(path)
    except OSError as exc:
        logger.debug("could not write update target (%s); is the shared volume mounted?", exc)


def _record_contact() -> None:
    """Mark a successful control-plane contact: bump the watchdog's liveness clock (every call) and
    refresh the healthcheck marker file (throttled). The in-memory clock is what the watchdog reads;
    the marker only backs the container HEALTHCHECK / k8s liveness probe, so it is rewritten at most
    every _MARKER_MIN_INTERVAL_SECONDS to avoid churning /data on the ~5s poll cadence. Best-effort
    on the file."""
    now = time.monotonic()
    _liveness["last_contact"] = now
    if now - _liveness["last_marker_at"] < _MARKER_MIN_INTERVAL_SECONDS:
        return
    _liveness["last_marker_at"] = now
    try:
        marker = settings.data_dir / "last-contact"
        tmp = marker.with_suffix(".tmp")
        tmp.write_text(str(int(time.time())))
        tmp.replace(marker)
    except OSError as exc:
        logger.debug("could not write liveness marker: %s", exc)


async def _sample_cpu_percent() -> float | None:
    """Read CPU% off the loop's default thread pool, bounded by a timeout. The metric is
    best-effort: a slow or starved pool (e.g. leaked, non-cancellable getaddrinfo threads during a
    DNS outage) must never wedge the heartbeat here, so on timeout/error we skip it and let the beat
    proceed (reporting no CPU) rather than block forever."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(read_cpu_percent), _CPU_SAMPLE_TIMEOUT_SECONDS
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - metric is best-effort; never block or fail the beat
        logger.debug("cpu sample skipped: %s", exc)
        return None


async def _watchdog_loop() -> None:
    """Exit the process when the agent has had no successful contact with Ares for
    ``max_offline_seconds``, so the container runtime restarts it fresh (a new process re-resolves
    DNS and rebuilds its client / thread pool). This is the recovery of last resort for a wedged or
    network-isolated agent that the in-loop retries cannot rescue. It only sleeps and compares
    monotonic time, never touching the network or the shared thread pool, so the same starvation
    that can wedge the heartbeat/poll loops cannot wedge the watchdog too.

    Scope (accepted gap): the watchdog runs only while serving (started in ``_serve``), so initial
    ``_enroll`` and post-401 ``_reenroll`` are not covered. That is deliberate and low risk: those
    loops make network calls through fresh, short-timeout clients that fail-and-retry rather than
    hang, and the thread-pool starvation this guards against only arises in the long-lived serving
    loops - so there is nothing here for a last-resort exit to rescue."""
    while True:
        await asyncio.sleep(_WATCHDOG_INTERVAL_SECONDS)
        offline_for = time.monotonic() - _liveness["last_contact"]
        if offline_for >= settings.max_offline_seconds:
            logger.error(
                "No successful contact with Ares for %.0fs (limit %ds); exiting so the container "
                "restarts and reconnects.",
                offline_for,
                settings.max_offline_seconds,
            )
            os._exit(1)


def _online_label(state: AgentState, server_name: str | None) -> str:
    """How the "online" line names this agent: ares' own label, else the id and a local name.

    The fallback is marked "local" on purpose, so a line produced against a control plane too
    old to send a name never reads as confirmation that the dashboard agrees.
    """
    if server_name:
        return f'"{server_name}" (agent {state.agent_id})'
    return f'agent {state.agent_id} (local name "{settings.agent_name or "this host"}")'


def _warn_on_name_mismatch(server_name: str | None) -> None:
    """Say so when ares knows this agent by a different name than ARES_AGENT_NAME asked for.

    Two innocent causes (the deploy wizard's label overrides the agent-reported one at
    enrollment, or the agent was renamed in the dashboard) and one that is not: the container is
    serving on an identity from an earlier install. The agent cannot tell them apart, so this
    warns rather than fails - but it does put "I asked for Heffe 3 and got Heffe 2" in
    ``docker logs``, instead of leaving it to be inferred from the dashboard.
    """
    wanted = settings.agent_name.strip()
    if not wanted or not server_name or wanted.casefold() == server_name.casefold():
        return
    logger.warning(
        'Ares knows this agent as "%s", which differs from ARES_AGENT_NAME ("%s"). Expected if '
        "the name was set in the deploy wizard or changed in the dashboard; if you meant to "
        "install a *new* agent on this host, this container is serving on an earlier enrollment "
        "- re-run the installer with a fresh token, or with ARES_RESET=1.",
        server_name,
        wanted,
    )


async def _heartbeat_loop(state: AgentState, tunnel: TunnelManager) -> None:
    failures = 0
    unauthorized = 0
    online_announced = False
    name_checked = False
    while True:
        try:
            # CPU sampling reads the cgroup counter twice on the first call; keep it off the loop.
            # Bounded so a thread pool starved by hung DNS lookups can never wedge the beat here.
            cpu_percent = await _sample_cpu_percent()
            resp = await control_plane.heartbeat(
                settings,
                state.agent_token or "",
                cpu_percent=cpu_percent,
                memory_percent=read_memory_percent(),
                uptime_seconds=int(time.monotonic() - _AGENT_START_MONOTONIC),
                detected_networks=_reachable["networks"],
            )
            # Announce "online" only once the control plane has actually accepted a beat, so
            # the log never claims the agent is up while its credentials are in fact rejected.
            #
            # Name it by what *ares* calls this agent, not by ARES_AGENT_NAME. The env var is a
            # request, not the answer: the control plane may already hold a different label for
            # this identity, and printing the request as though it were the answer is precisely
            # how a container serving on an earlier install's credentials used to read as success.
            if not online_announced:
                logger.info("Agent online as %s.", _online_label(state, _server_name(resp)))
                online_announced = True
            if not name_checked:
                name_checked = True
                _warn_on_name_mismatch(_server_name(resp))
            if failures:
                logger.info("Heartbeat recovered after %d failed attempt(s).", failures)
            failures = 0
            unauthorized = 0
            _record_contact()  # feed the watchdog + refresh the healthcheck marker
            _cadence["heartbeat"] = resp.get("heartbeat_interval_seconds", _cadence["heartbeat"])
            _apply_auto_rescan(resp.get("auto_rescan"), state=state)
            _probe_poll["on"] = resp.get("probe_poll") is True
            tunnel.sync(
                bool(resp.get("tunnel_required")),
                allowed_hosts=_allowed_hosts(resp.get("tunnel_allowed_hosts")),
                # The addresses an operator put in this agent's scope. Read from the same beat and
                # parsed by the same fail-closed helper: a malformed field must cost the tunnel
                # nothing and widen it by nothing.
                scoped_hosts=_allowed_hosts(resp.get("scoped_hosts")),
                # local BYOM model endpoints (host:port) for live hunts on this agent (ARES-2424)
                llm_hosts=_allowed_hosts(resp.get("llm_hosts")),
                # the assessed and must-not-reach ranges of running Network Assessments
                # (ARES-2634). Replaced on every beat and emptied by a beat without it; the tunnel
                # keeps only private IPv4 ranges under ARES_NETWORKS (dial_guard.segment_refusal).
                scoped_networks=_allowed_hosts(resp.get("scoped_networks")),
            )
            _apply_operational_mode(resp.get("operational_mode"))
            if resp.get("restart_requested"):
                logger.warning("Restart requested from dashboard; exiting for container restart.")
                os._exit(0)
            if resp.get("update_pending") and resp.get("latest_version"):
                _write_update_target(resp["latest_version"])
        except asyncio.CancelledError:
            raise
        except httpx.HTTPStatusError as exc:
            failures += 1
            if exc.response.status_code == 401:
                unauthorized += 1
                if unauthorized >= _REENROLL_AFTER_UNAUTHORIZED:
                    # Sustained rejection: the stored token is dead. Surface it so run() can
                    # drop the identity and re-enroll instead of 401-looping forever.
                    raise _AuthInvalidated from exc
                logger.warning(
                    "Heartbeat unauthorized (%d/%d): the stored agent credentials look stale or "
                    "the agent was decommissioned; will re-enroll with ARES_TOKEN if this persists.",
                    unauthorized,
                    _REENROLL_AFTER_UNAUTHORIZED,
                )
            else:
                _log_repeated_failure("heartbeat", failures, exc)
        except Exception as exc:  # noqa: BLE001 - keep heartbeating through any transient error
            failures += 1
            _log_repeated_failure("heartbeat", failures, exc)
        await asyncio.sleep(_cadence["heartbeat"])


def _kube_api() -> KubeApi | None:
    """How to reach the cluster this agent was pointed at, or ``None``.

    An explicit url wins over the in-cluster ServiceAccount, so an agent running inside one
    cluster can be aimed at another.
    """
    try:
        if settings.kube_api_url:
            return KubeApi.from_settings(
                api_url=settings.kube_api_url,
                token_file=settings.kube_token_file,
                ca_file=settings.kube_ca_file,
                timeout=settings.kube_timeout,
            )
        return KubeApi.in_cluster(timeout=settings.kube_timeout)
    except KubeConfigError as exc:
        logger.warning("cluster naming is on but no cluster is configured: %s", exc)
        return None
    except (OSError, ValueError) as exc:
        # a token file that exists but cannot be read: costs the cluster names, not the scan
        logger.warning("cluster naming is on but its credentials cannot be read: %s", exc)
        return None


async def _kubernetes_inventory() -> dict[str, KubernetesEvidence]:
    """What the cluster calls each address, read once for the scan about to run.

    Read per scan rather than cached for the agent's lifetime: pods are rescheduled constantly, so
    an inventory held between scans would name addresses after whatever used to be on them, which
    is worse than not naming them.
    """
    api = _kube_api()
    if api is None:
        return {}
    return await safe_collect(
        api, cluster=settings.kube_cluster_name or None, budget=settings.kube_budget_seconds
    )


def _start_kubernetes_inventory() -> asyncio.Task[dict[str, KubernetesEvidence]] | None:
    """Begin the cluster read for one scan, or ``None`` when nothing would use it.

    Runs beside the sweep rather than before it, so a slow cluster API never holds up the sweep.
    Naming starts only once the sweep is done, by which time the read has usually finished; if it
    has not, naming waits no longer than its own allowance.
    """
    if not settings.identify or not settings.identify_kubernetes:
        return None
    return asyncio.create_task(_kubernetes_inventory())


def _identity_probe(
    kubernetes_inventory: asyncio.Future[dict[str, KubernetesEvidence]] | None = None,
    *,
    budget_seconds: float | None = None,
) -> IdentityProbe | None:
    """The configured phase-3 naming probe, or ``None`` when the operator turned it off.

    Returning ``None`` rather than an all-sources-disabled probe matters: ``scan_cidr`` skips the
    whole phase on ``None``, so a disabled probe costs nothing at all instead of one no-op pass
    per live host.
    """
    if not settings.identify:
        return None
    return IdentityProbe(
        reverse_dns=settings.identify_reverse_dns,
        tls=settings.identify_tls,
        http=settings.identify_http,
        netbios=settings.identify_netbios,
        dns_timeout=settings.identify_dns_timeout,
        tls_timeout=settings.identify_tls_timeout,
        http_timeout=settings.identify_http_timeout,
        netbios_timeout=settings.identify_netbios_timeout,
        hosts_file_lookup=_host_pins.reverse if _host_pins is not None else None,
        kubernetes_inventory=kubernetes_inventory,
        kubernetes_wait=scan.naming_allowance(budget_seconds),
    )


def _parse_networks(values: list[str]) -> tuple[list[_Network], list[str]]:
    """Split CIDR strings into the ones that parse and the ones that do not.

    Tolerant on purpose. ARES_NETWORKS is a free-form string that
    :meth:`agent.config.Settings.network_overrides` does not validate, and one typo in a list of
    five should not stop the agent scanning the four that are fine. The rejects come back so
    ``run`` can name them once at startup rather than leaving an operator to infer the typo from
    refused tasks.
    """
    good: list[_Network] = []
    bad: list[str] = []
    for value in values:
        try:
            good.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            bad.append(value)
    return good, bad


def _contained_by(target: _Network, networks: list[_Network]) -> bool:
    """Whether ``target`` sits wholly inside any of ``networks``.

    Version-matched first because ``subnet_of`` raises TypeError across families, so an IPv6 entry
    in an otherwise IPv4 list would crash the comparison rather than simply failing to match.
    """
    return any(target.version == net.version and target.subnet_of(net) for net in networks)


def _warn_unparseable_networks() -> None:
    """Name any ARES_NETWORKS entry that is not a CIDR, once, at startup."""
    good, bad = _parse_networks(settings.network_overrides())
    if not bad:
        return
    named = ", ".join(repr(value) for value in bad)
    if not good:
        logger.error(
            "ARES_NETWORKS is set to %s, none of which is a CIDR, so this agent has no scope to "
            "hold scan tasks to and will refuse all of them. Fix the value; leaving it broken is "
            "not the same as leaving it unset.",
            named,
        )
        return
    logger.warning(
        "Ignoring %d ARES_NETWORKS entr%s that %s not a CIDR: %s. The rest still apply, and they "
        "are the ceiling this agent will hold scan tasks to.",
        len(bad),
        "y" if len(bad) == 1 else "ies",
        "is" if len(bad) == 1 else "are",
        named,
    )


def _authorized_target(cidr: str) -> ipaddress.IPv4Network:
    """The network a scan task may actually scan, or raise ValueError saying why it may not.

    The agent is the last thing standing between an instruction and a customer's network, so it
    checks the destination itself rather than trusting that whoever queued the task got it right.
    An authenticated instruction is still an instruction.

    An explicit ARES_NETWORKS is a ceiling, not just a starting point - the README and
    :func:`_redetect_loop` both already say an explicit list is a decision that nothing widens, and
    that has to include a task. Containment, not overlap: ``10.0.0.0/16`` is refused against an
    approved ``10.0.1.0/24``, since a supernet asks for everything else in it too.

    WITHOUT ARES_NETWORKS the ceiling is :data:`_scope_bound`, every network this agent worked
    out for itself. That used to be advisory (scan it, log a warning), which left a
    default-configured agent scanning whatever the task named: a public /24, 169.254.0.0/16, a /1.

    Either way the ceiling is derived here, from this box. Nothing the control plane sends widens
    it, so loopback, link-local and public space are out of reach unless the operator put them in.

    An ARES_NETWORKS that parses to nothing at all is a refusal, not an absent ceiling. Dropping
    individual bad entries is a kindness; dropping the last one would quietly turn an enforced
    deployment into an unenforced one, which is the failure this whole check exists to prevent.
    """
    target = ipaddress.ip_network(cidr, strict=False)
    if target.version != 4:
        # scan._plan_chunks rejects these too, but only after the task has been marked started.
        raise ValueError(f"only IPv4 ranges are supported, got {cidr}")
    if target.prefixlen == 0:
        raise ValueError(f"{target} is the whole address space, which is never a scan scope")
    configured = settings.network_overrides()
    ceiling, unusable = _parse_networks(configured)
    if configured and not ceiling:
        raise ValueError(
            f"ARES_NETWORKS is set but none of it parses as a CIDR "
            f"({', '.join(repr(value) for value in unusable)}), so this agent has no scope to "
            "hold this task to; fix the value rather than leaving the ceiling off"
        )
    if ceiling:
        if not _contained_by(target, ceiling):
            allowed = ", ".join(str(net) for net in ceiling)
            raise ValueError(f"{target} is not inside ARES_NETWORKS ({allowed})")
        return target
    local = _scope_bound["networks"]
    if not local:
        raise ValueError(
            "this agent has worked out no network of its own yet, so it has nothing to hold this "
            "task to; it will accept tasks once detection has run, or immediately if you set "
            "ARES_NETWORKS"
        )
    if not _contained_by(target, local):
        allowed = ", ".join(str(net) for net in local)
        raise ValueError(
            f"{target} is outside every network this agent detected for itself ({allowed}); set "
            "ARES_NETWORKS on this agent if it should scan there"
        )
    return target


def _apply_operational_mode(mode: object) -> None:
    """Follow the pause the control plane reports. A beat without the field leaves things as they
    are rather than reading as a Resume."""
    if mode is None:
        return
    if mode == _PAUSED_MODE and not _paused.is_set():
        logger.warning("Paused from the dashboard: stopping the running scan, taking no new tasks.")
        _paused.set()
    elif mode != _PAUSED_MODE and _paused.is_set():
        logger.info("Resumed from the dashboard: taking tasks again.")
        _paused.clear()


async def _unless_paused[T](work: asyncio.Task[T]) -> T | None:
    """The result of ``work``, or None once the agent is paused first, with ``work`` cancelled.

    A cancellation of the caller (the process shutting down) cancels ``work`` too and re-raises, so
    a scan never outlives the task that started it.
    """
    pause = asyncio.create_task(_paused.wait())
    try:
        done, _ = await asyncio.wait({work, pause}, return_when=asyncio.FIRST_COMPLETED)
    except asyncio.CancelledError:
        work.cancel()
        raise
    finally:
        pause.cancel()
    if work in done:
        return work.result()
    work.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await work
    # a wait that failed is not a pause: raise it, so the scan is reported failed, not handed back.
    pause.result()
    return None


async def _hand_back(token: str, task_id: str) -> None:
    """Return a task the agent stopped because it was paused, so it reruns on Resume.

    Never raises. A control plane older than ARES-1700 has no route for it and answers 404; the
    task's dispatch lease hands it back later instead, so the only cost is a delay.
    """
    try:
        await control_plane.task_released(settings=settings, token=token, task_id=task_id)
    except Exception as exc:  # noqa: BLE001 - the lease is the fallback, so nothing is lost
        logger.warning("Could not hand task %s back (%s); its lease will.", task_id, exc)


#: the task types this build runs. Anything else is failed on sight, never run as the scan it is
#: not: before 3.20.0 every task was swept as a local_network_scan of its target_network, which
#: would have turned a task type this build has never heard of into a scan nobody asked for.
_HANDLED_TASK_TYPES = frozenset(TaskType)


def _operator_ceiling() -> list[_Network] | None:
    """ARES_NETWORKS, parsed, or None when it is unset (see dial_guard.segment_refusal).

    A value with no parseable entry is an empty list, not None: the operator set a ceiling, and a
    typo must not quietly lift it.
    """
    configured = settings.network_overrides()
    if not configured:
        return None
    ceiling, _ = _parse_networks(configured)
    return ceiling


async def _run_task(token: str, task: dict) -> None:
    task_id = task["id"]
    # a control plane that predates task types sends none, and every task it sends is a scan
    task_type = task.get("task_type") or TaskType.LOCAL_NETWORK_SCAN
    if task_type not in _HANDLED_TASK_TYPES:
        logger.warning("Refused task %s: this agent does not run %r tasks", task_id, task_type)
        await control_plane.task_failed(
            settings,
            token,
            task_id,
            reason=f"this agent (version {settings.agent_version}) does not run {task_type!r} "
            "tasks; update the agent",
        )
        return
    if task_type == TaskType.NETWORK_SURVEY:
        await _run_survey_task(token, task)
        return
    if task_type == TaskType.NETWORK_PROBE:
        await _run_probe_task(token, task)
        return
    cidr = task.get("target_network")
    config = task.get("tool_config") or {}
    if not cidr:
        await control_plane.task_failed(settings, token, task_id, "missing target_network")
        return
    # Before task_started and before the scanner: a task asking for something this agent will not
    # do is one it never began. ports used to be forwarded verbatim, which let the task issuer
    # set this agent's own allocation size.
    try:
        ports = scan.validate_ports(config.get("ports"))
        budget = scan.validate_budget(config.get("timeout_seconds"))
    except scan.TaskConfigError as exc:
        logger.warning("Refused scan task %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"bad tool_config: {exc}")
        return
    try:
        target = _authorized_target(str(cidr))
    except ValueError as exc:
        # refused before task_started, so a task the agent will not run is never reported as one it
        # began, and before the scanner, so nothing dials anything.
        logger.warning("Refused scan task %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"scope refused: {exc}")
        return
    # scan, log and report the normalized form, so a task naming "10.0.1.7/24" does not describe
    # itself as a host when what actually gets scanned is 10.0.1.0/24.
    cidr = str(target)
    await control_plane.task_started(settings, token, task_id)

    last_pct = 0
    # Accumulated so the completion report carries every host's identity, not only the last
    # chunk's: a progress post can be dropped, and complete is what the server reconciles against.
    identity_seen: dict[str, dict] = {}

    async def _report(
        percent: int,
        hosts: list[dict] | None = None,
        evidence: list[dict] | None = None,
    ) -> None:
        # best-effort: progress + streamed hosts are a live-UX nicety, never allowed to fail the
        # scan. task_completed sends the authoritative full list, and the server de-dups it.
        try:
            await control_plane.task_progress(
                settings,
                token,
                task_id,
                percent=percent,
                discovered_hosts=hosts,
                host_evidence=evidence,
            )
        except Exception as exc:  # noqa: BLE001 - a dropped progress post is not fatal
            logger.debug("progress report for task %s failed: %s", task_id, exc)

    # a bare percentage is coalesced rather than posted per point: a /24 whose dead hosts time out
    # together reports every point at once, which was 90 posts for one task (see agent.progress).
    percentages = ProgressReporter(_report, min_interval=settings.progress_min_interval)

    async def _on_progress(percent: int) -> None:
        nonlocal last_pct
        last_pct = percent
        percentages.update(percent)

    async def _on_hosts(chunk: list[dict]) -> None:
        await _report(last_pct, chunk)

    async def _on_identity(chunk: list[dict]) -> None:
        for item in chunk:
            # bounded like the hit list is, and for the same reason: naming runs once per live
            # host, so a range where everything answers accumulates one of these per address.
            if len(identity_seen) >= scan.MAX_HITS and item["ip"] not in identity_seen:
                continue
            identity_seen[item["ip"]] = item
        await _report(last_pct, None, chunk)

    inventory = _start_kubernetes_inventory()
    try:
        logger.info("Scanning %s across %d port(s)", cidr, len(ports))
        hosts = await _unless_paused(
            asyncio.create_task(
                scan.scan_cidr(
                    cidr,
                    ports,
                    timeout=settings.scan_connect_timeout,
                    discovery_timeout=settings.scan_discovery_timeout,
                    concurrency=_scan_limits["concurrency"],
                    max_hosts=settings.scan_max_hosts,
                    chunk_prefix=settings.scan_chunk_prefix,
                    budget_seconds=budget,
                    on_progress=_on_progress,
                    on_hosts=_on_hosts,
                    on_identity=_on_identity,
                    identity=_identity_probe(inventory, budget_seconds=budget),
                )
            )
        )
        if hosts is None:
            logger.warning("Paused mid-scan of %s; handing task %s back.", cidr, task_id)
            await _hand_back(token, task_id)
            return
        evidence = sorted(identity_seen.values(), key=lambda d: d["ip"])
        await control_plane.task_completed(
            settings, token, task_id, hosts, host_evidence=evidence
        )
        logger.info(
            "Reported %d discovered host(s) for %s (%d named)", len(hosts), cidr, len(evidence)
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any scan failure instead of dropping the task
        logger.error("Scan task %s failed: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, f"{type(exc).__name__}: {exc}")
    finally:
        # nothing awaits the read when the scan finds nothing live; it must not outlive the task
        if inventory is not None:
            inventory.cancel()
        # nor a percentage still waiting to be sent: the report that settled the task set its
        # progress, and the server ignores a progress post for a task that is no longer running
        await percentages.close()


async def _run_survey_task(token: str, task: dict) -> None:
    """Run a Network Assessment's survey (agent.network_survey) and report it.

    The request is validated before task_started, like a scan task's tool_config, so a survey this
    agent will not run is never reported as one it began. Scope is checked per range inside the
    survey instead of up front: one refused range is reported in the result and the rest still
    runs, which is what lets an operator see exactly which range this agent would not touch.
    """
    task_id = task["id"]
    config = task.get("tool_config") or {}
    try:
        request = network_survey.parse_request(config.get("survey"))
    except network_survey.SurveyRequestError as exc:
        logger.warning("Refused survey task %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"bad survey: {exc}")
        return
    await control_plane.task_started(settings, token, task_id)

    async def _report(percent: int) -> None:
        # best-effort, as for a scan: a dropped percentage never fails the survey. Percent only:
        # ares ignores hosts streamed by a survey, which belong to the run, not the inventory.
        try:
            await control_plane.task_progress(settings, token, task_id, percent=percent)
        except Exception as exc:  # noqa: BLE001 - a dropped progress post is not fatal
            logger.debug("progress report for task %s failed: %s", task_id, exc)

    percentages = ProgressReporter(_report, min_interval=settings.progress_min_interval)
    sweep = network_survey.SweepSettings(
        concurrency=_scan_limits["concurrency"],
        connect_timeout=settings.scan_connect_timeout,
        discovery_timeout=settings.scan_discovery_timeout,
        max_hosts=settings.scan_max_hosts,
        chunk_prefix=settings.scan_chunk_prefix,
        reverse_dns=settings.identify and settings.identify_reverse_dns,
        netbios=settings.identify and settings.identify_netbios,
        dns_timeout=settings.identify_dns_timeout,
        netbios_timeout=settings.identify_netbios_timeout,
    )
    try:
        logger.info(
            "Surveying %s across %d port(s), %d must-not-reach rule(s), budget %ds",
            ", ".join(request.cidrs),
            len(request.tcp_ports),
            len(request.must_not_reach),
            request.budget_seconds,
        )
        result = await _unless_paused(
            asyncio.create_task(
                network_survey.run_survey(
                    request,
                    authorize=_authorized_target,
                    reach_ceiling=_operator_ceiling(),
                    sweep=sweep,
                    on_progress=percentages.update,
                )
            )
        )
        if result is None:
            logger.warning("Paused mid-survey; handing task %s back.", task_id)
            await _hand_back(token, task_id)
            return
        await control_plane.task_completed(settings, token, task_id, [], survey=result.as_wire())
        logger.info(
            "Reported the survey for task %s: %d answering host(s) of %d swept, %d domain "
            "controller(s), %d must-not-reach test(s)%s",
            task_id,
            len(result.hosts),
            result.hosts_scanned,
            len(result.domain_controllers),
            len(result.reach_tests),
            ", cut short by its time budget" if result.budget_exhausted else "",
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any survey failure instead of dropping it
        logger.error("Survey task %s failed: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, f"{type(exc).__name__}: {exc}")
    finally:
        await percentages.close()


async def _run_probe_task(token: str, task: dict) -> None:
    """Run a Network Assessment's mid-run probe (agent.network_probe) and report it.

    Validated before task_started, like a survey. Scope is judged per host inside the probe, so a
    host this agent will not touch is reported in the result's ``refused`` and the rest still run.
    No progress is posted: a probe lasts two minutes at most and its run is waiting on the result.
    """
    task_id = task["id"]
    config = task.get("tool_config") or {}
    try:
        request = network_probe.parse_request(config.get("probe"))
    except network_probe.ProbeRequestError as exc:
        logger.warning("Refused probe task %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"bad probe: {exc}")
        return
    await control_plane.task_started(settings, token, task_id)
    try:
        logger.info(
            "Probing %d host(s) for task %s: %d TCP port(s), UDP checks %s, budget %ds",
            len(request.hosts),
            task_id,
            len(request.tcp_ports),
            ", ".join(request.udp) or "none",
            request.budget_seconds,
        )
        result = await _unless_paused(
            asyncio.create_task(
                network_probe.run_probe(
                    request, authorize=_authorized_target, ceiling=_operator_ceiling()
                )
            )
        )
        if result is None:
            logger.warning("Paused mid-probe; handing task %s back.", task_id)
            await _hand_back(token, task_id)
            return
        await control_plane.task_completed(settings, token, task_id, [], probe=result.as_wire())
        logger.info(
            "Reported probe %s for task %s: %d TCP attempt(s), %d UDP check(s), %d refused",
            request.probe_id,
            task_id,
            len(result.tcp),
            len(result.udp),
            len(result.refused),
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any probe failure instead of dropping it
        logger.error("Probe task %s failed: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, f"{type(exc).__name__}: {exc}")


def _detection_scope() -> str:
    """The settings a stored reachability answer is only good for (see AgentState.detected_scope).

    The scope decides what a probe looks at and the probe flag whether it sends anything at all, so
    an answer stored under a different value of either one answered a different question.
    """
    return f"{settings.scan_scope}:{settings.reach_probe}"


def _persist(state: AgentState) -> None:
    """Save the state file, logging rather than raising.

    The identity in it was saved when it was minted. What this writes is a setting or a reachability
    answer, and losing one costs at most a probe after the next restart, which is no reason to stop
    the loop that asked.
    """
    try:
        save_state(settings.state_path, state)
    except OSError as exc:
        logger.warning("Could not save agent state to %s: %s", settings.state_path, exc)


def _apply_auto_rescan(value: object, *, state: AgentState) -> None:
    """Follow the dashboard's "Rescan automatically" setting, as a heartbeat reports it.

    Only a real bool counts. A beat without the field (a control plane older than the setting)
    changes nothing, and neither does a malformed one, so a bad field can switch discovery neither
    on nor off. Stored with the identity so it holds across a restart, including one whose
    preflight beat fails; the reachability loop reads it on its next tick.
    """
    _beat_answered.set()
    if not isinstance(value, bool) or value == state.auto_rescan:
        return
    was_on = state.auto_rescan_on
    state.auto_rescan = value
    _persist(state)
    if value == was_on:
        return  # the first word from a control plane that knows the setting, and it agrees
    if value:
        logger.info(
            "Automatic rescans turned on from the dashboard: reachable networks are checked "
            "again every %ds (ARES_REACH_REFRESH_SECONDS).",
            settings.reach_refresh_seconds,
        )
    else:
        logger.info(
            "Automatic rescans turned off from the dashboard: not probing for reachable networks "
            "until they are turned back on. Networks already found are kept."
        )


# Where the scan ceiling is kept across restarts. Without it, every restart reset _scope_bound to
# the attached networks and reachability discovery took minutes to re-widen it, during which a task
# for a routed network the agent HAD learned (and that ares still lists on agent.networks) was
# refused with "scope refused". 3.17.0 restarts the whole fleet through auto-update, so every
# default-scope agent would hit that window. It defends against the control plane, not against a
# local foothold (a foothold could just ask reachability to widen the bound), so /data is fine.
_SCOPE_BOUND_FILE = "scope-bound.json"


def _scope_bound_path() -> Path:
    return settings.data_dir / _SCOPE_BOUND_FILE


def _load_scope_bound() -> None:
    """Seed the scan ceiling from the last run's persisted value, so a restart keeps the routed
    networks reachability discovery had already folded in. Best-effort: an absent or unreadable
    file just means the bound starts from the attached networks, as it did before."""
    try:
        raw = _scope_bound_path().read_text()
    except OSError:
        return
    try:
        stored = json.loads(raw)
    except ValueError:
        logger.debug("ignoring an unreadable persisted scan ceiling at %s", _scope_bound_path())
        return
    if not isinstance(stored, list):
        return
    parsed, _ = _parse_networks([value for value in stored if isinstance(value, str)])
    if parsed:
        _scope_bound["networks"] = parsed
        logger.info(
            "Scan ceiling restored from the last run: %s.",
            ", ".join(str(net) for net in parsed),
        )


def _persist_scope_bound() -> None:
    """Write the current scan ceiling to /data so the next start does not begin narrower than this
    one ended. Best-effort: a read-only or full /data costs the restart optimisation, nothing more."""
    try:
        _scope_bound_path().write_text(
            json.dumps([str(net) for net in _scope_bound["networks"]])
        )
    except OSError as exc:
        logger.debug("could not persist the scan ceiling to %s: %s", _scope_bound_path(), exc)


def _widen_scope_bound(networks: list[str]) -> None:
    """Fold locally-derived networks into the ceiling scan tasks are held to. Never narrows it."""
    parsed, _ = _parse_networks(networks)
    known = _scope_bound["networks"]
    added = [net for net in parsed if not _contained_by(net, known)]
    if not added:
        return
    _scope_bound["networks"] = list(
        ipaddress.collapse_addresses(
            net for net in known + added if isinstance(net, ipaddress.IPv4Network)
        )
    ) + [net for net in known + added if not isinstance(net, ipaddress.IPv4Network)]
    logger.info(
        "Scan ceiling widened to %s.",
        ", ".join(str(net) for net in _scope_bound["networks"]),
    )
    _persist_scope_bound()


def _publish_reachable(networks: list[str], tunnel: TunnelManager | None) -> None:
    """Hand a reachability answer to the heartbeat, which reports it, and to the tunnel, which
    dials it."""
    if networks == _reachable["networks"]:
        return
    logger.info("Reachable networks: %s", ", ".join(networks) or "none")
    _reachable["networks"] = networks
    _widen_scope_bound(networks)
    # Widen what the tunnel will dial as well as what ares will scan. Both halves are needed and
    # they are decided in different places: ares scans what it is told, the agent dials what IT
    # believes it can reach, so reporting the networks without updating this would find hosts the
    # tunnel then refuses. A tunnel already connected keeps the snapshot it was built with until it
    # reconnects, which is a window of one reconnect on a 6-hourly cadence.
    if tunnel is not None:
        tunnel.set_networks(networks)


async def _look_for_reachable(
    state: AgentState, tunnel: TunnelManager | None, *, scope: str, probe: bool
) -> None:
    """One pass of reachability discovery: publish the answer and store it with the identity.

    A probe is stamped whether or not it worked, so one that keeps failing is retried on the refresh
    interval rather than on every tick (see agent.reach_schedule). A look without one is not
    stamped: the first probe is still owed, and is made when automatic rescans are turned on.
    """
    try:
        networks: list[str] | None = await _resolve_networks(probe=probe)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - a failed re-detect keeps the previous answer
        logger.debug("reachability re-detection failed: %s", exc)
        networks = None
    if probe:
        state.reach_probed_at = time.time()
    if networks is not None:
        state.detected_networks = networks
        state.detected_scope = scope
        _publish_reachable(networks, tunnel)
    _persist(state)


async def _redetect_loop(state: AgentState, tunnel: TunnelManager | None = None) -> None:
    """Work out what this agent can reach, then keep working it out while the dashboard allows.

    Starts IMMEDIATELY rather than after a sleep, because it owns the first answer as well as every
    later one: ``run`` enrolls on the attached subnets alone so the agent comes online in seconds,
    and this is what widens the scope to everything reachable a minute or two later. Then it
    repeats on the refresh cadence, because registration happens exactly once (a self-updating
    agent keeps its token and never registers again), so a VLAN or a route that appeared six months
    into an install would otherwise stay invisible for as long as the container lives.

    Unless the dashboard's "Rescan automatically" setting is off. Then nothing is probed, not even
    at install (ARES-2621): the agent reports the networks it is attached to and has routes for,
    which it reads from the kernel without sending anything, and an answer an earlier probe found is
    reused. So an agent that has never been told the setting waits for the first answered beat
    before it looks, rather than probing an estate whose operator had already said no. When to look
    next is agent.reach_schedule's decision, asked on every heartbeat tick, so a change in the
    dashboard is followed within a beat. A probe already running is left to finish.

    The result is published for the heartbeat to report; this task never calls the control plane
    itself, which is what stops a slow probe from ever delaying a beat.

    Off entirely when the networks were given explicitly (ARES_NETWORKS is a decision, and nothing
    should widen it). An interval of 0 is the escape hatch for an estate that wants discovery once
    per start and then never unprompted.
    """
    if settings.network_overrides() or settings.scan_scope != netdetect.REACHABLE_SCOPE:
        return
    scope = _detection_scope()
    stored = state.stored_detection(scope)
    if stored is not None:
        # published first, so a restart with rescans off still reports, and lets the tunnel dial,
        # everything the agent found before. Without it the tunnel would be held to the attached
        # subnets until a probe that, with rescans off, never comes.
        _publish_reachable(stored, tunnel)
    while state.auto_rescan is None and not _beat_answered.is_set():
        await asyncio.sleep(_cadence["heartbeat"])
    if state.auto_rescan_on:
        logger.info(
            "Discovering reachable networks in the background (routes, neighbours%s).",
            ", and a probe of private space" if settings.reach_probe else "",
        )
        await _look_for_reachable(state=state, tunnel=tunnel, scope=scope, probe=True)
    elif stored is None or state.reach_probed_at is None:
        logger.info(
            "Automatic rescans are off: reporting the networks this machine is attached to and has "
            "routes for, and probing nothing."
        )
        await _look_for_reachable(state=state, tunnel=tunnel, scope=scope, probe=False)
    else:
        logger.info(
            "Automatic rescans are off: reusing the %d reachable network(s) found earlier rather "
            "than probing again.",
            len(stored),
        )
    interval = settings.reach_refresh_seconds
    if interval <= 0 and state.reach_probed_at is not None:
        return  # a single pass was asked for, and it has been made
    while True:
        delay = reach_schedule.probe_delay(
            auto_rescan=state.auto_rescan_on,
            probed_at=state.reach_probed_at,
            now=time.time(),
            interval=interval,
        )
        if delay == 0:
            await _look_for_reachable(state=state, tunnel=tunnel, scope=scope, probe=True)
            continue
        tick = _cadence["heartbeat"]
        await asyncio.sleep(tick if delay is None else min(delay, tick))


async def _work_through(token: str, tasks: list[dict]) -> None:
    """Run a polled batch in order. A poll claims several tasks at once, so a pause can land with
    some not yet started: those go straight back rather than sitting out their lease."""
    for task in tasks:
        if _paused.is_set():
            await _hand_back(token, task["id"])
            continue
        await _run_task(token, task)


class _Lanes:
    """Where claimed tasks run (ARES-2635).

    The main lane runs scans and surveys, one polled batch after another, as the poll loop always
    has. The probe lane runs ``network_probe`` tasks one at a time beside it, so a probe a run is
    waiting on never queues behind a survey that may take an hour. Each lane follows a pause on its
    own: a running task is cancelled and handed back by ``_unless_paused``, and a claimed task not
    yet started goes back before it starts.
    """

    def __init__(self, token: str) -> None:
        self._token = token
        self._main: asyncio.Task[None] | None = None
        # tasks a filtered poll returned that are not probes: they run after the batch in hand
        self.backlog: list[dict] = []
        self._probe_gate = asyncio.Semaphore(1)
        self._probes: dict[str, asyncio.Task[None]] = {}

    def main_busy(self) -> bool:
        return self._main is not None and not self._main.done()

    def reap_main(self) -> None:
        """Forget a finished background batch, raising what it raised so the poll loop reports it
        exactly as it reported a batch it ran itself."""
        if self._main is None or not self._main.done():
            return
        finished, self._main = self._main, None
        if finished.cancelled():
            return
        exc = finished.exception()
        if exc is not None:
            raise exc

    def start_main(self, tasks: list[dict]) -> None:
        self._main = asyncio.create_task(_work_through(self._token, tasks))

    def start_probes(self, tasks: list[dict]) -> None:
        for task in tasks:
            task_id = str(task["id"])
            if task_id in self._probes:
                continue  # claimed again while this agent still holds it
            running = asyncio.create_task(self._run_probe(task))
            self._probes[task_id] = running
            running.add_done_callback(lambda _done, key=task_id: self._probes.pop(key, None))

    async def _run_probe(self, task: dict) -> None:
        async with self._probe_gate:
            try:
                if _paused.is_set():
                    await _hand_back(self._token, task["id"])
                    return
                await _run_task(self._token, task)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - nothing awaits this lane, so say it here
                logger.warning("Probe task %s could not be reported: %s", task["id"], _reason(exc))

    async def hand_back_backlog(self) -> None:
        backlog, self.backlog = self.backlog, []
        for task in backlog:
            await _hand_back(self._token, task["id"])

    async def close(self) -> None:
        """Cancel both lanes and wait for them, so no task outlives the loop that claimed it."""
        running = [t for t in (self._main, *self._probes.values()) if t is not None]
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


def _is_probe(task: dict) -> bool:
    return task.get("task_type") == TaskType.NETWORK_PROBE


async def _dispatch(lanes: _Lanes, token: str, tasks: list[dict], *, busy: bool) -> None:
    """Send probes to the probe lane and everything else to the main lane.

    Against a control plane without ``probe_poll`` the main lane's batch runs right here, inline,
    which is the poll loop's old shape: nothing more is claimed until it is done.
    """
    lanes.start_probes([task for task in tasks if _is_probe(task)])
    others = [task for task in tasks if not _is_probe(task)]
    if busy:
        lanes.backlog.extend(others)  # a filtered poll should return none of these
        return
    batch, lanes.backlog = [*lanes.backlog, *others], []
    if not batch:
        return
    if _probe_poll["on"]:
        lanes.start_main(batch)
        return
    await _work_through(token, batch)


async def _claim(token: str, *, busy: bool) -> list[dict] | None:
    """What one tick claims: every waiting task while the main lane is free, probes only while it
    is busy and the control plane can filter, and nothing at all (None) otherwise."""
    if not busy:
        return await control_plane.poll_tasks(settings, token)
    if _probe_poll["on"]:
        return await control_plane.poll_tasks(settings, token, task_type=TaskType.NETWORK_PROBE)
    return None


async def _poll_loop(state: AgentState) -> None:
    """Claim tasks on the poll cadence and run them in their lane (see :class:`_Lanes`).

    While the main lane is busy, a control plane that said ``probe_poll`` is asked for probes only
    (``?task_type=network_probe``), so a probe is claimed and run while a scan or survey goes on
    and the next scan is not claimed until there is room for it. Any other control plane is asked
    for nothing until the batch is done, exactly as before.
    """
    token = state.agent_token or ""
    lanes = _Lanes(token)
    failures = 0
    try:
        while True:
            # a paused agent asks for nothing; the control plane holds its tasks until Resume.
            if _paused.is_set():
                await lanes.hand_back_backlog()
            else:
                try:
                    lanes.reap_main()
                    busy = lanes.main_busy()
                    tasks = await _claim(token, busy=busy)
                    if tasks is not None:
                        if failures:
                            logger.info(
                                "Task polling recovered after %d failed attempt(s).", failures
                            )
                            failures = 0
                        _record_contact()  # a successful poll is also live contact with Ares
                        await _dispatch(lanes, token, tasks, busy=busy)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - keep polling through any transient error
                    failures += 1
                    _log_repeated_failure("task poll", failures, exc)
            await asyncio.sleep(_cadence["poll"])
    finally:
        await lanes.close()


async def _register_with_retries(state: AgentState, networks: list[str]) -> AgentState | None:
    """Register, retrying transient connectivity forever; None *only* when the token is refused.

    Keeping those two outcomes apart is the point of the helper. Both callers act on the None,
    and "Ares was not reachable on this boot" must never be read as "this token is spent": a
    single blip during a restart would otherwise decide the host's identity for good.
    """
    while True:
        try:
            return await _register(state, networks)
        except control_plane.RegistrationRejected:
            return None
        except (httpx.HTTPError, OSError) as exc:
            logger.error(
                "Cannot reach Ares at %s: %s.%s Retrying in %ds.",
                settings.base_url,
                _reason(exc),
                _tls_hint(exc),
                _REGISTER_RETRY_SECONDS,
            )
            await asyncio.sleep(_REGISTER_RETRY_SECONDS)


async def _adopt_new_token(state: AgentState, networks: list[str], presented: str) -> AgentState:
    """Present an ARES_TOKEN this identity was not minted from; keep the identity if it fails.

    Non-destructive: the register call builds a brand-new state and is itself the only thing
    that persists one, so a refusal leaves the working credentials exactly as they were.
    """
    legacy = state.registration_token_fingerprint is None
    logger.info(
        "ARES_TOKEN is not the token this agent enrolled with; presenting it%s.",
        " (this identity predates token binding, so it may well be the original one)"
        if legacy
        else "",
    )
    adopted = await _register_with_retries(AgentState(), networks)
    if adopted is not None:
        logger.warning(
            "Re-enrolled as a new agent %s. The previous identity %s is retired: it stops "
            "heartbeating now and goes offline in the dashboard.",
            adopted.agent_id,
            state.agent_id,
        )
        return adopted
    # The token is spent. Record it against the identity we are keeping so the next restart does
    # not repeat this call, then carry on serving - these credentials still work.
    state.registration_token_fingerprint = fingerprint(presented)
    save_state(settings.state_path, state)
    if legacy:
        # Almost certainly the token that enrolled this very agent, re-supplied by an ordinary
        # restart of a container that predates the fingerprint. Nothing is wrong; say so quietly
        # rather than alarming every agent in a fleet on the day it upgrades.
        logger.info(
            "That token is already spent, which is expected for an agent that enrolled before "
            "this version; continuing as agent %s.",
            state.agent_id,
        )
    else:
        logger.warning(
            "Keeping the existing agent identity %s: the supplied ARES_TOKEN is already spent, "
            "so this host could not enrol as a new agent. Generate a fresh token in the Ares "
            "dashboard, or re-run the installer with ARES_RESET=1 to discard this identity.",
            state.agent_id,
        )
    return state


async def _enroll(networks: list[str]) -> AgentState | None:
    """Return a registered state, re-using the stored identity or enrolling with ARES_TOKEN.

    Three kinds of start arrive here:

    * A first install has no stored identity, and enrolls.
    * An ordinary restart - including the one the auto-update companion performs, which copies
      the container's env verbatim - carries an identity minted from the same ARES_TOKEN, and
      simply keeps it. No register call, so a version bump can never mint a duplicate agent.
    * An operator re-running the installer on this host with the token for a *new* agent carries
      an identity bound to a different token. That token gets presented, because the alternative
      (what this did before) is to discard it in silence and go on heartbeating as the old agent
      while the newly provisioned one sits at "Offline, never" in the dashboard forever.

    Returns None only when a *first* enrollment is refused, which is fatal and the caller
    surfaces to the operator. A refused re-enrollment is not fatal: the stored identity still
    works, so the agent keeps serving under it and says so.
    """
    state = load_state(settings.state_path)
    presented = settings.token.get_secret_value()
    if not state.registered:
        enrolled = await _register_with_retries(state, networks)
        if enrolled is None:
            logger.error(
                "Registration token rejected (expired or already used). "
                "Generate a fresh token in the Ares dashboard."
            )
        return enrolled
    # No token to compare against (a hand-run container that supplies none) leaves the stored
    # identity untouched, exactly as before.
    if not presented or state.minted_with(presented):
        return state
    return await _adopt_new_token(state, networks, presented)


async def _reenroll(networks: list[str]) -> AgentState | None:
    """Mint a fresh identity with ARES_TOKEN after the stored credentials were rejected.

    Non-destructive by design: this enrolls into a brand-new state and only persists it on
    success, so the caller can keep the existing credentials if this fails. It succeeds only
    when ARES_TOKEN is still an unused, valid registration token. It returns None when the token
    is already spent (a decommissioned agent, or a healthy agent that merely hit a transient
    401) or Ares is unreachable, so a blanket 401 never strands the agent on a one-time token.

    This is the reactive half of the pair: it recovers an agent whose *stored token* stopped
    being accepted. The proactive half is :func:`_adopt_new_token`, which notices at startup
    that a different registration token was supplied and never waits for a 401 - the kept-volume
    re-install produces no 401 at all, because the old credentials remain perfectly valid.
    """
    try:
        return await _register(AgentState(), networks)
    except control_plane.RegistrationRejected:
        return None
    except (httpx.HTTPError, OSError) as exc:
        logger.debug("re-enrollment could not reach Ares: %s", _reason(exc))
        return None


async def _serve(state: AgentState, tunnel: TunnelManager) -> None:
    """Run the heartbeat and task-poll loops until one exits. If either raises (e.g. the
    heartbeat raises _AuthInvalidated on a sustained 401), cancel its sibling and re-raise
    so the caller decides whether to re-enroll or shut down.

    A watchdog task runs alongside the loops: if the agent has no successful contact with Ares for
    ``max_offline_seconds`` it exits the process so the container restarts fresh. Reset the liveness
    clock here so each serving session (including one entered after a re-enroll) starts with a full
    grace window rather than inheriting a stale timestamp."""
    _liveness["last_contact"] = time.monotonic()
    tasks = {
        asyncio.create_task(_heartbeat_loop(state, tunnel)),
        asyncio.create_task(_redetect_loop(state, tunnel)),
        asyncio.create_task(_poll_loop(state)),
        asyncio.create_task(_watchdog_loop()),
    }
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
    for task in done:
        exc = task.exception()
        if exc is not None:
            raise exc


async def run() -> int:
    _configure_logging()
    if not settings.token.get_secret_value():
        logger.error(
            "ARES_TOKEN is required. Generate a registration token in the Ares dashboard "
            "(Settings -> Agents) and pass it as -e ARES_TOKEN=..."
        )
        return 1
    if settings.insecure and not _insecure_allowed(settings.base_url):
        logger.error(
            "ARES_INSECURE=true skips TLS verification and is only allowed for the local and "
            "staging hosts this agent names (%s), not %s. Refusing to start.",
            ", ".join(_INSECURE_OK_HOSTS),
            settings.base_url,
        )
        return 1
    # Plaintext is gated exactly as unverified TLS is: both hand the tokens and the tunnel to
    # whoever is on the path. The scheme was never checked, so an http:// ARES_URL was accepted
    # in silence while the stronger https:// one was refused without the flag.
    if _is_plaintext(settings.base_url) and not (
        settings.insecure and _insecure_allowed(settings.base_url)
    ):
        logger.error(
            "ARES_URL=%s is not https, so the registration token, this agent's bearer token and "
            "every tunnelled byte would cross the network in the clear. Plaintext is a dev-only "
            "mode: it needs ARES_INSECURE=true and one of %s. Refusing to start.",
            settings.base_url,
            ", ".join(_INSECURE_OK_HOSTS),
        )
        return 1

    settings.data_dir.mkdir(parents=True, exist_ok=True)
    _resolve_scan_limits()
    # Say which CAs we trust *before* anything can fail on one, so `docker logs` answers "did it
    # see my corporate root?" up front rather than leaving an operator to infer it from a
    # verification error.
    trust = tlsconf.build_trust(insecure=settings.insecure, ca_bundle=settings.ca_bundle)
    if _is_plaintext(settings.base_url):
        # Not the trust summary: a plaintext deployment used to print the ordinary "verifying
        # against N roots" line, which reads as a healthy, encrypted agent.
        logger.warning(
            "TLS: NONE. %s is plaintext, so nothing this agent sends to the control plane or "
            "over the tunnel is encrypted or authenticated. Dev mode only.",
            settings.base_url,
        )
    else:
        logger.info("TLS trust: %s", trust.summary())
    # Same reasoning as the TLS line above: a pin silently not being picked up is exactly the
    # failure that wastes an afternoon, so say what we loaded before anything can depend on it.
    global _host_pins
    pins = HostPins(aliases=settings.host_aliases)
    _host_pins = pins
    logger.info("Host pins: %s", pins.summary())
    # and once more for the same reason: ARES_NETWORKS is the ceiling _authorized_target holds scan
    # tasks to, so an entry it cannot parse silently shrinks that ceiling. Say so up front rather
    # than leaving an operator to infer the typo from refused tasks.
    _warn_unparseable_networks()
    # The subnets this agent is ATTACHED to, which is cheap and instant. Reachability discovery is
    # deliberately NOT awaited here: on the default scope it reaches across the customer's private
    # space and takes minutes, and blocking enrollment on it would leave a freshly installed agent
    # reading "Offline, never" in the dashboard for the whole of that. It runs as a background task
    # instead (_redetect_loop) and reports through the heartbeat, so the agent is online in seconds
    # and its scope widens underneath it as discovery finishes.
    networks = settings.network_overrides() or netdetect.scan_targets(settings.scan_scope)
    if not networks:
        logger.warning(
            "No internal LAN auto-detected and ARES_NETWORKS is unset; registering with no "
            "networks. Set ARES_NETWORKS=10.0.0.0/24,... or edit them in the dashboard."
        )
    else:
        logger.info("Scanning networks (scope=%s): %s", settings.scan_scope, ", ".join(networks))
    # In place before the first task can arrive, not after the first probe answers. The last run's
    # ceiling is restored first, so a restart keeps the routed networks reachability discovery had
    # already learned rather than refusing tasks for them until it re-widens (minutes later); then
    # the attached networks are folded in. Reachability discovery widens it further later.
    _load_scope_bound()
    _widen_scope_bound(networks)

    state = await _enroll(networks)
    if state is None:
        return 1

    await _preflight(state, trust.context)

    # Serve forever, self-healing across credential rejections. A sustained 401 means the
    # stored token was rejected (stale kept-volume creds, or a decommissioned agent); we try
    # to re-enroll with ARES_TOKEN but never discard the current credentials first, and never
    # exit the process over it. Re-enrollment replaces the identity only on success (a fresh,
    # unused token), so a transient 401 on a healthy agent recovers on its own and a spent
    # token leaves the agent intact rather than crash-looping.
    while True:
        tunnel = TunnelManager(
            tunnel_url(settings.base_url),
            state.agent_token or "",
            networks,
            ssl_context=trust.context,
            pins=pins,
            # the same ceiling scan tasks are held to: without it a pushed scope entry or an
            # exact hunt target reaches straight past an operator's pin.
            networks_are_ceiling=bool(settings.network_overrides()),
        )
        try:
            await _serve(state, tunnel)
        except _AuthInvalidated:
            logger.warning(
                "Control plane rejected the stored agent credentials; attempting to "
                "re-enroll with ARES_TOKEN."
            )
            reenrolled = await _reenroll(networks)
            if reenrolled is not None:
                state = reenrolled
                logger.info("Re-enrolled with a fresh agent identity.")
            else:
                logger.error(
                    "Could not re-enroll: the registration token is spent or Ares is "
                    "unreachable. Keeping the current credentials and retrying. If this agent "
                    "was decommissioned, stop the container; to give it a new identity, "
                    "redeploy with a fresh ARES_TOKEN."
                )
                await asyncio.sleep(_REENROLL_RETRY_SECONDS)
        else:
            return 0  # both loops ended without error: nothing left to do
        finally:
            tunnel.stop()


def main() -> None:
    try:
        raise SystemExit(asyncio.run(run()))
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
