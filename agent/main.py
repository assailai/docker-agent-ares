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
import hashlib
import ipaddress
import json
import logging
import os
import re
import resource
import secrets
import socket
import ssl
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from agent import control_plane, netdetect, reach_schedule, reachability, scan, tlsconf
from agent.config import settings
from agent.health.system_metrics import read_cpu_percent, read_memory_percent
from agent.hostpins import HostPins
from agent.identify import IdentityProbe
from agent.kubeinfo import KubeApi, KubeConfigError, KubernetesEvidence, safe_collect
from agent.progress import ProgressReporter
from agent import (
    assessment,
    assessment_artifact,
    assessment_collect,
    assessment_discover,
    assessment_validate,
    pcap_capture,
    pentest_execute,
    protocols,
    snmp,
)
from agent.collectors import (
    backup_collect,
    db_query,
    host_tier,
    kube_collect,
    ldap_query,
    mail_dns,
    mysql_query,
    ssh_collect,
    storage_mgmt,
    vendor,
    vsphere_collect,
    windows_host,
)
from agent.credential_vault import CredentialVault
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
    # Generate the agent's signing keypair once, on first enrolment, and register only its public
    # half; the control plane verifies the agent's signed results against it. Persisted below via
    # save_state, so a restart reuses the same key.
    if not state.signing_key_seed:
        state.signing_key_seed = assessment.generate_signing_seed()
    resp = await control_plane.register(
        settings,
        networks=networks,
        name=settings.agent_name,
        signing_public_key=assessment.public_key_b64_from_seed(state.signing_key_seed),
    )
    state.agent_id = resp["agent_id"]
    state.agent_token = resp["agent_token"]
    # Bind the identity to the token that minted it. This is the whole point of the field: on a
    # later start it separates an ordinary restart (same token, keep serving) from an operator
    # re-running the installer with the token for a *different* agent. See _enroll.
    state.registration_token_fingerprint = fingerprint(presented)
    keys = resp.get("assessment_signing_public_keys")
    if isinstance(keys, list) and all(isinstance(k, str) for k in keys):
        state.cp_assessment_public_keys = keys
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
        _apply_cp_assessment_keys(resp.get("assessment_signing_public_keys"), state=state)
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


async def _resolve_networks() -> list[str]:
    """The CIDRs this agent advertises and scans, from whichever source the operator chose.

    ARES_NETWORKS wins outright: an explicit list is a decision, and nothing should widen or
    second-guess it. Otherwise the configured scope decides, and the default one (``reachable``)
    adds the routing table, the neighbour table and an active probe of private space on top of the
    attached subnets, so an agent finds the 10.x estate it can reach rather than only the /16 its
    own interface sits in.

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
        probe=settings.reach_probe,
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
            _apply_cp_assessment_keys(resp.get("assessment_signing_public_keys"), state=state)
            tunnel.sync(
                bool(resp.get("tunnel_required")),
                allowed_hosts=_allowed_hosts(resp.get("tunnel_allowed_hosts")),
                # The addresses an operator put in this agent's scope. Read from the same beat and
                # parsed by the same fail-closed helper: a malformed field must cost the tunnel
                # nothing and widen it by nothing.
                scoped_hosts=_allowed_hosts(resp.get("scoped_hosts")),
                # local BYOM model endpoints (host:port) for live hunts on this agent (ARES-2424)
                llm_hosts=_allowed_hosts(resp.get("llm_hosts")),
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


async def _unless_paused(work: asyncio.Task[list[dict]]) -> list[dict] | None:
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


# The task types THIS agent build knows how to run. A task type OUTSIDE this set (a new
# network-assessment task dispatched to an un-upgraded agent, or a malformed one) must fail closed
# BEFORE any target field is read, so it produces zero target activity. These mirror the control
# plane's AgentTaskType values. The discover type is handled now (it verifies the signed job before
# any probe); the credentialed COLLECT type is still deliberately absent until its collectors land,
# so the fleet refuses it rather than running it as a sweep (the agent-first invariant during
# rollout). Dispatch of discover stays control-plane-gated (the module ships dark) regardless.
_HANDLED_TASK_TYPES = frozenset(
    {
        "local_network_scan",
        "network_assessment_discover_v1",
        "network_assessment_collect_v1",
        "controlled_validation_v1",
        "pentest_technique_v1",
    }
)


async def _run_task(token: str, task: dict, *, state: AgentState | None = None) -> None:
    # ``state`` is keyword-only and optional: the sweep path (``local_network_scan``) never needs it,
    # so the existing callers that pass only (token, task) keep working. The signed discover path
    # DOES need it (the control-plane keys to verify the job, the agent's own key to sign the
    # result) and is only ever reached through _work_through, which threads the live state in.
    task_id = task["id"]
    task_type = task.get("task_type")
    if task_type not in _HANDLED_TASK_TYPES:
        # Agent-first gate: classify the task type before reading any target field, so an unhandled
        # type yields zero target activity and a typed rejection, never a fall-through to the
        # scanner. Refused before task_started, so a task the agent will not run is never reported
        # as one it began.
        logger.warning("Refused task %s: unhandled task_type %r", task_id, task_type)
        await control_plane.task_failed(
            settings, token, task_id, reason=f"unsupported task type: {task_type!r}"
        )
        return
    if task_type in (
        "network_assessment_discover_v1",
        "network_assessment_collect_v1",
        "controlled_validation_v1",
        "pentest_technique_v1",
    ):
        if state is None:  # defensive: the poll loop always threads state in on this path
            await control_plane.task_failed(
                settings, token, task_id, reason="internal: agent state unavailable"
            )
            return
        # The signed-job path: verify the control plane's signature BEFORE reading any target field
        # (agent-first), then act. Discover probes; collect reads a device config with a local cred;
        # controlled validation runs one bounded read-only probe against a single signed endpoint;
        # pentest runs one bounded, non-destructive read-only technique against a single signed target.
        if task_type == "network_assessment_discover_v1":
            await _run_assessment_discover(state, token, task)
        elif task_type == "controlled_validation_v1":
            await _run_controlled_validation(state, token, task)
        elif task_type == "pentest_technique_v1":
            await _run_pentest_technique(state, token, task)
        else:
            await _run_assessment_collect(state, token, task)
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


# The signature domain and envelope schema a discover JOB is sealed under by the control plane
# (ares.infra.agent_runtime.network_assessment_dispatch.SIGN_DOMAIN_DISCOVER and
# tasks.SCHEMA_DISCOVER_V1). The agent verifies against exactly these; a mismatch fails closed.
_DISCOVER_JOB_DOMAIN = "ares.network-assessment.signed-task.discover:v1"
_DISCOVER_JOB_SCHEMA = "ares.network-assessment.signed-task.discover.v1"


# How many opening bytes to read from an open service to identify its protocol. A banner is small;
# this bounds a server that would otherwise dribble bytes forever, and only the head is classified.
_BANNER_MAX_BYTES = 512


async def _read_banner(ip: str, port: int, *, timeout: float) -> bytes:
    """Read up to ``_BANNER_MAX_BYTES`` a service sends FIRST, within ``timeout``; ``b""`` on a
    timeout, refusal or silence.

    A passive read: no bytes are sent, so it cannot drive a server-side action, and a service that
    waits for the client to speak (HTTP) simply yields nothing and stays unidentified. Separated out
    so the discover handler's probing stays testable by monkeypatching this one function."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return b""
    try:
        return await asyncio.wait_for(reader.read(_BANNER_MAX_BYTES), timeout=timeout) or b""
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return b""
    finally:
        with contextlib.suppress(OSError):
            writer.close()
            await writer.wait_closed()


async def _probe_specialist(ip: str, port: int, command: bytes, *, timeout: float) -> bytes:
    """Open a connection, read and discard the greeting (the banner read already classified it), send
    ONE bounded metadata command, and return its reply; ``b""`` on any failure.

    This is the only place the discover path writes to a target, and it writes exactly one of the
    allow-listed metadata commands (EHLO, FEAT), never DATA/MAIL/RCPT/STOR, so nothing is delivered
    and no state changes. Separated out so the handler's active probing stays testable by
    monkeypatching this one function."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return b""
    try:
        await asyncio.wait_for(reader.read(_BANNER_MAX_BYTES), timeout=timeout)  # greeting
        writer.write(command)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        return await asyncio.wait_for(reader.read(_BANNER_MAX_BYTES), timeout=timeout) or b""
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return b""
    finally:
        with contextlib.suppress(OSError):
            writer.close()
            await writer.wait_closed()


# The active-specialist command for each protocol we enrich. Only SMTP and FTP today; a protocol with
# no entry is left at passive identification, so nothing is written to it.
_SPECIALIST_COMMANDS: dict[str, bytes] = {
    "smtp": protocols.SMTP_EHLO_COMMAND,
    "ftp": protocols.FTP_FEAT_COMMAND,
}


async def _specialist_capabilities(
    ip: str, port: int, protocol_id: str | None, *, timeout: float
) -> tuple[str, ...]:
    """The capability tokens an active specialist reads for an identified service, or ``()``. For
    SMTP this is the EHLO capability list (STARTTLS and friends); for FTP the FEAT feature list
    (AUTH TLS and friends). Sorted for a deterministic observation. An unidentified service, or one
    with no specialist, is never written to and returns ``()``."""
    command = _SPECIALIST_COMMANDS.get(protocol_id or "")
    if command is None:
        return ()
    reply = await _probe_specialist(ip, port, command, timeout=timeout)
    if protocol_id == "smtp":
        return tuple(sorted(protocols.smtp_ehlo_capabilities(reply)))
    return tuple(sorted(protocols.ftp_feat_features(reply)))


class _SnmpDatagramProtocol(asyncio.DatagramProtocol):
    """Captures the first datagram a UDP endpoint receives into a future, so one bounded SNMP round
    trip can await a single reply and then close."""

    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, _addr: object) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, _exc: Exception) -> None:
        # An ICMP port-unreachable surfaces here: it is "no SNMP answer", not an error to raise.
        if not self._future.done():
            self._future.set_result(b"")


async def _snmp_round_trip(
    ip: str, payload: bytes, *, request_id: int, timeout: float
) -> snmp.SnmpGetResponse | None:
    """Send one SNMP datagram to ``ip`` and parse the first reply within ``timeout``; ``None`` on a
    timeout, an ICMP refusal, a socket error or a reply that is not our response. Separated from
    ``_probe_snmp`` so the transport and the retry-per-community logic are each testable alone."""
    loop = asyncio.get_running_loop()
    future: asyncio.Future[bytes] = loop.create_future()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SnmpDatagramProtocol(future), remote_addr=(ip, snmp.SNMP_PORT)
        )
    except OSError:
        return None
    try:
        transport.sendto(payload)
        data = await asyncio.wait_for(future, timeout=timeout)
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return None
    finally:
        transport.close()
    if not data:
        return None
    return snmp.parse_snmp_response(data, expected_request_id=request_id)


async def _probe_snmp(ip: str, *, timeout: float) -> snmp.SnmpGetResponse | None:
    """One bounded, read-only SNMPv2c default-community probe of ``ip``: a GET for sysDescr.0 under
    each well-known default community (at most two small datagrams), returning the first accepted
    response or ``None``. A GET never changes device state and the community list is exactly the
    documented defaults, so this is discovery of a misconfiguration, not credential guessing.
    Separated out so the discover handler stays testable by monkeypatching it."""
    for community in snmp.DEFAULT_COMMUNITIES:
        request_id = secrets.randbelow(0x7FFFFFFE) + 1
        payload = snmp.build_snmp_get(community=community, request_id=request_id)
        response = await _snmp_round_trip(ip, payload, request_id=request_id, timeout=timeout)
        if response is not None and response.accepted:
            return response
    return None


def _scope_udp_hosts(scope: assessment_discover.DiscoverScope, *, cap: int) -> list[str]:
    """In-scope individual host addresses to send a UDP probe to, capped so a UDP sweep never
    outgrows the TCP sweep's own host ceiling."""
    hosts: list[str] = []
    for network in scope.networks:
        for address in network.hosts():
            ip = str(address)
            if scope.in_scope(ip):
                hosts.append(ip)
                if len(hosts) >= cap:
                    return hosts
    return hosts


async def _snmp_discover(scope: assessment_discover.DiscoverScope) -> list[dict]:
    """Probe in-scope hosts for an SNMP agent that answers a default community, when the signed job
    asked for it (``snmp.SNMP_DEFAULT_COMMUNITY_OP`` in its udp_operations). A responder becomes one
    OPEN udp/161 observation with ``protocol_id = "snmp"`` (identification IS the finding the
    ``net.snmp.default_community`` rule consumes); a non-responder is left silent, never reported as
    closed, so a UDP no-response stays indeterminate rather than an implied clean."""
    if snmp.SNMP_DEFAULT_COMMUNITY_OP not in scope.udp_operations:
        return []
    hosts = _scope_udp_hosts(scope, cap=settings.scan_max_hosts)
    if not hosts:
        return []

    # A bounded worker pool, never one task per host: a large scope would otherwise materialise
    # hundreds of thousands of tasks and sockets at once. At most `concurrency` probes are in flight.
    queue: asyncio.Queue[str] = asyncio.Queue()
    for ip in hosts:
        queue.put_nowait(ip)
    observations: list[dict] = []

    async def _worker() -> None:
        while True:
            try:
                ip = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            response = await _probe_snmp(ip, timeout=settings.scan_connect_timeout)
            if response is None:
                continue
            descr = response.sys_descr or ""
            observations.append(
                assessment_discover.service_observation(
                    address=ip,
                    port=snmp.SNMP_PORT,
                    transport="udp",
                    outcome="open",
                    protocol_id="snmp",
                    banner_sha256=(
                        hashlib.sha256(descr.encode("utf-8")).hexdigest() if descr else None
                    ),
                )
            )

    worker_count = min(max(1, _scan_limits["concurrency"]), len(hosts))
    await asyncio.gather(*(_worker() for _ in range(worker_count)))
    return observations


# Matches ares.domain.assessment.enums.NetworkUdpOperation.FULL_SWEEP byte for byte (the wire
# contract rides NetworkDiscoverTaskV1.udp_operations as plain text); the cross-repo golden-fixture
# round trip is the guard. An older agent that lacks this token simply ignores it.
_UDP_FULL_SWEEP_OP = "udp_full_sweep"


async def _udp_port_open(ip: str, port: int, *, timeout: float) -> bool:
    """Send one empty UDP datagram to ``ip:port`` and return True iff a non-empty reply arrives within
    ``timeout``. A reply proves a listener (OPEN); silence or an ICMP port-unreachable (surfaced as an
    empty result by :class:`_SnmpDatagramProtocol`) proves nothing we report, because UDP has no RST
    and ICMP is rate-limited, so a non-open port stays INDETERMINATE and is never recorded. Read-only:
    one empty datagram, no payload that could change device state."""
    loop = asyncio.get_running_loop()
    future: asyncio.Future[bytes] = loop.create_future()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SnmpDatagramProtocol(future), remote_addr=(ip, port)
        )
    except OSError:
        return False
    try:
        transport.sendto(b"")
        data = await asyncio.wait_for(future, timeout=timeout)
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return False
    finally:
        transport.close()
    return bool(data)


async def _udp_full_sweep_discover(scope: assessment_discover.DiscoverScope) -> list[dict]:
    """Exhaustive UDP port sweep, when the signed job asked for it (``_UDP_FULL_SWEEP_OP`` in its
    udp_operations): the "replicate" parity with the retiring SERVICE port-inventory lane (ARES-2249),
    whose distinctive output was the full UDP inventory. Each in-scope host is probed on every scope
    port with one empty datagram; a port that REPLIES becomes one OPEN udp observation
    (``protocol_id = None``, since an empty-probe reply identifies no protocol). A non-responder is
    left silent, never reported closed, so a UDP no-response stays indeterminate. Bounded by the same
    host cap and worker pool as the TCP/SNMP paths, so a wide scope never materialises a socket per
    (host, port) at once."""
    if _UDP_FULL_SWEEP_OP not in scope.udp_operations:
        return []
    hosts = [ip for ip in _scope_udp_hosts(scope, cap=settings.scan_max_hosts) if scope.in_scope(ip)]
    ports = list(scope.ports)
    if not hosts or not ports:
        return []

    queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
    for ip in hosts:
        for port in ports:
            queue.put_nowait((ip, port))
    observations: list[dict] = []

    async def _worker() -> None:
        while True:
            try:
                ip, port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if await _udp_port_open(ip, port, timeout=settings.scan_connect_timeout):
                observations.append(
                    assessment_discover.service_observation(
                        address=ip,
                        port=port,
                        transport="udp",
                        outcome="open",
                        protocol_id=None,
                    )
                )

    worker_count = min(max(1, _scan_limits["concurrency"]), queue.qsize())
    await asyncio.gather(*(_worker() for _ in range(worker_count)))
    return observations


async def _probe_discover_scope(scope: assessment_discover.DiscoverScope) -> list[dict] | None:
    """Probe every in-scope network over the scope's ports, returning OPEN service observations, or
    None if a pause landed first (the caller then hands the task back).

    For each OPEN service a bounded, passive banner read identifies the protocol from what the
    service EMITS (a telnet IAC negotiation, an SSH id string, an SMTP/FTP greeting), never from the
    port: a service that answers with nothing distinctive stays ``protocol_id = None`` rather than
    being guessed from the port it sits on. Every host is gated by ``scope.in_scope`` before it is
    probed or counted, so an address outside the frozen scope is never reached even if the scanner,
    handed a wider range, happened to see it."""
    observations: list[dict] = []
    for network in scope.networks:
        hits = await _unless_paused(
            asyncio.create_task(
                scan.scan_cidr(
                    str(network),
                    list(scope.ports),
                    timeout=settings.scan_connect_timeout,
                    discovery_timeout=settings.scan_discovery_timeout,
                    concurrency=_scan_limits["concurrency"],
                    max_hosts=settings.scan_max_hosts,
                    chunk_prefix=settings.scan_chunk_prefix,
                )
            )
        )
        if hits is None:
            return None
        for hit in hits:
            ip, port = hit.get("ip"), hit.get("port")
            if ip is None or port is None or not scope.in_scope(str(ip)):
                continue
            banner = await _read_banner(str(ip), int(port), timeout=settings.scan_connect_timeout)
            protocol_id = protocols.identify_protocol(banner)
            banner_sha256 = hashlib.sha256(banner).hexdigest() if banner else None
            capabilities = await _specialist_capabilities(
                str(ip), int(port), protocol_id, timeout=settings.scan_connect_timeout
            )
            observations.append(
                assessment_discover.service_observation(
                    address=str(ip),
                    port=int(port),
                    transport="tcp",
                    outcome="open",
                    protocol_id=protocol_id,
                    banner_sha256=banner_sha256,
                    capabilities=capabilities,
                )
            )
    snmp_hits = await _unless_paused(asyncio.create_task(_snmp_discover(scope)))
    if snmp_hits is None:
        return None
    observations.extend(snmp_hits)
    udp_sweep = await _unless_paused(asyncio.create_task(_udp_full_sweep_discover(scope)))
    if udp_sweep is None:
        return None
    observations.extend(udp_sweep)
    return observations


async def _resolve_hosts(hosts: tuple[str, ...]) -> dict[str, list[str]]:
    """Resolve each public-host NAME to the addresses it answers with (IPv4 and IPv6), deduped.

    One bounded ``getaddrinfo`` per host. A name that does not resolve maps to an empty list, which
    ``fold_resolved_hosts`` records as an unavailable-coverage note rather than a silent gap, and an
    IP literal resolves to itself so the caller never special-cases one. This step only resolves; the
    public-only vetting of each resolved address is the folder's job (and ``in_scope``'s belt)."""
    loop = asyncio.get_running_loop()
    resolved: dict[str, list[str]] = {}
    for host in hosts:
        try:
            infos = await loop.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError):
            resolved[host] = []
            continue
        resolved[host] = sorted({str(info[4][0]) for info in infos})
    return resolved


async def _run_assessment_discover(state: AgentState, token: str, task: dict) -> None:
    """Run one signed Network Assessment discover job: verify, re-derive scope, probe, sign, submit.

    Agent-first: the signed job is verified against the control plane's registered public keys
    BEFORE any target field is read or any socket opened, so a forged, tampered or wrong-schema job
    produces zero target activity and a typed rejection. The scope is then re-derived from the
    VERIFIED job (never ambient config), every destination gated by ``scope.in_scope``, and the
    result is signed with the agent's OWN enrolment key; the control plane verifies that signature
    and binds the result to the frozen snapshot before persisting."""
    task_id = task["id"]
    envelope = (task.get("tool_config") or {}).get("envelope")
    job = assessment.open_signed_job(
        envelope,
        public_keys=state.cp_assessment_public_keys or [],
        domain=_DISCOVER_JOB_DOMAIN,
        expected_schema=_DISCOVER_JOB_SCHEMA,
    )
    if job is None:
        # Verified BEFORE task_started and BEFORE any probe: a job the agent cannot trust is refused
        # with zero target activity. An empty key list (an agent that has not yet been told the
        # control plane's keys) fails closed here too.
        logger.warning("Refused assessment job %s: signature/schema verification failed", task_id)
        await control_plane.task_failed(
            settings, token, task_id, reason="signed assessment job failed verification"
        )
        return
    if not state.signing_key_seed:
        await control_plane.task_failed(
            settings, token, task_id, reason="agent has no signing key to sign the result"
        )
        return
    try:
        scope = assessment_discover.derive_scope(job)
    except ValueError as exc:
        logger.warning("Refused assessment job %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"scope refused: {exc}")
        return

    await control_plane.task_started(settings, token, task_id)
    try:
        # A public-host job carries NAMES; resolving and vetting them is target activity, so it runs
        # after task_started. The resolved, globally-routable addresses are folded into the scope as
        # /32|/128 networks the probe path then sweeps; refused or unresolved hosts become coverage.
        host_coverage: list[dict] = []
        if scope.target_hosts:
            resolved = await _resolve_hosts(scope.target_hosts)
            scope, host_coverage = assessment_discover.fold_resolved_hosts(scope, resolved)
        observations = await _probe_discover_scope(scope)
        if observations is None:
            logger.warning("Paused mid-discover; handing assessment task %s back.", task_id)
            await _hand_back(token, task_id)
            return
        coverage = host_coverage + [
            assessment_discover.coverage_entry(scope=str(network), state="assessed")
            for network in scope.networks
        ]
        completed_at = datetime.now(UTC).isoformat()
        result = assessment_discover.build_discover_result(
            job,
            services=observations,
            coverage=coverage,
            completed_at=completed_at,
            partial=False,
        )
        sealed = assessment.seal_result(
            result,
            schema=assessment_discover.RESULT_SCHEMA,
            seed_b64=state.signing_key_seed,
            domain=assessment_discover.RESULT_DOMAIN,
            signer_key_id=assessment.public_key_b64_from_seed(state.signing_key_seed),
        )
        await control_plane.submit_assessment_result(
            settings, token, task_id, sealed, completed_at=completed_at
        )
        logger.info(
            "Assessment discover %s: reported %d service(s) across %d network(s)",
            task_id,
            len(observations),
            len(scope.networks),
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any failure rather than dropping the task
        logger.error("Assessment discover %s failed: %s", task_id, exc)
        await control_plane.task_failed(
            settings, token, task_id, reason=f"{type(exc).__name__}: {exc}"
        )


async def _run_controlled_validation(state: AgentState, token: str, task: dict) -> None:
    """Run one control-plane-signed Controlled Validation plan: verify, bounded read-only probe, sign.

    Agent-first and minimal-impact: the inline-signed plan is verified against the control plane's
    registered keys BEFORE any endpoint field is read or any socket opened, the step's safety and
    operation classes are checked against the agent's own envelope, and the single probe runs strictly
    inside the SMALLER of the signed budget and the agent's hard local ceiling. The result is sealed
    with the agent's own enrolment key; the control plane re-verifies it, binds it to the plan it
    issued, and seals a receipt. A validator result is an OBSERVATION; it never sets a finding."""
    task_id = task["id"]
    plan = (task.get("tool_config") or {}).get("plan")
    if not assessment_validate.verify_plan(
        plan, cp_public_keys=state.cp_assessment_public_keys or []
    ):
        # Verified BEFORE task_started and BEFORE any socket: a plan the agent cannot trust is refused
        # with zero target activity. An empty key list fails closed here too.
        logger.warning("Refused validation plan %s: signature/schema verification failed", task_id)
        await control_plane.task_failed(
            settings, token, task_id, reason="signed validation plan failed verification"
        )
        return
    if not state.signing_key_seed:
        await control_plane.task_failed(
            settings, token, task_id, reason="agent has no signing key to sign the result"
        )
        return
    step = plan["steps"][0]
    if not assessment_validate.step_is_runnable(step):
        logger.warning(
            "Refused validation plan %s: step outside the minimal-impact envelope", task_id
        )
        await control_plane.task_failed(
            settings,
            token,
            task_id,
            reason="validation step is outside the agent's minimal-impact envelope",
        )
        return
    if assessment_validate.plan_is_expired(plan):
        await control_plane.task_failed(
            settings, token, task_id, reason="validation plan has expired"
        )
        return

    await control_plane.task_started(settings, token, task_id)
    try:
        budget = assessment_validate.effective_budget(step["budget"])
        started_at = datetime.now(UTC).isoformat()
        observation = await assessment_validate.probe_endpoint(step["endpoint"], budget)
        completed_at = datetime.now(UTC).isoformat()
        evidence_entry, _payload_bytes, _descriptor_bytes = assessment_validate.build_evidence(
            plan, observation, captured_at=completed_at
        )
        result = assessment_validate.build_validation_result(
            plan,
            observation=observation,
            evidence_entry=evidence_entry,
            started_at=started_at,
            completed_at=completed_at,
            budget_used={
                "requests": observation["requests"],
                "bytes_sent": observation["sent_bytes"],
                "bytes_received": observation["received_bytes"],
            },
        )
        sealed = assessment_validate.sign_validation_result(
            result, seed_b64=state.signing_key_seed
        )
        await control_plane.submit_validation_result(
            settings, token, task_id, result=sealed, completed_at=completed_at
        )
        logger.info(
            "Controlled validation %s: %s on %s:%s (outcome %s)",
            task_id,
            step["endpoint"]["protocol"],
            step["endpoint"]["address"],
            step["endpoint"]["port"],
            observation["outcome"],
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any failure rather than dropping the task
        logger.error("Controlled validation %s failed: %s", task_id, exc)
        await control_plane.task_failed(
            settings, token, task_id, reason=f"{type(exc).__name__}: {exc}"
        )


async def _run_pentest_technique(state: AgentState, token: str, task: dict) -> None:
    """Run one control-plane-signed, read-only pentest technique: verify, deny-first gate, probe, sign.

    Agent-first and read-only: the plan's own signature AND its embedded approval's signature are
    verified against the control plane's keys BEFORE any target field is read; the agent then re-runs
    its own deny-first gate (a supported read-only technique, an approval bound to the plan, an
    unexpired plan, a target that passes the immutable safety deny-list and the engagement scope). A
    gate refusal emits a signed DENIED result with zero target activity; otherwise the one bounded,
    non-destructive technique runs. The result is sealed with the agent's own key; the control plane
    re-verifies it, binds it to the plan it dispatched, and records it. Never changes target state."""
    task_id = task["id"]
    plan = (task.get("tool_config") or {}).get("plan")
    if not pentest_execute.verify_plan(plan, cp_public_keys=state.cp_assessment_public_keys or []):
        logger.warning("Refused pentest plan %s: signature/schema verification failed", task_id)
        await control_plane.task_failed(
            settings, token, task_id, reason="signed pentest plan failed verification"
        )
        return
    if not state.signing_key_seed:
        await control_plane.task_failed(
            settings, token, task_id, reason="agent has no signing key to sign the result"
        )
        return

    await control_plane.task_started(settings, token, task_id)
    try:
        started_at = datetime.now(UTC).isoformat()
        denial = pentest_execute.deny_first_reason(plan)
        if denial is not None:
            # Authentic plan, refused by the agent's own gate: record an auditable DENIED result with
            # zero target activity rather than silently failing.
            logger.warning("Pentest plan %s denied by the agent gate: %s", task_id, denial)
            observation = {"outcome": "DENIED", "summary": denial, "attempts": 0}
            completed_at = datetime.now(UTC).isoformat()
            result = pentest_execute.build_result(
                plan,
                observation,
                started_at=started_at,
                completed_at=completed_at,
                outcome="DENIED",
            )
        else:
            # A lateral-reach technique authenticates with an engagement-approved credential the agent
            # resolves from its LOCAL vault (the secret never leaves the box); every other technique
            # resolves no credential. A credential_ref the vault does not hold leaves it None, and the
            # technique then reports DENIED rather than reaching with nothing.
            credential = None
            credential_ref = plan.get("credential_ref")
            if credential_ref:
                credential = CredentialVault(settings.credential_vault_path).resolve(credential_ref)
            observation = await pentest_execute.run_technique(plan, credential=credential)
            completed_at = datetime.now(UTC).isoformat()
            result = pentest_execute.build_result(
                plan, observation, started_at=started_at, completed_at=completed_at
            )
        sealed = pentest_execute.sign_result(result, seed_b64=state.signing_key_seed)
        await control_plane.submit_pentest_result(
            settings, token, task_id, result=sealed, completed_at=completed_at
        )
        logger.info(
            "Pentest technique %s: %s on %s (outcome %s)",
            task_id,
            plan["technique_id"],
            plan["target"],
            result["outcome"],
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any failure rather than dropping the task
        logger.error("Pentest technique %s failed: %s", task_id, exc)
        await control_plane.task_failed(
            settings, token, task_id, reason=f"{type(exc).__name__}: {exc}"
        )


# The agent's HARD local ceilings for one credentialed collection: however generous the signed job's
# budget is, a read on this box never waits longer or buys more than this. The control plane signs a
# budget too (CollectBudgetV1), and the effective limit is the SMALLER of the two: the signed budget
# can only ever tighten, never loosen, the agent's own bound. So a slow or chatty device cannot hang
# the agent, and a forged-large budget cannot make it read unbounded either.
_COLLECT_TIMEOUT_S = 20.0
_COLLECT_MAX_BYTES = 2_000_000


def _effective_collect_budget(job: dict) -> tuple[float, int]:
    """(timeout_s, max_bytes) for the device read: the signed budget clamped to the agent ceilings.

    Reads ``per_command_timeout_ms`` / ``max_received_bytes`` from the verified job's budget and
    takes the smaller of each against the agent's own ceiling. A missing or malformed budget falls
    back to the ceilings, so an older control plane that signs no budget still gets a bounded read."""
    budget = job.get("budget")
    timeout_s = _COLLECT_TIMEOUT_S
    max_bytes = _COLLECT_MAX_BYTES
    if isinstance(budget, dict):
        ms = budget.get("per_command_timeout_ms")
        if isinstance(ms, int) and ms > 0:
            timeout_s = min(_COLLECT_TIMEOUT_S, ms / 1000)
        cap = budget.get("max_received_bytes")
        if isinstance(cap, int) and cap > 0:
            max_bytes = min(_COLLECT_MAX_BYTES, cap)
    return timeout_s, max_bytes


async def _collect_neighbours(job: dict, credential, config: str, timeout_s: float, max_bytes: int):
    """The device's LLDP neighbours, for the control plane's topology edges. Collected only for a
    grammar that exposes LLDP (Arista); an FRR device has no LLDP daemon, so it reports none, which
    the control plane records as an honest topology gap. A failed LLDP read is also no neighbours,
    never a guess. Reported faithfully (management interfaces included); the control plane classifies
    data-plane links apart from the shared management segment."""
    if not vendor.has_lldp(config):
        return []
    try:
        lldp_output = await ssh_collect.collect_lldp_output(
            job["target_address"], credential, timeout=timeout_s, max_bytes=max_bytes
        )
    except Exception:  # noqa: BLE001 - a failed LLDP read is an honest topology gap, not a failure
        return []
    return [
        assessment_collect.neighbour_entry(**neighbour)
        for neighbour in vendor.collect_neighbours(config, lldp_output)
    ]


def _unavailable_coverage(target: str, control_ids: list[str], reason_code: str) -> list[dict]:
    """One UNAVAILABLE coverage entry per control, so an unreadable source records an honest gap
    rather than a guessed fact for every control it was asked to collect."""
    return [
        assessment_collect.coverage_entry(
            scope=f"{target}:{cid}", state="unavailable", reason_code=reason_code
        )
        for cid in control_ids
    ]


async def _collect_network_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float, max_bytes: int
) -> tuple[list[dict], list[dict], list[dict]]:
    """The network-device tier: read ``show running-config`` ONCE, normalise each requested control
    via the vendor grammar, and read LLDP neighbours. A failed read makes every requested control
    UNAVAILABLE and yields no neighbours; a control no vendor parser supports is UNSUPPORTED."""
    target = job["target_address"]
    try:
        config = await ssh_collect.collect_running_config(
            target, credential, timeout=timeout_s, max_bytes=max_bytes
        )
    except Exception as exc:  # noqa: BLE001 - any connect/auth/read failure is honest UNAVAILABLE
        reason = f"collect_failed:{type(exc).__name__}"
        return [], _unavailable_coverage(target, control_ids, reason), []
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        fields = vendor.collect_control_fields(config, control_id)
        if fields is None:
            coverage.append(
                assessment_collect.coverage_entry(
                    scope=f"{target}:{control_id}", state="unsupported", reason_code="no_parser"
                )
            )
            continue
        controls.append(
            assessment_collect.control_facts(control_id, fields, collection_complete=True)
        )
    neighbours = await _collect_neighbours(job, credential, config, timeout_s, max_bytes)
    return controls, coverage, neighbours


async def _collect_host_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float, max_bytes: int
) -> tuple[list[dict], list[dict]]:
    """The Linux-host tier: read each host evidence source a requested control needs (``sshd -T`` for
    ``server.ssh.*``, ``sysctl -a`` for ``server.sysctl.*``) at most ONCE, then normalise each control
    from its source via the host parser. A source whose read fails (a network device has no ``sshd`` /
    ``sysctl``) makes every control reading it UNAVAILABLE, while the controls on a source that did
    read are still assessed; a control the host parser does not support is UNSUPPORTED. No neighbours:
    LLDP is a device grammar, not a host one."""
    target = job["target_address"]
    sources: dict[str, str] = {}
    failed: dict[str, str] = {}
    for source in host_tier.sources_for(control_ids):
        collect = getattr(ssh_collect, host_tier.SOURCE_READERS[source])
        try:
            sources[source] = await collect(
                target, credential, timeout=timeout_s, max_bytes=max_bytes
            )
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            failed[source] = f"collect_failed:{type(exc).__name__}"
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        # A control is UNAVAILABLE only when EVERY source it could be read from failed to read; if any
        # candidate source succeeded, the control is collected from it (a control an engine expresses
        # two ways, like a database listener, is answered by whichever engine's config is present).
        control_sources = host_tier.sources_for_control(control_id)
        if control_sources and control_sources <= failed.keys():
            coverage.append(
                assessment_collect.coverage_entry(
                    scope=f"{target}:{control_id}",
                    state="unavailable",
                    reason_code=failed[next(iter(control_sources))],
                )
            )
            continue
        fields = host_tier.collect_control_fields(sources, control_id)
        if fields is None:
            coverage.append(
                assessment_collect.coverage_entry(
                    scope=f"{target}:{control_id}", state="unsupported", reason_code="no_parser"
                )
            )
            continue
        # A baseline-comparison host control (server.localadmin.unapproved) sends the RAW observed set
        # and leaves the policy gate for the control plane to earn from the tenant baseline.
        controls.append(
            assessment_collect.control_facts(
                control_id,
                fields,
                collection_complete=True,
                include_policy_gate=not host_tier.is_baseline_control(control_id),
            )
        )
    return controls, coverage


def _append_resource_control(
    target: str,
    control_id: str,
    requested_ids: list[str],
    resource: dict,
    field_fn,
    controls: list[dict],
    coverage: list[dict],
    *,
    include_policy_gate: bool = True,
) -> None:
    """Append one control's facts (or an UNSUPPORTED coverage entry) when it was requested. Generic
    across the fetch-once tiers (Kubernetes LIST, storage management-API GET): ``field_fn`` maps the
    already-fetched resource document to the control's field dict, or ``None`` to abstain (recorded
    UNSUPPORTED). ``include_policy_gate=False`` for a baseline-comparison control, whose policy gate the
    control plane earns from the tenant baseline, not the agent."""
    if control_id not in requested_ids:
        return
    fields = field_fn(resource)
    if fields is None:
        coverage.append(
            assessment_collect.coverage_entry(
                scope=f"{target}:{control_id}", state="unsupported", reason_code="no_parser"
            )
        )
        return
    controls.append(
        assessment_collect.control_facts(
            control_id, fields, collection_complete=True, include_policy_gate=include_policy_gate
        )
    )


async def _collect_kube_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The Kubernetes API tier: authenticate to the target's API server with the ``k8s_token``
    credential and LIST read-only, normalising each requested control. A wrong credential kind (not a
    k8s_token), or a failed read (unreachable / unauthorized), makes every requested control
    UNAVAILABLE; a control the kube collector does not support is UNSUPPORTED. No SSH is opened: this
    tier talks to the API server, not a host shell."""
    target = job["target_address"]
    if credential.kind != "k8s_token":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_k8s_token"
        )
    api = kube_collect.api_for(target, credential.secret, timeout=timeout_s)
    controls: list[dict] = []
    coverage: list[dict] = []
    # Each control LISTs a different resource; fetch a resource once, only when a requested control
    # needs it, and a failed fetch makes only that resource's controls UNAVAILABLE.
    pod_ids = [cid for cid in control_ids if cid in kube_collect.POD_CONTROLS]
    if pod_ids:
        try:
            pods = await kube_collect.fetch_pods(api)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, pod_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "kubernetes.workload.privileged", pod_ids, pods,
                kube_collect.privileged_workloads_field, controls, coverage,
            )
    netpol_ids = [cid for cid in control_ids if cid in kube_collect.NETPOL_CONTROLS]
    if netpol_ids:
        try:
            netpols = await kube_collect.fetch_networkpolicies(api)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, netpol_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "kubernetes.network.no_default_deny", netpol_ids, netpols,
                kube_collect.default_deny_field, controls, coverage,
            )
    namespace_ids = [cid for cid in control_ids if cid in kube_collect.NAMESPACE_CONTROLS]
    if namespace_ids:
        try:
            namespaces = await kube_collect.fetch_namespaces(api)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, namespace_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "kubernetes.admission.pod_security_disabled", namespace_ids, namespaces,
                kube_collect.pod_security_field, controls, coverage,
            )
    # The RBAC baseline-comparison control: LIST ClusterRoleBindings and send the RAW set of named
    # principals bound to cluster-admin, with NO policy gate (include_policy_gate=False), so the
    # control plane judges "unapproved" against the tenant baseline instead of the agent guessing.
    rbac_ids = [cid for cid in control_ids if cid in kube_collect.RBAC_CONTROLS]
    if rbac_ids:
        try:
            bindings = await kube_collect.fetch_clusterrolebindings(api)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, rbac_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "kubernetes.rbac.cluster_admin_bindings", rbac_ids, bindings,
                kube_collect.cluster_admin_members_field, controls, coverage,
                include_policy_gate=False,
            )
    return controls, coverage


async def _collect_storage_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The storage-management tier: authenticate to the target array's management API with the
    ``storage_mgmt`` bearer token and GET read-only, normalising each requested control. A wrong
    credential kind (not storage_mgmt), or a failed read (unreachable / unauthorized), makes every
    requested control UNAVAILABLE; a control the storage collector does not support is UNSUPPORTED. No
    SSH is opened: this tier talks to the array's management API, not a host shell."""
    target = job["target_address"]
    if credential.kind != "storage_mgmt":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_storage_mgmt"
        )
    secret = credential.secret
    controls: list[dict] = []
    coverage: list[dict] = []
    # The five factual-absolute posture controls all read the one posture document: fetch it once, only
    # when a requested control needs it, and a failed fetch makes only those controls UNAVAILABLE.
    posture_ids = [cid for cid in control_ids if cid in storage_mgmt.POSTURE_CONTROLS]
    if posture_ids:
        try:
            posture = await storage_mgmt.fetch_posture(target, secret, timeout=timeout_s)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, posture_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "storage.mgmt.plaintext_protocol", posture_ids, posture,
                storage_mgmt.management_encryption_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.auth.mfa_not_enforced", posture_ids, posture,
                storage_mgmt.admin_mfa_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.audit.data_access_logging_disabled", posture_ids, posture,
                storage_mgmt.data_access_logging_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.snapshot.unprotected", posture_ids, posture,
                storage_mgmt.snapshot_protection_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.immutability.bypassable", posture_ids, posture,
                storage_mgmt.immutability_bypass_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.volume.encryption", posture_ids, posture,
                storage_mgmt.volume_encryption_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.replication.untrusted", posture_ids, posture,
                storage_mgmt.replication_untrusted_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.lifecycle.unsupported_firmware", posture_ids, posture,
                storage_mgmt.lifecycle_firmware_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.multipath.inconsistent_access", posture_ids, posture,
                storage_mgmt.multipath_inconsistency_field, controls, coverage,
            )
            _append_resource_control(
                target, "storage.recovery.unseparated_evidence", posture_ids, posture,
                storage_mgmt.recovery_evidence_field, controls, coverage,
            )
    # The RBAC baseline-comparison control: GET the administrators document and send the RAW observed
    # admin set, with NO policy gate (include_policy_gate=False), so the control plane judges
    # "unapproved" against the tenant baseline instead of the agent guessing.
    rbac_ids = [cid for cid in control_ids if cid in storage_mgmt.RBAC_CONTROLS]
    if rbac_ids:
        try:
            admins = await storage_mgmt.fetch_administrators(target, secret, timeout=timeout_s)
        except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
            coverage += _unavailable_coverage(
                target, rbac_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            _append_resource_control(
                target, "storage.rbac.unapproved_admins", rbac_ids, admins,
                storage_mgmt.admin_members_field, controls, coverage,
                include_policy_gate=False,
            )
    return controls, coverage


async def _collect_windows_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The Windows host tier: authenticate to the target over WinRM with the ``winrm_login`` credential
    and run ONE fixed read-only PowerShell gather, normalising each requested control from the single
    posture document it returns. A wrong credential kind (not winrm_login), or a failed read
    (unreachable / unauthorized), makes every requested control UNAVAILABLE; a control the collector
    does not support is UNSUPPORTED. No SSH is opened: this tier talks WinRM, not a host shell."""
    target = job["target_address"]
    if credential.kind != "winrm_login":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_winrm_login"
        )
    controls: list[dict] = []
    coverage: list[dict] = []
    # Every Windows control reads the one posture document: fetch it once, and a failed fetch makes
    # every requested control UNAVAILABLE.
    try:
        posture = await windows_host.fetch_posture(target, credential, timeout=timeout_s)
    except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE, not a crash
        return [], _unavailable_coverage(target, control_ids, f"collect_failed:{type(exc).__name__}")
    posture_ids = [cid for cid in control_ids if cid in windows_host.POSTURE_CONTROLS]
    if posture_ids:
        _append_resource_control(
            target, "server.remote.rdp_nla_disabled", posture_ids, posture,
            windows_host.rdp_nla_field, controls, coverage,
        )
        _append_resource_control(
            target, "server.service.smbv1_enabled", posture_ids, posture,
            windows_host.smbv1_field, controls, coverage,
        )
        _append_resource_control(
            target, "server.share.smb_signing_not_required", posture_ids, posture,
            windows_host.smb_signing_field, controls, coverage,
        )
        _append_resource_control(
            target, "server.firewall.enabled", posture_ids, posture,
            windows_host.firewall_enabled_field, controls, coverage,
        )
        _append_resource_control(
            target, "server.firewall.permissive", posture_ids, posture,
            windows_host.firewall_permissive_field, controls, coverage,
        )
    # The local-admins baseline control: send the RAW observed set with NO policy gate, so the control
    # plane diffs it against the tenant baseline (the same control, and the same wire key, as Linux).
    rbac_ids = [cid for cid in control_ids if cid in windows_host.BASELINE_CONTROLS]
    if rbac_ids:
        _append_resource_control(
            target, "server.localadmin.unapproved", rbac_ids, posture,
            windows_host.local_admins_field, controls, coverage,
            include_policy_gate=False,
        )
    return controls, coverage


async def _collect_kube_probe_controls(
    job: dict, control_ids: list[str], timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The no-credential Kubernetes PROBE tier: check whether the API server accepts the anonymous
    identity, WITHOUT any token (a GET to the API root with no Authorization header). Needs no local
    credential; a failed probe (unreachable) makes the control UNAVAILABLE."""
    target = job["target_address"]
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        try:
            if control_id == "kubernetes.api.anonymous":
                enabled = await kube_collect.fetch_anonymous_auth(target, timeout=timeout_s)
                fields = kube_collect.anonymous_auth_field(enabled)
            elif control_id == "kubernetes.kubelet.unauthenticated":
                enabled = await kube_collect.fetch_kubelet_anonymous(target, timeout=timeout_s)
                fields = kube_collect.kubelet_anonymous_field(enabled)
            else:
                fields = None
        except Exception as exc:  # noqa: BLE001 - a failed probe is honest UNAVAILABLE
            coverage += _unavailable_coverage(target, [control_id], f"probe_failed:{type(exc).__name__}")
            continue
        _record_control(target, control_id, fields, controls, coverage)
    return controls, coverage


async def _collect_db_query_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The database-query tier: open ONE read-only TLS SQL session to the target with the ``db_login``
    reader credential, run a fixed catalog query, and normalise each requested control. A wrong
    credential kind (not db_login), or a failed connect/query, makes every requested control
    UNAVAILABLE; a control this tier does not support is UNSUPPORTED. One fixed query, no arbitrary
    SQL, no row sampling."""
    target = job["target_address"]
    if credential.kind != "db_login":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_db_login"
        )
    # Fetch each read-only query at most once, and only when a requested control needs it. A query that
    # fails marks the controls that depend on it UNAVAILABLE, while controls on a query that succeeded
    # are still assessed.
    extension_names: list[str] | None = None
    ext_failed: str | None = None
    if "database.extension.dangerous_enabled" in control_ids:
        try:
            extension_names = await db_query.fetch_extension_names(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any failure is honest UNAVAILABLE
            ext_failed = f"collect_failed:{type(exc).__name__}"
    version_num: object = None
    version_failed: str | None = None
    if "database.lifecycle.unsupported_engine" in control_ids:
        try:
            version_num = await db_query.fetch_server_version_num(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any failure is honest UNAVAILABLE
            version_failed = f"collect_failed:{type(exc).__name__}"
    settings: object = None
    settings_failed: str | None = None
    if "database.config.baseline_drift" in control_ids:
        try:
            settings = await db_query.fetch_security_settings(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any failure is honest UNAVAILABLE
            settings_failed = f"collect_failed:{type(exc).__name__}"
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        if control_id == "database.extension.dangerous_enabled":
            if ext_failed:
                coverage.append(
                    assessment_collect.coverage_entry(
                        scope=f"{target}:{control_id}", state="unavailable", reason_code=ext_failed
                    )
                )
                continue
            fields = db_query.dangerous_extensions_field(extension_names)
        elif control_id == "database.lifecycle.unsupported_engine":
            if version_failed:
                coverage.append(
                    assessment_collect.coverage_entry(
                        scope=f"{target}:{control_id}",
                        state="unavailable",
                        reason_code=version_failed,
                    )
                )
                continue
            fields = db_query.engine_eol_field(version_num)
        elif control_id == "database.config.baseline_drift":
            if settings_failed:
                coverage.append(
                    assessment_collect.coverage_entry(
                        scope=f"{target}:{control_id}",
                        state="unavailable",
                        reason_code=settings_failed,
                    )
                )
                continue
            fields = db_query.security_settings_field(settings)
        else:
            fields = None
        if fields is None:
            coverage.append(
                assessment_collect.coverage_entry(
                    scope=f"{target}:{control_id}", state="unsupported", reason_code="no_parser"
                )
            )
            continue
        # A baseline-comparison control (database.config.baseline_drift) sends the RAW observed set
        # and leaves the policy gate for the control plane to earn from the tenant baseline.
        controls.append(
            assessment_collect.control_facts(
                control_id,
                fields,
                collection_complete=True,
                include_policy_gate=control_id not in db_query.BASELINE_CONTROLS,
            )
        )
    return controls, coverage


def _record_control(
    target: str,
    control_id: str,
    fields: dict | None,
    controls: list[dict],
    coverage: list[dict],
    *,
    include_policy_gate: bool = True,
) -> None:
    """Append a control's facts, or an UNSUPPORTED coverage entry when the parser abstained (``fields``
    is ``None``). ``include_policy_gate=False`` for a baseline-comparison control, whose policy gate the
    control plane earns from the tenant baseline rather than the agent asserting it."""
    if fields is None:
        coverage.append(
            assessment_collect.coverage_entry(
                scope=f"{target}:{control_id}", state="unsupported", reason_code="no_parser"
            )
        )
        return
    controls.append(
        assessment_collect.control_facts(
            control_id, fields, collection_complete=True, include_policy_gate=include_policy_gate
        )
    )


async def _collect_mysql_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The MySQL/MariaDB query tier: open ONE read-only TLS session with the ``mysql_login`` reader
    credential, run a fixed account query, and normalise each requested control. A wrong credential
    kind, or a failed connect/query, makes every requested control UNAVAILABLE; a control this tier
    does not support is UNSUPPORTED."""
    target = job["target_address"]
    if credential.kind != "mysql_login":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_mysql_login"
        )
    try:
        usernames = await mysql_query.fetch_usernames(target, credential, timeout=timeout_s)
    except Exception as exc:  # noqa: BLE001 - any connect/auth/query failure is honest UNAVAILABLE
        return [], _unavailable_coverage(
            target, control_ids, f"collect_failed:{type(exc).__name__}"
        )
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        fields = (
            mysql_query.default_accounts_field(usernames)
            if control_id == "database.auth.default_accounts"
            else None
        )
        _record_control(target, control_id, fields, controls, coverage)
    return controls, coverage


async def _collect_vsphere_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The virtualization (vSphere) tier: log in to the target vCenter/ESXi endpoint over TLS with the
    ``vsphere_login`` reader credential, read a host property, and normalise each requested control. A
    wrong credential kind (not vsphere_login), or a failed login/read, makes every requested control
    UNAVAILABLE; a control this tier does not support is UNSUPPORTED."""
    target = job["target_address"]
    if credential.kind != "vsphere_login":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_vsphere_login"
        )
    # Read each vSphere property only when a requested control needs it, once; a failed read makes
    # only that property's controls UNAVAILABLE.
    lockdown_modes: object = None
    lockdown_failed: str | None = None
    if "virtualization.host.lockdown_disabled" in control_ids:
        try:
            lockdown_modes = await vsphere_collect.fetch_host_lockdown_modes(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any login/read failure is honest UNAVAILABLE
            lockdown_failed = f"collect_failed:{type(exc).__name__}"
    promiscuous_readings: object = None
    promiscuous_failed: str | None = None
    if "virtualization.network.promiscuous_allowed" in control_ids:
        try:
            promiscuous_readings = await vsphere_collect.fetch_promiscuous_readings(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any login/read failure is honest UNAVAILABLE
            promiscuous_failed = f"collect_failed:{type(exc).__name__}"
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        if control_id == "virtualization.host.lockdown_disabled":
            if lockdown_failed:
                coverage += _unavailable_coverage(target, [control_id], lockdown_failed)
                continue
            fields = vsphere_collect.host_lockdown_field(lockdown_modes)
        elif control_id == "virtualization.network.promiscuous_allowed":
            if promiscuous_failed:
                coverage += _unavailable_coverage(target, [control_id], promiscuous_failed)
                continue
            fields = vsphere_collect.promiscuous_allowed_field(promiscuous_readings)
        else:
            fields = None
        _record_control(target, control_id, fields, controls, coverage)
    return controls, coverage


async def _collect_ldap_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The identity (LDAP) tier: bind to the target domain controller over LDAPS with the ``ldap_bind``
    reader credential, run a scoped read-only search per control, and normalise each. A wrong
    credential kind (not ldap_bind), or a failed bind/search, makes that search's controls UNAVAILABLE;
    a control this tier does not support is UNSUPPORTED."""
    target = job["target_address"]
    if credential.kind != "ldap_bind":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_ldap_bind"
        )
    controls: list[dict] = []
    coverage: list[dict] = []
    delegation_ids = [cid for cid in control_ids if cid in ldap_query.DELEGATION_CONTROLS]
    if delegation_ids:
        try:
            delegation_uac = await ldap_query.fetch_delegation_uac(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any bind/search failure is honest UNAVAILABLE
            coverage += _unavailable_coverage(
                target, delegation_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            for control_id in delegation_ids:
                fields = (
                    ldap_query.unconstrained_delegation_field(delegation_uac)
                    if control_id == "identity.delegation.unconstrained"
                    else None
                )
                _record_control(target, control_id, fields, controls, coverage)
    krbtgt_ids = [cid for cid in control_ids if cid in ldap_query.KRBTGT_CONTROLS]
    if krbtgt_ids:
        try:
            pwdlastset = await ldap_query.fetch_krbtgt_pwdlastset(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any bind/search failure is honest UNAVAILABLE
            coverage += _unavailable_coverage(
                target, krbtgt_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            now = datetime.now(UTC)
            for control_id in krbtgt_ids:
                fields = (
                    ldap_query.krbtgt_age_field(pwdlastset, now)
                    if control_id == "identity.krbtgt.rotation_stale"
                    else None
                )
                _record_control(target, control_id, fields, controls, coverage)
    stale_ids = [cid for cid in control_ids if cid in ldap_query.STALE_CONTROLS]
    if stale_ids:
        try:
            lastlogon = await ldap_query.fetch_privileged_lastlogon(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any bind/search failure is honest UNAVAILABLE
            coverage += _unavailable_coverage(
                target, stale_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            now = datetime.now(UTC)
            for control_id in stale_ids:
                fields = (
                    ldap_query.inactive_privileged_field(lastlogon, now)
                    if control_id == "identity.stale.privileged_principals"
                    else None
                )
                _record_control(target, control_id, fields, controls, coverage)
    repl_ids = [cid for cid in control_ids if cid in ldap_query.REPLICATION_CONTROLS]
    if repl_ids:
        try:
            replication_sd = await ldap_query.fetch_replication_sd(
                target, credential, timeout=timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - any bind/search failure is honest UNAVAILABLE
            coverage += _unavailable_coverage(
                target, repl_ids, f"collect_failed:{type(exc).__name__}"
            )
        else:
            for control_id in repl_ids:
                fields = (
                    ldap_query.replication_trustees_field(replication_sd)
                    if control_id == "identity.replication.unapproved"
                    else None
                )
                # baseline-comparison: leave the policy gate for the control plane to earn.
                _record_control(target, control_id, fields, controls, coverage, include_policy_gate=False)
    return controls, coverage


def _partition_host_tiers(
    control_ids: list[str], *, is_winrm: bool
) -> tuple[list[str], list[str]]:
    """Split the host controls between the SSH (Linux) and WinRM (Windows) tiers by credential kind,
    returning ``(host_ids, windows_ids)``.

    A `server.*` control is read over SSH or WinRM depending on the job's credential. The one control
    both tiers serve, `server.localadmin.unapproved`, is routed by that kind: to the Windows tier for a
    winrm_login job, to the SSH host tier otherwise, so it never gets double coverage. A Windows-only
    control always goes to the Windows tier, which reports UNAVAILABLE for a non-winrm credential
    (honest: a Windows control needs a Windows credential)."""
    host_ids = [
        cid
        for cid in control_ids
        if host_tier.serves(cid) and not (is_winrm and windows_host.serves(cid))
    ]
    windows_ids = [
        cid
        for cid in control_ids
        if windows_host.serves(cid) and (is_winrm or not host_tier.serves(cid))
    ]
    return host_ids, windows_ids


async def _collect_controls(
    job: dict, control_ids: list[str], credential
) -> tuple[list[dict], list[dict], list[dict]]:
    """Normalise each requested control from its evidence source, and read the device's neighbours.
    Returns (controls, coverage, neighbours).

    A collect job's controls are partitioned by evidence source: a host control is read over SSH from
    the host's own config, a ``kubernetes.*`` control from the API server (token-authenticated LIST),
    every other control from the device running-config. Each transport is opened at most once and only
    when a control needs it, so a host-only job never dials for a running-config it would not use. No
    local credential makes every CREDENTIALED control UNAVAILABLE (honest coverage), never a guess;
    an unauthenticated PROBE control (the anonymous-auth check) runs with no credential."""
    target = job["target_address"]
    timeout_s, max_bytes = _effective_collect_budget(job)
    controls: list[dict] = []
    coverage: list[dict] = []
    neighbours: list[dict] = []
    # Unauthenticated probe controls run WITHOUT a credential and are not subject to the no-credential
    # gate below.
    probe_ids = [cid for cid in control_ids if kube_collect.probes(cid)]
    if probe_ids:
        probe_controls, probe_coverage = await _collect_kube_probe_controls(job, probe_ids, timeout_s)
        controls += probe_controls
        coverage += probe_coverage
    credentialed_ids = [cid for cid in control_ids if not kube_collect.probes(cid)]
    if not credentialed_ids:
        return controls, coverage, neighbours
    if credential is None:
        coverage += _unavailable_coverage(target, credentialed_ids, "no_local_credential")
        return controls, coverage, neighbours
    control_ids = credentialed_ids
    host_ids, windows_ids = _partition_host_tiers(
        control_ids, is_winrm=credential.kind == "winrm_login"
    )
    kube_ids = [cid for cid in control_ids if kube_collect.serves(cid)]
    db_query_ids = [cid for cid in control_ids if db_query.serves(cid)]
    ldap_ids = [cid for cid in control_ids if ldap_query.serves(cid)]
    vsphere_ids = [cid for cid in control_ids if vsphere_collect.serves(cid)]
    mysql_ids = [cid for cid in control_ids if mysql_query.serves(cid)]
    backup_ids = [cid for cid in control_ids if backup_collect.serves(cid)]
    storage_ids = [cid for cid in control_ids if storage_mgmt.serves(cid)]
    mail_dns_ids = [cid for cid in control_ids if mail_dns.serves(cid)]
    network_ids = [
        cid
        for cid in control_ids
        if not host_tier.serves(cid)
        and not kube_collect.serves(cid)
        and not db_query.serves(cid)
        and not ldap_query.serves(cid)
        and not vsphere_collect.serves(cid)
        and not mysql_query.serves(cid)
        and not backup_collect.serves(cid)
        and not storage_mgmt.serves(cid)
        and not windows_host.serves(cid)
        and not mail_dns.serves(cid)
    ]
    if network_ids:
        net_controls, net_coverage, net_neighbours = await _collect_network_controls(
            job, network_ids, credential, timeout_s, max_bytes
        )
        controls += net_controls
        coverage += net_coverage
        neighbours += net_neighbours
    if host_ids:
        host_controls, host_coverage = await _collect_host_controls(
            job, host_ids, credential, timeout_s, max_bytes
        )
        controls += host_controls
        coverage += host_coverage
    if kube_ids:
        kube_controls, kube_coverage = await _collect_kube_controls(
            job, kube_ids, credential, timeout_s
        )
        controls += kube_controls
        coverage += kube_coverage
    if db_query_ids:
        db_controls, db_coverage = await _collect_db_query_controls(
            job, db_query_ids, credential, timeout_s
        )
        controls += db_controls
        coverage += db_coverage
    if ldap_ids:
        ldap_controls, ldap_coverage = await _collect_ldap_controls(
            job, ldap_ids, credential, timeout_s
        )
        controls += ldap_controls
        coverage += ldap_coverage
    if vsphere_ids:
        vsphere_controls, vsphere_coverage = await _collect_vsphere_controls(
            job, vsphere_ids, credential, timeout_s
        )
        controls += vsphere_controls
        coverage += vsphere_coverage
    if mysql_ids:
        mysql_controls, mysql_coverage = await _collect_mysql_controls(
            job, mysql_ids, credential, timeout_s
        )
        controls += mysql_controls
        coverage += mysql_coverage
    if backup_ids:
        backup_controls, backup_coverage = await _collect_backup_controls(
            job, backup_ids, credential, timeout_s
        )
        controls += backup_controls
        coverage += backup_coverage
    if storage_ids:
        storage_controls, storage_coverage = await _collect_storage_controls(
            job, storage_ids, credential, timeout_s
        )
        controls += storage_controls
        coverage += storage_coverage
    if windows_ids:
        windows_controls, windows_coverage = await _collect_windows_controls(
            job, windows_ids, credential, timeout_s
        )
        controls += windows_controls
        coverage += windows_coverage
    if mail_dns_ids:
        mail_dns_controls, mail_dns_coverage = await _collect_mail_dns_controls(
            job, mail_dns_ids, credential, timeout_s, max_bytes
        )
        controls += mail_dns_controls
        coverage += mail_dns_coverage
    return controls, coverage, neighbours


async def _collect_mail_dns_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float, max_bytes: int
) -> tuple[list[dict], list[dict]]:
    """The mail-domain DNS tier: derive the mail host's domain from its Postfix ``main.cf`` (read over
    SSH, the same evidence the host tier uses), then resolve that domain's SPF / DMARC TXT records and
    normalise each requested control. No credential beyond the SSH login that reads the config; the DNS
    records are public. A host with no Postfix config (no derivable domain), or a read that fails,
    makes every requested control UNAVAILABLE."""
    target = job["target_address"]
    try:
        main_cf = await ssh_collect.collect_postfix_main_cf(
            target, credential, timeout=timeout_s, max_bytes=max_bytes
        )
    except Exception as exc:  # noqa: BLE001 - a failed read is honest UNAVAILABLE
        return [], _unavailable_coverage(target, control_ids, f"collect_failed:{type(exc).__name__}")
    domain = mail_dns.domain_from_postfix(main_cf)
    if not domain:
        return [], _unavailable_coverage(target, control_ids, "no_mail_domain_in_config")
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        try:
            if control_id == "mail.spf.not_enforced":
                fields = mail_dns.spf_field(await mail_dns.fetch_spf_txt(domain, timeout=timeout_s))
            elif control_id == "mail.dmarc.not_enforced":
                fields = mail_dns.dmarc_field(
                    await mail_dns.fetch_dmarc_txt(domain, timeout=timeout_s)
                )
            elif control_id == "mail.mtasts.not_enforced":
                published, mode = await mail_dns.fetch_mtasts_posture(domain, timeout=timeout_s)
                fields = mail_dns.mtasts_field(published, mode)
            else:
                fields = None
        except Exception as exc:  # noqa: BLE001 - a failed resolve is honest UNAVAILABLE
            coverage += _unavailable_coverage(target, [control_id], f"dns_failed:{type(exc).__name__}")
            continue
        _record_control(target, control_id, fields, controls, coverage)
    return controls, coverage


async def _collect_backup_controls(
    job: dict, control_ids: list[str], credential, timeout_s: float
) -> tuple[list[dict], list[dict]]:
    """The backup-repository tier: open an S3/object-lock client to the target object store with the
    ``s3_login`` reader access key, read each bucket's object-lock + encryption posture, and normalise
    each requested control. A wrong credential kind (not s3_login), or a failed connect/list, makes
    every requested control UNAVAILABLE; a control this tier does not support is UNSUPPORTED."""
    target = job["target_address"]
    if credential.kind != "s3_login":
        return [], _unavailable_coverage(
            target, control_ids, "wrong_credential_kind:expected_s3_login"
        )
    try:
        posture = await backup_collect.fetch_bucket_posture(target, credential, timeout=timeout_s)
    except Exception as exc:  # noqa: BLE001 - any connect/list failure is honest UNAVAILABLE
        return [], _unavailable_coverage(
            target, control_ids, f"collect_failed:{type(exc).__name__}"
        )
    controls: list[dict] = []
    coverage: list[dict] = []
    for control_id in control_ids:
        if control_id == "backup.repository.immutable":
            fields = backup_collect.repository_immutable_field(posture)
        elif control_id == "backup.data.unencrypted":
            fields = backup_collect.backup_encrypted_field(posture)
        else:
            fields = None
        _record_control(target, control_id, fields, controls, coverage)
    return controls, coverage


async def _run_assessment_collect(state: AgentState, token: str, task: dict) -> None:
    """Run one signed credentialed COLLECT job: verify, resolve the LOCAL credential, read the
    device config read-only, normalise to facts, sign and submit.

    Agent-first: the signed job is verified against the control plane's keys BEFORE any field is
    read or any session opened. The credential is resolved from the agent's OWN vault (the secret
    never leaves the box); a reference the vault does not hold yields an honest UNAVAILABLE rather
    than a failure. The result is signed with the agent's enrolment key."""
    task_id = task["id"]
    envelope = (task.get("tool_config") or {}).get("envelope")
    job = assessment.open_signed_job(
        envelope,
        public_keys=state.cp_assessment_public_keys or [],
        domain=assessment_collect.JOB_DOMAIN,
        expected_schema=assessment_collect.JOB_SCHEMA,
    )
    if job is None:
        logger.warning("Refused collect job %s: signature/schema verification failed", task_id)
        await control_plane.task_failed(
            settings, token, task_id, reason="signed collect job failed verification"
        )
        return
    if not state.signing_key_seed:
        await control_plane.task_failed(
            settings, token, task_id, reason="agent has no signing key to sign the result"
        )
        return
    try:
        control_ids = assessment_collect.require_fields(job)
    except ValueError as exc:
        logger.warning("Refused collect job %s: %s", task_id, exc)
        await control_plane.task_failed(settings, token, task_id, reason=f"malformed job: {exc}")
        return

    credential = CredentialVault(settings.credential_vault_path).resolve(job["credential_ref"])
    await control_plane.task_started(settings, token, task_id)
    try:
        capture = await pcap_capture.start([job["target_address"]])
        try:
            controls, coverage, neighbours = await _collect_controls(
                job, control_ids, credential
            )
        finally:
            pcap_bytes = (await capture.stop()) if capture is not None else None
        completed_at = datetime.now(UTC).isoformat()
        result = assessment_collect.build_collect_result(
            job, controls=controls, coverage=coverage, neighbours=neighbours,
            completed_at=completed_at, partial=not controls,
        )
        sealed = assessment.seal_result(
            result,
            schema=assessment_collect.RESULT_SCHEMA,
            seed_b64=state.signing_key_seed,
            domain=assessment_collect.RESULT_DOMAIN,
            signer_key_id=assessment.public_key_b64_from_seed(state.signing_key_seed),
        )
        await control_plane.submit_assessment_result(
            settings, token, task_id, sealed, completed_at=completed_at
        )
        await _upload_assessment_pcap(
            state, token, task_id, job, pcap_bytes=pcap_bytes, captured_at=completed_at
        )
        logger.info(
            "Assessment collect %s: %d control(s), %d coverage gap(s), %d neighbour(s) on %s",
            task_id, len(controls), len(coverage), len(neighbours), job["target_address"],
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - report any failure rather than dropping the task
        logger.error("Assessment collect %s failed: %s", task_id, exc)
        await control_plane.task_failed(
            settings, token, task_id, reason=f"{type(exc).__name__}: {exc}"
        )


async def _upload_assessment_pcap(
    state: AgentState,
    token: str,
    task_id: str,
    job: dict,
    *,
    pcap_bytes: bytes | None,
    captured_at: str,
) -> None:
    """Best-effort: seal and upload a captured pcap as a ``packet_capture`` artifact.

    Never raises, so a capture or upload hiccup cannot fail an assessment that already reported its
    result. Does nothing when capture was disabled or produced no bytes (the common path)."""
    if not pcap_bytes or not state.signing_key_seed:
        return
    try:
        descriptor = assessment_artifact.build_artifact_descriptor(
            job,
            kind=assessment_artifact.KIND_PACKET_CAPTURE,
            body=pcap_bytes,
            captured_at=captured_at,
        )
        sealed = assessment.seal_result(
            descriptor,
            schema=assessment_artifact.ARTIFACT_SCHEMA,
            seed_b64=state.signing_key_seed,
            domain=assessment_artifact.ARTIFACT_DOMAIN,
            signer_key_id=assessment.public_key_b64_from_seed(state.signing_key_seed),
        )
        await control_plane.submit_assessment_artifact(
            settings,
            token,
            task_id,
            descriptor_envelope=sealed,
            body=pcap_bytes,
            content_type="application/vnd.tcpdump.pcap",
        )
        logger.info(
            "Assessment collect %s: uploaded a %d-byte agent-origin packet capture",
            task_id,
            len(pcap_bytes),
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - the pcap is best-effort evidence, never the assessment
        logger.warning(
            "Assessment collect %s: pcap upload failed (%s); continuing",
            task_id,
            type(exc).__name__,
        )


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
            "Automatic rescans turned off from the dashboard: keeping the networks already found "
            "and not probing again until they are turned back on."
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


def _apply_cp_assessment_keys(value: object, *, state: AgentState) -> None:
    """Store the control plane's assessment signing public keys, as a register/heartbeat reported.

    Only a list of strings counts. A response without the field (a control plane older than it)
    changes nothing, so the agent keeps verifying against the last set it was told, and a key
    rotation that reaches the fleet on the next beat replaces the set. Persisted with the identity
    so a restart can verify a job before its first successful beat.
    """
    if not isinstance(value, list) or not all(isinstance(k, str) for k in value):
        return
    if value == state.cp_assessment_public_keys:
        return
    state.cp_assessment_public_keys = value
    _persist(state)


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


async def _probe_reachable(state: AgentState, tunnel: TunnelManager | None, *, scope: str) -> None:
    """One pass of reachability discovery: publish the answer and store it with the identity.

    The attempt is stamped whether or not it worked, so a probe that keeps failing is retried on the
    refresh interval rather than on every tick (see agent.reach_schedule).
    """
    try:
        networks: list[str] | None = await _resolve_networks()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - a failed re-detect keeps the previous answer
        logger.debug("reachability re-detection failed: %s", exc)
        networks = None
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

    Unless the dashboard's "Rescan automatically" setting is off. Then the first answer is the only
    one: it is stored with the identity and reused on every restart, so an estate that does not want
    its private space probed every six hours gets one probe, at install, and no more. When to look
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
    if state.auto_rescan_on or stored is None:
        logger.info(
            "Discovering reachable networks in the background (routes, neighbours%s).",
            ", and a probe of private space" if settings.reach_probe else "",
        )
        await _probe_reachable(state=state, tunnel=tunnel, scope=scope)
    else:
        logger.info(
            "Automatic rescans are off: reusing the %d reachable network(s) found earlier rather "
            "than probing again.",
            len(stored),
        )
    interval = settings.reach_refresh_seconds
    if interval <= 0:
        return  # a single pass was asked for: the first answer is the only answer
    while True:
        delay = reach_schedule.probe_delay(
            auto_rescan=state.auto_rescan_on,
            has_result=state.stored_detection(scope) is not None,
            probed_at=state.reach_probed_at,
            now=time.time(),
            interval=interval,
        )
        if delay == 0:
            await _probe_reachable(state=state, tunnel=tunnel, scope=scope)
            continue
        tick = _cadence["heartbeat"]
        await asyncio.sleep(tick if delay is None else min(delay, tick))


async def _work_through(state: AgentState, token: str, tasks: list[dict]) -> None:
    """Run a polled batch in order. A poll claims several tasks at once, so a pause can land with
    some not yet started: those go straight back rather than sitting out their lease."""
    for task in tasks:
        if _paused.is_set():
            await _hand_back(token, task["id"])
            continue
        await _run_task(token, task, state=state)


async def _poll_loop(state: AgentState) -> None:
    failures = 0
    while True:
        # a paused agent asks for nothing; the control plane holds its tasks until Resume.
        if not _paused.is_set():
            try:
                tasks = await control_plane.poll_tasks(settings, state.agent_token or "")
                if failures:
                    logger.info("Task polling recovered after %d failed attempt(s).", failures)
                    failures = 0
                _record_contact()  # a successful poll is also live contact with Ares
                await _work_through(state, state.agent_token or "", tasks)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - keep polling through any transient error
                failures += 1
                _log_repeated_failure("task poll", failures, exc)
        await asyncio.sleep(_cadence["poll"])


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
