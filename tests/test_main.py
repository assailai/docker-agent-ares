"""Control-plane loop resilience and which identity a start serves under: failure logging is
visible but never spammy, the agent only claims to be online once a beat is accepted (and under
the name ares actually holds for it), a sustained authorization failure re-enrolls
(non-destructively) instead of 401-looping forever or stranding a healthy agent on a spent
one-time token, and a re-install handed a *different* registration token enrolls under it rather
than silently going on as the agent it already was."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
from pydantic import SecretStr

from agent import main
from agent.kubeinfo import KubernetesEvidence
from agent.state import AgentState, fingerprint, load_state, save_state


def test_repeated_failure_logging_escalates_then_quiets(caplog: pytest.LogCaptureFixture) -> None:
    # the first failure and every tenth are WARNING (visible at the default INFO level) so a
    # sustained outage is never silent; the noisy middle stays DEBUG so a flaky minute does not
    # flood the log.
    exc = RuntimeError("boom")
    with caplog.at_level(logging.DEBUG, logger="ares.agent"):
        _log_repeated_failure = main._log_repeated_failure
        _log_repeated_failure("heartbeat", 1, exc)
        _log_repeated_failure("heartbeat", 5, exc)
        _log_repeated_failure("heartbeat", 10, exc)

    by_message = {record.getMessage(): record.levelno for record in caplog.records}
    assert by_message["heartbeat failing (attempt 1): boom"] == logging.WARNING
    assert by_message["heartbeat failed (attempt 5): boom"] == logging.DEBUG
    assert by_message["heartbeat failing (attempt 10): boom"] == logging.WARNING


def test_a_timeout_is_named_rather_than_logged_blank(caplog: pytest.LogCaptureFixture) -> None:
    # given httpx's timeouts, which carry no message (str() is ""), as a slow network raises them
    # when the agent logs a failed heartbeat
    with caplog.at_level(logging.DEBUG, logger="ares.agent"):
        main._log_repeated_failure("heartbeat", 1, httpx.ConnectTimeout(""))
        main._log_repeated_failure("heartbeat", 2, httpx.ReadTimeout(""))

    # then the line names what happened instead of ending in nothing (ARES-1725)
    messages = [record.getMessage() for record in caplog.records]
    assert "heartbeat failing (attempt 1): ConnectTimeout" in messages
    assert "heartbeat failed (attempt 2): ReadTimeout" in messages


def _unauthorized() -> httpx.HTTPStatusError:
    request = httpx.Request("POST", "http://ares.example/api/v1/agent/heartbeat")
    response = httpx.Response(401, request=request)
    return httpx.HTTPStatusError("401", request=request, response=response)


@pytest.fixture(autouse=True)
def _fresh_pause_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    # an asyncio.Event binds to the first loop that waits on it, and every test runs its own loop,
    # so the agent's pause signal is made fresh for each one (and starts unpaused).
    monkeypatch.setattr(main, "_paused", asyncio.Event())
    # and every test starts against a control plane that has not said it can filter a poll
    monkeypatch.setitem(main._probe_poll, "on", False)


@pytest.fixture
def _instant_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strip the real delays / sampling out of the heartbeat loop so it iterates instantly."""
    monkeypatch.setattr(main, "read_cpu_percent", lambda: 0.0)
    monkeypatch.setattr(main, "read_memory_percent", lambda: 0.0)

    async def _no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)


@pytest.mark.usefixtures("_instant_loop")
async def test_heartbeat_reenrolls_after_sustained_unauthorized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Every beat is rejected: after the threshold the loop raises _AuthInvalidated so run()
    # can drop the stale identity, rather than logging "unauthorized" forever.
    calls = {"n": 0}

    async def _always_401(*_args: object, **_kwargs: object) -> dict:
        calls["n"] += 1
        raise _unauthorized()

    monkeypatch.setattr(main.control_plane, "heartbeat", _always_401)

    state = AgentState(agent_id="agent-1", agent_token="dead-token")
    with pytest.raises(main._AuthInvalidated):
        await main._heartbeat_loop(state, Mock())

    assert calls["n"] == main._REENROLL_AFTER_UNAUTHORIZED


def _scripted_heartbeat(beats: list[object]):
    """A control_plane.heartbeat stub that plays `beats` in order (an Exception is raised,
    a dict is returned), then ends the otherwise-infinite loop with CancelledError."""

    async def _heartbeat(*_args: object, **_kwargs: object) -> dict:
        if not beats:
            raise asyncio.CancelledError
        beat = beats.pop(0)
        if isinstance(beat, Exception):
            raise beat
        assert isinstance(beat, dict)
        return beat

    return _heartbeat


@pytest.mark.usefixtures("_instant_loop")
async def test_transient_unauthorized_recovers_without_reenroll(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # A couple of 401s below the threshold, then a good beat, must NOT tear the agent down:
    # the streak resets and the agent simply announces it is online.
    beats: list[object] = [_unauthorized(), _unauthorized(), {"heartbeat_interval_seconds": 30}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))

    state = AgentState(agent_id="agent-1", agent_token="good-token")
    with caplog.at_level(logging.INFO, logger="ares.agent"):
        with pytest.raises(asyncio.CancelledError):
            await main._heartbeat_loop(state, Mock())

    messages = [record.getMessage() for record in caplog.records]
    assert any("Agent online" in message for message in messages)


@pytest.mark.usefixtures("_instant_loop")
async def test_online_is_announced_only_after_a_beat_is_accepted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # The first call is rejected; "Agent online" must not appear until a beat is accepted, so
    # the log never claims the agent is up while its credentials are in fact being refused.
    beats: list[object] = [_unauthorized(), {"heartbeat_interval_seconds": 30}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))

    state = AgentState(agent_id="agent-1", agent_token="good-token")
    with caplog.at_level(logging.INFO, logger="ares.agent"):
        with pytest.raises(asyncio.CancelledError):
            await main._heartbeat_loop(state, Mock())

    messages = [record.getMessage() for record in caplog.records]
    online_index = next(i for i, m in enumerate(messages) if "Agent online" in m)
    unauthorized_index = next(i for i, m in enumerate(messages) if "unauthorized" in m)
    # the first 401 was reported, and "online" was announced strictly after it (never upfront).
    assert unauthorized_index < online_index


@pytest.mark.usefixtures("_instant_loop")
async def test_two_unauthorized_below_threshold_does_not_reenroll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The boundary: with the threshold at 3, two consecutive 401s must NOT raise. We feed
    # exactly two 401s then end the loop, and assert no _AuthInvalidated escaped.
    assert main._REENROLL_AFTER_UNAUTHORIZED == 3
    beats: list[object] = [_unauthorized(), _unauthorized()]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))

    state = AgentState(agent_id="agent-1", agent_token="good-token")
    with pytest.raises(asyncio.CancelledError):  # the loop ends, never raising _AuthInvalidated
        await main._heartbeat_loop(state, Mock())


async def test_reenroll_returns_new_state_when_token_is_still_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The kept-volume case: ARES_TOKEN is unused, so re-enrollment succeeds and yields a new
    # identity for the caller to adopt.
    fresh = AgentState(agent_id="new", agent_token="agtk-new")

    async def _register(_state: AgentState, _networks: list[str]) -> AgentState:
        return fresh

    monkeypatch.setattr(main, "_register", _register)
    assert await main._reenroll(["10.0.0.0/24"]) is fresh


async def test_reenroll_returns_none_when_token_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    # Decommissioned / healthy-transient case: the one-time token is already used, so re-enroll
    # fails and returns None. The caller must keep the existing credentials, not strand them.
    async def _register(_state: AgentState, _networks: list[str]) -> AgentState:
        raise main.control_plane.RegistrationRejected("already used")

    monkeypatch.setattr(main, "_register", _register)
    assert await main._reenroll(["10.0.0.0/24"]) is None


async def test_reenroll_returns_none_when_ares_is_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _register(_state: AgentState, _networks: list[str]) -> AgentState:
        raise httpx.ConnectError("no route")

    monkeypatch.setattr(main, "_register", _register)
    assert await main._reenroll(["10.0.0.0/24"]) is None


async def test_run_adopts_a_fresh_identity_on_reenroll(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    # End-to-end of the self-heal orchestration in run(): _serve raises _AuthInvalidated once,
    # run() re-enrolls and resumes serving with the NEW state (not the stale one), and never
    # exits the process to do it.
    stale = AgentState(agent_id="stale", agent_token="agtk-stale")
    fresh = AgentState(agent_id="fresh", agent_token="agtk-fresh")
    served: list[AgentState] = []

    async def _enroll(_networks: list[str]) -> AgentState:
        return stale

    async def _serve(state: AgentState, _tunnel: object) -> None:
        served.append(state)
        if len(served) == 1:
            raise main._AuthInvalidated
        raise asyncio.CancelledError  # stop the otherwise-infinite outer loop

    async def _reenroll(_networks: list[str]) -> AgentState:
        return fresh

    class _FakeTunnel:
        def __init__(self, *_args: object, **_kwargs: object) -> None: ...

        def stop(self) -> None: ...

    monkeypatch.setattr(main, "_enroll", _enroll)
    monkeypatch.setattr(main, "_serve", _serve)
    monkeypatch.setattr(main, "_reenroll", _reenroll)
    monkeypatch.setattr(main, "TunnelManager", _FakeTunnel)
    monkeypatch.setattr(main, "tunnel_url", lambda url: url)
    monkeypatch.setattr(main.netdetect, "detect_networks", lambda: ["10.0.0.0/24"])
    monkeypatch.setattr(main.settings, "token", SecretStr("ares_agt_fresh"))
    monkeypatch.setattr(main.settings, "insecure", False)
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)

    with pytest.raises(asyncio.CancelledError):
        await main.run()

    # served the stale identity first, then the freshly re-enrolled one.
    assert served == [stale, fresh]


# --- scan task orchestration: progress + live streaming + auto-scope ----------------------------


async def test_run_task_reports_progress_and_streams_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    # _run_task must feed scan_cidr's callbacks straight to the control plane: percentages via
    # progress posts, and discovered hosts streamed as they are found, with the authoritative full
    # list sent on completion.
    started: list[str] = []
    progress: list[tuple[int, list[dict] | None]] = []
    completed: list[list[dict]] = []
    host = {"ip": "10.0.0.5", "port": 80, "service": "http", "protocol": "tcp", "evidence": "x"}

    async def _task_started(_s, _t, task_id):
        started.append(task_id)

    async def _task_progress(_s, _t, _task_id, *, percent, discovered_hosts=None, **_kw):
        progress.append((percent, discovered_hosts))

    async def _task_completed(_s, _t, _task_id, hosts, **_kw):
        completed.append(hosts)

    async def _fake_scan(cidr, ports, **kwargs):
        assert ports == [80]  # tool_config.ports is honoured
        await kwargs["on_progress"](50)
        await kwargs["on_hosts"]([host])
        await kwargs["on_progress"](100)
        return [host]

    monkeypatch.setattr(main.control_plane, "task_started", _task_started)
    monkeypatch.setattr(main.control_plane, "task_progress", _task_progress)
    monkeypatch.setattr(main.control_plane, "task_completed", _task_completed)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)

    await main._run_task(
        "tok",
        {"id": "t1", "target_network": "10.0.0.0/24", "tool_config": {"ports": [80]}},
    )

    assert started == ["t1"]
    assert completed == [[host]]
    percents = [p for p, _ in progress]
    assert 50 in percents and 100 in percents
    assert any(hosts == [host] for _, hosts in progress)  # a chunk was streamed live


async def test_run_task_survives_a_failed_progress_post(monkeypatch: pytest.MonkeyPatch) -> None:
    # a dropped progress post is best-effort: it must never fail the scan or block completion.
    completed: list[list[dict]] = []

    async def _ok(*_a, **_k):
        return None

    async def _boom(*_a, **_k):
        raise RuntimeError("network blip")

    async def _task_completed(_s, _t, _task_id, hosts, **_kw):
        completed.append(hosts)

    async def _fake_scan(cidr, ports, **kwargs):
        await kwargs["on_progress"](25)  # this post raises, and must be swallowed
        return []

    monkeypatch.setattr(main.control_plane, "task_started", _ok)
    monkeypatch.setattr(main.control_plane, "task_progress", _boom)
    monkeypatch.setattr(main.control_plane, "task_completed", _task_completed)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)

    await main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})

    assert completed == [[]]  # completed cleanly despite the progress post blowing up


async def test_run_task_fails_without_a_target_network(monkeypatch: pytest.MonkeyPatch) -> None:
    failed: list[str] = []

    async def _task_failed(_s, _t, _task_id, reason):
        failed.append(reason)

    async def _should_not_run(*_a, **_k):
        raise AssertionError("scan must not start without a target network")

    monkeypatch.setattr(main.control_plane, "task_failed", _task_failed)
    monkeypatch.setattr(main.scan, "scan_cidr", _should_not_run)

    await main._run_task("tok", {"id": "t1"})

    assert failed == ["missing target_network"]


# --- task types: the agent runs the types it knows and fails the rest (ARES-2634) ---------------


async def test_a_task_type_this_build_does_not_run_is_failed_and_never_scanned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failed: list[str] = []
    started: list[str] = []

    async def _task_failed(_s, _t, _task_id, reason):
        failed.append(reason)

    async def _task_started(_s, _t, task_id):
        started.append(task_id)

    async def _should_not_run(*_a, **_k):
        raise AssertionError("a task of an unknown type must never be swept as a scan")

    monkeypatch.setattr(main.control_plane, "task_failed", _task_failed)
    monkeypatch.setattr(main.control_plane, "task_started", _task_started)
    monkeypatch.setattr(main.scan, "scan_cidr", _should_not_run)
    monkeypatch.setattr(main.network_survey, "run_survey", _should_not_run)

    await main._run_task(
        "tok", {"id": "t1", "task_type": "udp_sweep", "target_network": "10.0.0.0/24"}
    )

    assert started == []
    assert len(failed) == 1
    assert "does not run 'udp_sweep' tasks" in failed[0]
    assert main.settings.agent_version in failed[0]


@pytest.mark.parametrize("task_type", [None, "local_network_scan"])
async def test_a_scan_task_is_still_a_scan_with_or_without_its_type(
    monkeypatch: pytest.MonkeyPatch, task_type: str | None
) -> None:
    scanned: list[str] = []

    async def _fake_scan(cidr, _ports, **_kwargs):
        scanned.append(cidr)
        return []

    monkeypatch.setattr(main.control_plane, "task_started", _noop)
    monkeypatch.setattr(main.control_plane, "task_completed", _noop)
    monkeypatch.setattr(main.control_plane, "task_progress", _noop)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)
    task = {"id": "t1", "target_network": "10.0.0.0/24"}
    if task_type is not None:
        task["task_type"] = task_type

    await main._run_task("tok", task)

    assert scanned == ["10.0.0.0/24"]


@dataclass
class _SurveyPosts:
    started: list[str] = field(default_factory=list)
    completed: list[tuple[list[dict], dict | None]] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    released: list[str] = field(default_factory=list)
    progress: list[int] = field(default_factory=list)
    #: the probe bodies of completed probe tasks, kept apart from the survey completions above
    probes: list[dict] = field(default_factory=list)


def _survey_posts(monkeypatch: pytest.MonkeyPatch) -> _SurveyPosts:
    posts = _SurveyPosts()

    async def _started(_s, _t, task_id):
        posts.started.append(task_id)

    async def _completed(_s, _t, _task_id, hosts, *, host_evidence=None, survey=None, probe=None):
        if probe is not None:
            posts.probes.append(probe)
            return
        posts.completed.append((hosts, survey))

    async def _failed(_s, _t, _task_id, reason):
        posts.failed.append(reason)

    async def _released(*, settings, token, task_id):
        posts.released.append(task_id)

    async def _progress(_s, _t, _task_id, *, percent, **_kw):
        posts.progress.append(percent)

    monkeypatch.setattr(main.control_plane, "task_started", _started)
    monkeypatch.setattr(main.control_plane, "task_completed", _completed)
    monkeypatch.setattr(main.control_plane, "task_failed", _failed)
    monkeypatch.setattr(main.control_plane, "task_released", _released)
    monkeypatch.setattr(main.control_plane, "task_progress", _progress)
    return posts


def _survey_task(survey: object) -> dict:
    return {
        "id": "s1",
        "task_type": "network_survey",
        "target_network": "10.5.0.0/24",
        "tool_config": {"survey": survey},
    }


async def test_a_survey_task_runs_the_survey_and_reports_it_in_the_complete_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = _survey_posts(monkeypatch)
    seen: dict[str, object] = {}

    async def _fake_survey(request, **kwargs):
        seen.update(kwargs, request=request)
        kwargs["on_progress"](40)
        return main.network_survey.NetworkSurveyResult(hosts_scanned=254)

    monkeypatch.setattr(main.network_survey, "run_survey", _fake_survey)
    monkeypatch.setattr(main.settings, "networks", "")

    await main._run_task("tok", _survey_task({"cidrs": ["10.5.0.0/24"], "budget_seconds": 600}))

    assert posts.started == ["s1"]
    assert posts.failed == []
    ((hosts, survey),) = posts.completed
    assert hosts == []  # ares settles a survey from its result alone, never the inventory
    assert survey is not None and survey["hosts_scanned"] == 254 and survey["version"] == 1
    assert seen["authorize"] is main._authorized_target  # the scan task's own scope rule
    assert seen["reach_ceiling"] is None  # no ARES_NETWORKS, no ceiling beyond private space
    assert seen["request"].budget_seconds == 600


async def test_a_survey_holds_must_not_reach_ranges_to_ares_networks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _survey_posts(monkeypatch)
    seen: dict[str, object] = {}

    async def _fake_survey(_request, **kwargs):
        seen.update(kwargs)
        return main.network_survey.NetworkSurveyResult()

    monkeypatch.setattr(main.network_survey, "run_survey", _fake_survey)
    monkeypatch.setattr(main.settings, "networks", "10.5.0.0/16, not-a-cidr")

    await main._run_task("tok", _survey_task({"cidrs": ["10.5.0.0/24"]}))

    assert seen["reach_ceiling"] == [ipaddress.ip_network("10.5.0.0/16")]


def test_an_ares_networks_with_nothing_parseable_is_an_empty_ceiling_not_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main.settings, "networks", "nope")
    assert main._operator_ceiling() == []
    monkeypatch.setattr(main.settings, "networks", "")
    assert main._operator_ceiling() is None


async def test_a_survey_this_agent_will_not_run_fails_before_it_starts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = _survey_posts(monkeypatch)

    async def _should_not_run(*_a, **_k):
        raise AssertionError("a survey that failed validation must never run")

    monkeypatch.setattr(main.network_survey, "run_survey", _should_not_run)

    await main._run_task("tok", _survey_task({"cidrs": ["8.8.8.0/24"]}))

    assert posts.started == []
    assert len(posts.failed) == 1
    assert posts.failed[0].startswith("bad survey: cidrs")
    assert "not an internal range" in posts.failed[0]


async def test_a_survey_that_raises_is_reported_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = _survey_posts(monkeypatch)

    async def _boom(*_a, **_k):
        raise RuntimeError("resolver exploded")

    monkeypatch.setattr(main.network_survey, "run_survey", _boom)

    await main._run_task("tok", _survey_task({"cidrs": ["10.5.0.0/24"]}))

    assert posts.started == ["s1"]
    assert posts.failed == ["RuntimeError: resolver exploded"]
    assert posts.completed == []


async def test_a_pause_mid_survey_hands_the_task_back(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = _survey_posts(monkeypatch)
    surveying, cancelled = asyncio.Event(), []

    async def _never_ending(*_a, **_k):
        surveying.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    monkeypatch.setattr(main.network_survey, "run_survey", _never_ending)

    running = asyncio.create_task(main._run_task("tok", _survey_task({"cidrs": ["10.5.0.0/24"]})))
    await surveying.wait()
    main._paused.set()
    await running

    assert cancelled == [True]
    assert posts.released == ["s1"]
    assert posts.completed == [] and posts.failed == []


async def test_a_survey_end_to_end_reports_the_range_it_refused_and_sweeps_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # the real survey, with the sweep's connect scripted: nothing leaves the box
    posts = _survey_posts(monkeypatch)
    probed: list[tuple[str, int]] = []

    async def _connect(ip: str, port: int, _timeout: float) -> str:
        probed.append((ip, port))
        return "open" if (ip, port) == ("10.5.0.1", 80) else "down"

    monkeypatch.setattr(main.scan, "_connect", _connect)
    monkeypatch.setattr(main.settings, "networks", "10.5.0.0/16")
    monkeypatch.setattr(main.settings, "identify", False)  # no PTR or NetBIOS from a test

    await main._run_task(
        "tok", _survey_task({"cidrs": ["10.5.0.0/30", "10.6.0.0/30"], "tcp_ports": [80]})
    )

    ((_, survey),) = posts.completed
    assert survey is not None
    assert list(survey["refused_cidrs"]) == ["10.6.0.0/30"]
    assert "ARES_NETWORKS" in survey["refused_cidrs"]["10.6.0.0/30"]
    assert [(h["ip"], h["open"]) for h in survey["hosts"]] == [("10.5.0.1", [80])]
    assert {ip for ip, _ in probed} == {"10.5.0.1", "10.5.0.2"}


# --- probe tasks and the probe lane (ARES-2635) --------------------------------------------------


def _probe_task(probe: object, task_id: str = "p1") -> dict:
    return {"id": task_id, "task_type": "network_probe", "tool_config": {"probe": probe}}


_PROBE = {
    "probe_id": "probe-1",
    "hosts": ["10.5.0.10"],
    "tcp_ports": [445],
    "assessed": ["10.5.0.0/24"],
    "budget_seconds": 30,
}


async def test_a_probe_task_runs_the_probe_and_reports_it_in_the_complete_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = _survey_posts(monkeypatch)
    seen: dict[str, object] = {}

    async def _fake_probe(request, **kwargs):
        seen.update(kwargs, request=request)
        return main.network_probe.NetworkProbeResult(probe_id=request.probe_id)

    monkeypatch.setattr(main.network_probe, "run_probe", _fake_probe)
    monkeypatch.setattr(main.settings, "networks", "")

    await main._run_task("tok", _probe_task(_PROBE))

    assert posts.started == ["p1"]
    assert posts.failed == [] and posts.completed == []
    assert posts.probes == [
        {"version": 1, "probe_id": "probe-1", "tcp": [], "udp": [], "refused": []}
    ]
    assert seen["authorize"] is main._authorized_target  # the scan task's own scope rule
    assert seen["ceiling"] is None


async def test_a_probe_this_agent_will_not_run_fails_before_it_starts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = _survey_posts(monkeypatch)

    async def _should_not_run(*_a, **_k):
        raise AssertionError("a probe that failed validation must never run")

    monkeypatch.setattr(main.network_probe, "run_probe", _should_not_run)

    too_many = [f"10.5.0.{i}" for i in range(17)]
    await main._run_task("tok", _probe_task({**_PROBE, "hosts": too_many}))

    assert posts.started == []
    assert len(posts.failed) == 1 and posts.failed[0].startswith("bad probe: hosts")


async def test_a_probe_that_raises_is_reported_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = _survey_posts(monkeypatch)

    async def _boom(*_a, **_k):
        raise RuntimeError("socket table full")

    monkeypatch.setattr(main.network_probe, "run_probe", _boom)

    await main._run_task("tok", _probe_task(_PROBE))

    assert posts.failed == ["RuntimeError: socket table full"]
    assert posts.probes == []


async def test_a_pause_mid_probe_hands_the_task_back(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = _survey_posts(monkeypatch)
    probing, cancelled = asyncio.Event(), []

    async def _never_ending(*_a, **_k):
        probing.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    monkeypatch.setattr(main.network_probe, "run_probe", _never_ending)

    running = asyncio.create_task(main._run_task("tok", _probe_task(_PROBE)))
    await probing.wait()
    main._paused.set()
    await running

    assert cancelled == [True]
    assert posts.released == ["p1"]
    assert posts.probes == [] and posts.failed == []


@pytest.mark.usefixtures("_instant_loop")
async def test_the_heartbeat_follows_whether_the_control_plane_can_filter_a_poll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[bool] = []
    tunnel = Mock()
    tunnel.sync.side_effect = lambda *_a, **_k: seen.append(main._probe_poll["on"])
    beats: list[object] = [{"probe_poll": True}, {"probe_poll": "yes"}, {"probe_poll": True}, {}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))

    with pytest.raises(asyncio.CancelledError):
        await main._heartbeat_loop(AgentState(agent_id="agent-1", agent_token="tok"), tunnel)

    # only a real true turns it on, and a beat without the field turns it off again
    assert seen == [True, False, True, False]


async def _until(condition: Callable[[], object], *, timeout: float = 3.0) -> None:
    """Wait, on the real clock, until ``condition()`` holds."""
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "timed out waiting"
        await asyncio.sleep(0.001)


@dataclass
class _Polls:
    """What each poll asked for, and whether the survey was running when it asked."""

    calls: list[tuple[str | None, bool]] = field(default_factory=list)


def _lane_world(
    monkeypatch: pytest.MonkeyPatch, *, batches: list[list[dict]], filtered: list[list[dict]]
) -> tuple[_SurveyPosts, _Polls, asyncio.Event, dict[str, bool]]:
    """A control plane that hands out ``batches`` on ordinary polls and ``filtered`` on probe-only
    polls, a survey that runs until released, and a probe that answers at once."""
    posts = _survey_posts(monkeypatch)
    polls = _Polls()
    release = asyncio.Event()
    state = {"surveying": False}

    async def _poll(_s, _t, *, task_type=None):
        polls.calls.append((task_type, state["surveying"]))
        source = filtered if task_type else batches
        return source.pop(0) if source else []

    async def _survey(_request, **_kwargs):
        state["surveying"] = True
        try:
            await release.wait()
        finally:
            state["surveying"] = False
        return main.network_survey.NetworkSurveyResult()

    async def _probe(request, **_kwargs):
        return main.network_probe.NetworkProbeResult(probe_id=request.probe_id)

    monkeypatch.setattr(main.control_plane, "poll_tasks", _poll)
    monkeypatch.setattr(main.network_survey, "run_survey", _survey)
    monkeypatch.setattr(main.network_probe, "run_probe", _probe)
    monkeypatch.setattr(main.settings, "networks", "")
    monkeypatch.setitem(main._cadence, "poll", 0.001)
    return posts, polls, release, state


async def test_a_probe_is_claimed_and_run_while_a_survey_is_in_progress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a control plane that can filter, a survey in hand and a probe queued behind it
    main._probe_poll["on"] = True
    posts, polls, release, state = _lane_world(
        monkeypatch,
        batches=[[_survey_task({"cidrs": ["10.5.0.0/24"]})]],
        filtered=[[], [_probe_task(_PROBE)]],
    )
    contacts: list[bool] = []
    monkeypatch.setattr(main, "_record_contact", lambda: contacts.append(state["surveying"]))

    loop = asyncio.create_task(main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok")))
    try:
        await _until(lambda: posts.probes)

        # then the probe is done while the survey still runs
        assert state["surveying"] and posts.completed == []
        release.set()
        await _until(lambda: posts.completed)
    finally:
        loop.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loop

    assert posts.probes[0]["probe_id"] == "probe-1"
    # while the survey ran, every poll asked for probes only, and each one fed the watchdog
    assert polls.calls[0] == (None, False)
    assert all(task_type == "network_probe" for task_type, running in polls.calls if running)
    assert sum(contacts) >= 2


async def test_against_an_older_control_plane_nothing_is_claimed_while_a_survey_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a control plane that never said probe_poll
    posts, polls, release, state = _lane_world(
        monkeypatch, batches=[[_survey_task({"cidrs": ["10.5.0.0/24"]})]], filtered=[]
    )

    loop = asyncio.create_task(main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok")))
    try:
        await _until(lambda: state["surveying"])
        await asyncio.sleep(0.05)  # many poll intervals

        # then the loop waits on the survey exactly as it always has, asking for nothing
        assert polls.calls == [(None, False)]
        release.set()
        await _until(lambda: len(polls.calls) > 1)
    finally:
        loop.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loop

    assert all(task_type is None for task_type, _ in polls.calls)
    assert len(posts.completed) == 1


async def test_a_probe_in_an_ordinary_poll_runs_in_its_own_lane_beside_the_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given one ordinary poll that hands out a survey and a probe together, on an older control
    # plane whose batch runs inline
    posts, _polls, release, state = _lane_world(
        monkeypatch,
        batches=[[_survey_task({"cidrs": ["10.5.0.0/24"]}), _probe_task(_PROBE)]],
        filtered=[],
    )

    loop = asyncio.create_task(main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok")))
    try:
        await _until(lambda: posts.probes)
        assert state["surveying"]  # the probe did not wait for the survey
        release.set()
        await _until(lambda: posts.completed)
    finally:
        loop.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loop


async def test_other_work_a_filtered_poll_returns_runs_after_the_batch_in_hand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    main._probe_poll["on"] = True
    ran: list[str] = []
    release = asyncio.Event()

    async def _poll(_s, _t, *, task_type=None):
        if task_type is None and not ran:
            return [{"id": "t1", "target_network": "10.0.0.0/24"}]
        if task_type:
            return [{"id": "t2", "target_network": "10.0.1.0/24"}]  # ignoring the filter
        return []

    async def _run_task(_token: str, task: dict) -> None:
        ran.append(task["id"])
        if task["id"] == "t1":
            await release.wait()

    monkeypatch.setattr(main.control_plane, "poll_tasks", _poll)
    monkeypatch.setattr(main, "_run_task", _run_task)
    monkeypatch.setitem(main._cadence, "poll", 0.001)

    loop = asyncio.create_task(main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok")))
    try:
        await _until(lambda: ran == ["t1"])
        await asyncio.sleep(0.02)
        assert ran == ["t1"]  # never two batches at once
        release.set()
        await _until(lambda: "t2" in ran)
    finally:
        loop.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await loop

    assert ran[:2] == ["t1", "t2"]


async def test_a_background_batch_that_fails_is_reported_like_a_failed_poll(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    main._probe_poll["on"] = True
    batches = [[{"id": "t1", "target_network": "10.0.0.0/24"}]]

    async def _poll(_s, _t, *, task_type=None):
        return batches.pop(0) if batches and task_type is None else []

    async def _run_task(_token: str, _task: dict) -> None:
        raise RuntimeError("complete post refused")

    monkeypatch.setattr(main.control_plane, "poll_tasks", _poll)
    monkeypatch.setattr(main, "_run_task", _run_task)
    monkeypatch.setitem(main._cadence, "poll", 0.001)

    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        loop = asyncio.create_task(
            main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok"))
        )
        try:
            await _until(lambda: "complete post refused" in caplog.text)
        finally:
            loop.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await loop

    assert "task poll failing (attempt 1): complete post refused" in caplog.text


async def test_a_pause_hands_back_the_running_probe_and_those_waiting_for_the_lane(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = _survey_posts(monkeypatch)
    probing = asyncio.Event()
    calls: list[str] = []

    async def _stuck(request, **_kwargs):
        calls.append(request.probe_id)
        probing.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(main.network_probe, "run_probe", _stuck)
    monkeypatch.setattr(main.settings, "networks", "")
    lanes = main._Lanes("tok")

    lanes.start_probes([_probe_task(_PROBE, "p1"), _probe_task(_PROBE, "p2")])
    await probing.wait()
    main._paused.set()
    await _until(lambda: len(posts.released) == 2)
    await lanes.close()

    assert calls == ["probe-1"]  # one probe at a time: the second never started
    assert posts.released == ["p1", "p2"]


async def test_a_probe_claimed_again_while_this_agent_holds_it_runs_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list[str] = []
    release = asyncio.Event()

    async def _run_task(_token: str, task: dict) -> None:
        ran.append(task["id"])
        await release.wait()

    monkeypatch.setattr(main, "_run_task", _run_task)
    lanes = main._Lanes("tok")

    lanes.start_probes([_probe_task(_PROBE, "p1")])
    lanes.start_probes([_probe_task(_PROBE, "p1")])
    await _until(lambda: ran)
    release.set()
    await lanes.close()

    assert ran == ["p1"]


# --- scan scope: the agent checks the destination it was told to scan ---------------------------
#
# the agent is the last thing between an instruction and a customer's network, so it re-checks the
# target itself instead of trusting that whoever queued the task got it right. An authenticated
# instruction is still just an instruction.


async def _noop(*_args: object, **_kwargs: object) -> None:
    return None


@dataclass
class _TaskOutcome:
    """What a scan task actually did, as the control plane and the scanner saw it."""

    started: list[str] = field(default_factory=list)
    scanned: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def _scope_probe(monkeypatch: pytest.MonkeyPatch) -> _TaskOutcome:
    """Record whether a task started, what it scanned, and why it was refused."""
    seen = _TaskOutcome()

    async def _task_started(_s: object, _t: object, task_id: str) -> None:
        seen.started.append(task_id)

    async def _task_failed(_s: object, _t: object, _task_id: str, reason: str) -> None:
        seen.failed.append(reason)

    async def _fake_scan(cidr: str, _ports: list[int], **_kwargs: object) -> list[dict]:
        seen.scanned.append(cidr)
        return []

    monkeypatch.setattr(main.control_plane, "task_started", _task_started)
    monkeypatch.setattr(main.control_plane, "task_failed", _task_failed)
    monkeypatch.setattr(main.control_plane, "task_completed", _noop)
    monkeypatch.setattr(main.control_plane, "task_progress", _noop)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)
    return seen


@pytest.mark.parametrize(
    "target",
    [
        "10.0.1.0/24",  # exactly the approved network
        "10.0.1.64/26",  # a subnet of it
        "10.0.1.7/32",  # a single host inside it
    ],
)
async def test_run_task_scans_a_target_inside_ares_networks(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24")

    await main._run_task("tok", {"id": "t1", "target_network": target})

    assert seen.failed == []
    assert seen.started == ["t1"]
    assert seen.scanned


@pytest.mark.parametrize(
    "target",
    [
        pytest.param("10.0.0.0/16", id="supernet"),
        pytest.param("10.0.0.0/23", id="supernet-that-merely-contains-it"),
        pytest.param("10.0.0.0/8", id="whole-private-block"),
        pytest.param("192.168.1.0/24", id="unrelated-private"),
        pytest.param("203.0.113.0/24", id="public"),
        pytest.param("127.0.0.0/8", id="loopback"),
        pytest.param("169.254.0.0/16", id="link-local"),
    ],
)
async def test_run_task_refuses_a_target_outside_ares_networks(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    """Containment, not overlap: a supernet of an approved network asks for everything else in it
    too, so merely overlapping is not close enough."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24")

    await main._run_task("tok", {"id": "t1", "target_network": target})

    assert seen.scanned == []
    assert seen.started == []  # never reported as begun, because it never began
    assert len(seen.failed) == 1
    assert "scope refused" in seen.failed[0]
    assert "ARES_NETWORKS" in seen.failed[0]


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ("not-a-cidr", "does not appear to be"),
        ("10.0.0.0/33", "does not appear to be"),
        ("::/0", "only IPv4"),
        ("fd00::/8", "only IPv4"),
        ("0.0.0.0/0", "whole address space"),
    ],
)
async def test_run_task_refuses_a_target_that_is_never_a_scope(
    monkeypatch: pytest.MonkeyPatch, target: str, reason: str
) -> None:
    """Malformed, IPv6 and the default route are refused whether or not ARES_NETWORKS is set: there
    is no configuration under which they are a scan scope. The scanner would reject the first two
    itself, but only after the task had been marked started."""
    for networks in ("10.0.1.0/24", ""):
        seen = _scope_probe(monkeypatch)
        monkeypatch.setattr(main.settings, "networks", networks)

        await main._run_task("tok", {"id": "t1", "target_network": target})

        assert seen.scanned == []
        assert seen.started == []
        assert reason in seen.failed[0]


async def test_run_task_survives_a_typo_in_ares_networks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ARES_NETWORKS is a free-form string, so one bad entry in a list of three must not take the
    other two down with it. run() names the bad entry at startup instead."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24, oops, 192.168.5.0/24")

    await main._run_task("tok", {"id": "t1", "target_network": "192.168.5.128/25"})

    assert seen.scanned == ["192.168.5.128/25"]


@pytest.mark.parametrize(
    "networks",
    [
        pytest.param("oops", id="one-junk-entry"),
        pytest.param("10.0.0/24", id="cidr-missing-an-octet"),
        pytest.param("oops, also-oops", id="all-entries-junk"),
    ],
)
async def test_run_task_refuses_everything_when_ares_networks_parses_to_nothing(
    monkeypatch: pytest.MonkeyPatch, networks: str
) -> None:
    """The dangerous half of tolerating typos. Dropping bad entries one at a time is a kindness,
    but dropping the last one would leave `if ceiling` false and hand the agent right back the
    unenforced behaviour this check exists to remove - an operator who asked for a ceiling and
    fat-fingered it would get no ceiling and no refusal. So an ARES_NETWORKS that yields nothing
    fails closed instead of falling back to auto-detect."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", networks)

    await main._run_task("tok", {"id": "t1", "target_network": "203.0.113.0/24"})

    assert seen.scanned == []
    assert seen.started == []
    assert "none of it parses as a CIDR" in seen.failed[0]


def test_startup_calls_a_wholly_broken_ares_networks_an_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A partly-bad value is a warning; a wholly-bad one stops the agent scanning at all, so it
    gets reported at ERROR rather than buried at the same level as a single dropped entry."""
    monkeypatch.setattr(main.settings, "networks", "oops, also-oops")
    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        main._warn_unparseable_networks()

    assert caplog.records[0].levelno == logging.ERROR
    assert "refuse all of them" in caplog.records[0].getMessage()


def test_startup_names_an_unparseable_ares_networks_entry(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24, oops")
    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        main._warn_unparseable_networks()

    assert "'oops'" in caplog.records[0].getMessage()


@pytest.fixture(autouse=True)
def _scope_bound_default() -> Iterator[None]:
    """Stand in for what ``run`` does before serving: seed the scan ceiling.

    ``_scope_bound`` is module state ``run`` seeds from the networks the agent registers with and
    discovery widens afterwards. Every task test here targets private space, so seed the private
    space; the tests that are ABOUT the ceiling set it themselves. Restored after each test, so
    nothing leaks into the next one.
    """
    before = list(main._scope_bound["networks"])
    main._scope_bound["networks"] = [
        ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ]
    yield
    main._scope_bound["networks"] = before


def _detected(monkeypatch: pytest.MonkeyPatch, networks: list[str]) -> None:
    """Put ``networks`` where a reachability answer would, bound and reported alike."""
    monkeypatch.setitem(main._reachable, "networks", networks)
    parsed, _ = main._parse_networks(networks)
    monkeypatch.setitem(main._scope_bound, "networks", parsed)


async def test_run_task_refuses_a_target_outside_the_detected_scope(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Without ARES_NETWORKS the ceiling is what this agent worked out for itself, and it is a
    ceiling rather than a warning. It used to scan and log, so the task issuer alone decided what
    a default-configured agent reached: a public /24, 169.254.0.0/16 or a /1 were all scannable
    by asking. The union of everything detected since start cannot narrow, which is what made the
    old objection to enforcing it go away."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "")
    _detected(monkeypatch, ["10.0.0.0/8"])

    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        await main._run_task("tok", {"id": "t1", "target_network": "203.0.113.0/24"})

    assert seen.scanned == []
    assert len(seen.failed) == 1  # refused, and reported as failed exactly once
    assert "scope refused" in seen.failed[0]
    warning = caplog.records[0].getMessage()
    assert "outside every network this agent detected" in warning
    assert "ARES_NETWORKS" in warning  # and says how to widen it on purpose


async def test_run_task_is_quiet_about_a_target_it_detected(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "")
    _detected(monkeypatch, ["10.0.0.0/8"])

    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        await main._run_task("tok", {"id": "t1", "target_network": "10.4.0.0/24"})

    assert seen.scanned == ["10.4.0.0/24"]
    assert caplog.records == []


async def test_run_task_refuses_everything_before_the_bound_is_seeded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """``run`` seeds the bound from the networks it registers with, before any task can arrive, so
    an empty one means this process has not got that far. Refuse rather than scan: "we have not
    worked out our own scope yet" is not a reason to accept whatever is sent."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "")
    _detected(monkeypatch, [])

    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        await main._run_task("tok", {"id": "t1", "target_network": "10.4.0.0/24"})

    assert seen.scanned == []
    assert "no network of its own yet" in caplog.records[0].getMessage()


async def test_the_scan_ceiling_only_ever_widens(monkeypatch: pytest.MonkeyPatch) -> None:
    """A re-detect that loses a network must not refuse a task for one it found earlier: that
    crossing is exactly why this was advisory before."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "")
    _detected(monkeypatch, [])
    main._widen_scope_bound(["10.4.0.0/24"])
    main._widen_scope_bound(["192.168.5.0/24"])  # a later answer that dropped 10.4

    await main._run_task("tok", {"id": "t1", "target_network": "10.4.0.0/24"})
    await main._run_task("tok", {"id": "t2", "target_network": "192.168.5.0/24"})

    assert seen.scanned == ["10.4.0.0/24", "192.168.5.0/24"]


async def test_run_task_reports_a_refusal_exactly_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """One auditable failure and zero scan calls, so a denial reads unambiguously in the dashboard
    and cannot be mistaken for a scan that found nothing."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24")

    await main._run_task("tok", {"id": "t1", "target_network": "203.0.113.0/24"})

    assert len(seen.failed) == 1
    assert seen.scanned == []


async def test_run_task_keeps_refusing_a_redelivered_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A retry is not a second opinion. Redelivering the same task must not eventually run it."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24")
    task = {"id": "t1", "target_network": "203.0.113.0/24"}

    for _ in range(3):
        await main._run_task("tok", task)

    assert seen.scanned == []
    assert len(seen.failed) == 3


async def test_run_task_scans_the_normalized_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A host bit set in the task ("10.0.1.7/24") is scanned as its network either way, since the
    scanner normalizes internally. Passing the normalized form on makes the logs say so too."""
    seen = _scope_probe(monkeypatch)
    monkeypatch.setattr(main.settings, "networks", "10.0.1.0/24")

    await main._run_task("tok", {"id": "t1", "target_network": "10.0.1.7/24"})

    assert seen.scanned == ["10.0.1.0/24"]


async def test_run_advertises_auto_scoped_networks(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    # with ARES_NETWORKS unset, run() advertises whatever netdetect.scan_targets resolves for the
    # configured scope -- the operator never has to type a CIDR.
    #
    # Pinned to "supernet16" rather than left on the default. The default is now "reachable", which
    # goes on to read the kernel's routing table and probe private space, so on the default this
    # would sweep the machine running the tests for minutes. That is the behaviour the next test
    # covers, with the probe patched out.
    captured: dict[str, list[str]] = {}

    async def _enroll(networks: list[str]) -> AgentState:
        captured["networks"] = networks
        raise asyncio.CancelledError  # stop run() right after it computes the target networks

    monkeypatch.setattr(main, "_enroll", _enroll)
    monkeypatch.setattr(main.netdetect, "scan_targets", lambda scope: ["10.9.0.0/16"])
    monkeypatch.setattr(main.settings, "scan_scope", "supernet16")
    monkeypatch.setattr(main.settings, "token", SecretStr("ares_agt_x"))
    monkeypatch.setattr(main.settings, "insecure", False)
    monkeypatch.setattr(main.settings, "networks", "")
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)

    with pytest.raises(asyncio.CancelledError):
        await main.run()

    assert captured["networks"] == ["10.9.0.0/16"]


async def test_enrollment_never_waits_for_reachability_discovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    # Registration carries the ATTACHED subnets and nothing else, even on the "reachable" scope.
    # Discovery reaches across the customer's private space and takes minutes; awaiting it here
    # would leave a freshly installed agent reading "Offline, never" in the dashboard for all of
    # it. The next test covers where the reachable networks actually come from.
    captured: dict[str, list[str]] = {}

    async def _enroll(networks: list[str]) -> AgentState:
        captured["networks"] = networks
        raise asyncio.CancelledError

    async def _explode(**_kwargs: object) -> list[str]:
        raise AssertionError("enrollment must not block on reachability discovery")

    monkeypatch.setattr(main, "_enroll", _enroll)
    monkeypatch.setattr(main.netdetect, "scan_targets", lambda scope: ["172.23.0.0/16"])
    monkeypatch.setattr(main.reachability, "discover", _explode)
    monkeypatch.setattr(main.settings, "scan_scope", "reachable")
    monkeypatch.setattr(main.settings, "token", SecretStr("ares_agt_x"))
    monkeypatch.setattr(main.settings, "insecure", False)
    monkeypatch.setattr(main.settings, "networks", "")
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)

    with pytest.raises(asyncio.CancelledError):
        await main.run()

    assert captured["networks"] == ["172.23.0.0/16"]


async def test_redetect_publishes_reachable_networks_and_widens_the_tunnel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # given an agent attached to 172.23.x that can also reach 10.20 (the estate the default scope
    # exists for); when discovery runs; then BOTH halves move: the heartbeat reports 10.20 so ares
    # scans it, and the tunnel widens so the agent dials what that scan finds instead of refusing
    async def _discover(*, attached: list[str], **_kwargs: object) -> list[str]:
        return [*attached, "10.20.0.0/16"]

    widened: list[list[str]] = []

    class _FakeTunnel:
        def set_networks(self, networks: list[str]) -> None:
            widened.append(networks)

    monkeypatch.setattr(main.netdetect, "scan_targets", lambda scope: ["172.23.0.0/16"])
    monkeypatch.setattr(main.reachability, "discover", _discover)
    monkeypatch.setattr(main.settings, "scan_scope", "reachable")
    monkeypatch.setattr(main.settings, "networks", "")
    # 0 means "one pass, then stop", which is what makes an otherwise-endless loop testable.
    monkeypatch.setattr(main.settings, "reach_refresh_seconds", 0)
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)
    monkeypatch.setitem(main._reachable, "networks", [])

    await main._redetect_loop(AgentState(auto_rescan=True), _FakeTunnel())

    assert main._reachable["networks"] == ["172.23.0.0/16", "10.20.0.0/16"]
    assert widened == [["172.23.0.0/16", "10.20.0.0/16"]]


async def test_redetect_is_off_when_networks_were_given_explicitly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given ARES_NETWORKS scoping the agent to one subnet; when the reachability loop starts; then
    # it returns without discovering, since that setting is a decision nothing may widen, the loop
    # that runs for the life of the container included
    async def _explode(**_kwargs: object) -> list[str]:
        raise AssertionError("discovery must not run when ARES_NETWORKS is set")

    monkeypatch.setattr(main.reachability, "discover", _explode)
    monkeypatch.setattr(main.settings, "networks", "10.1.2.0/24")
    monkeypatch.setattr(main.settings, "scan_scope", "reachable")

    await main._redetect_loop(AgentState(), None)


async def test_explicit_networks_are_never_widened_by_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARES_NETWORKS is a decision, not a hint. Nothing may add to it, so an operator who scoped an
    # agent to one subnet does not find it sweeping the estate after an upgrade.
    async def _explode(**_kwargs: object) -> list[str]:
        raise AssertionError("discovery must not run when ARES_NETWORKS is set")

    monkeypatch.setattr(main.reachability, "discover", _explode)
    monkeypatch.setattr(main.settings, "networks", "10.1.2.0/24")
    monkeypatch.setattr(main.settings, "scan_scope", "reachable")

    assert await main._resolve_networks() == ["10.1.2.0/24"]


# --- network-resilience watchdog + bounded metrics ----------------------------------------------


@pytest.fixture
def _restore_liveness():
    """Snapshot/restore the module-level liveness clock so a test that backdates it does not
    bleed into the next."""
    saved = dict(main._liveness)
    yield
    main._liveness.clear()
    main._liveness.update(saved)


async def test_record_contact_bumps_liveness_and_writes_marker(
    monkeypatch: pytest.MonkeyPatch, tmp_path, _restore_liveness
) -> None:
    # a successful contact advances the watchdog clock and refreshes the healthcheck marker file.
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)
    main._liveness["last_contact"] = 0.0
    # no previous write at all, whatever the machine's uptime. 0.0 was not that: time.monotonic()
    # counts from boot on Linux, so on a CI runner booted under 30s before this ran, now - 0.0
    # was still inside the throttle and the marker was never written.
    main._liveness["last_marker_at"] = float("-inf")

    main._record_contact()

    assert main._liveness["last_contact"] > 0.0
    marker = tmp_path / "last-contact"
    assert marker.exists()
    assert abs(time.time() - float(marker.read_text())) < 5  # a fresh epoch second was written


async def test_record_contact_throttles_the_marker_but_always_bumps_the_clock(
    monkeypatch: pytest.MonkeyPatch, tmp_path, _restore_liveness
) -> None:
    # the marker file is rewritten at most every _MARKER_MIN_INTERVAL_SECONDS (no /data churn on the
    # ~5s poll), but the in-memory watchdog clock advances on every contact.
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)
    monkeypatch.setattr(main, "_MARKER_MIN_INTERVAL_SECONDS", 999)
    # Far enough back that the first write is due whatever the host's uptime is. A literal 0.0
    # reads as "never written", but the guard compares against time.monotonic(), which is seconds
    # since boot: on a machine up for less than the interval, 0.0 makes the write look throttled
    # and nothing is written at all. That passes on a long-lived laptop and fails on a fresh CI
    # runner.
    main._liveness["last_marker_at"] = time.monotonic() - 1000
    main._record_contact()  # first write allowed: the interval has elapsed
    marker = tmp_path / "last-contact"
    marker.unlink()  # remove it; a throttled second call must NOT recreate it
    main._liveness["last_contact"] = 0.0

    main._record_contact()

    assert not marker.exists()  # throttled: no rewrite within the interval
    assert main._liveness["last_contact"] > 0.0  # but the watchdog clock still advanced


async def test_watchdog_exits_when_contact_is_stale(
    monkeypatch: pytest.MonkeyPatch, _restore_liveness
) -> None:
    # no successful contact for longer than max_offline_seconds -> exit so the container restarts.
    class _Exited(Exception):
        pass

    codes: list[int] = []

    def _fake_exit(code: int) -> None:
        codes.append(code)
        raise _Exited  # stand in for os._exit so the test can observe it instead of dying

    monkeypatch.setattr(main.os, "_exit", _fake_exit)
    monkeypatch.setattr(main, "_WATCHDOG_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(main.settings, "max_offline_seconds", 1)
    main._liveness["last_contact"] = time.monotonic() - 10  # last contact well past the limit

    with pytest.raises(_Exited):
        await asyncio.wait_for(main._watchdog_loop(), timeout=2)
    assert codes == [1]  # non-zero: an unhealthy restart


async def test_watchdog_stays_quiet_while_contact_is_fresh(
    monkeypatch: pytest.MonkeyPatch, _restore_liveness
) -> None:
    # while contact is recent the watchdog leaves the process alone.
    exited: list[int] = []
    monkeypatch.setattr(main.os, "_exit", lambda code: exited.append(code))
    monkeypatch.setattr(main, "_WATCHDOG_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(main.settings, "max_offline_seconds", 600)
    main._liveness["last_contact"] = time.monotonic()

    with pytest.raises(asyncio.TimeoutError):  # it keeps watching (never exits) until cancelled
        await asyncio.wait_for(main._watchdog_loop(), timeout=0.2)
    assert exited == []


async def test_sample_cpu_percent_returns_none_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # a failing CPU read is best-effort: the beat proceeds with no CPU rather than raising.
    def _boom() -> float:
        raise RuntimeError("cgroup unreadable")

    monkeypatch.setattr(main, "read_cpu_percent", _boom)
    assert await main._sample_cpu_percent() is None


async def test_sample_cpu_percent_returns_none_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    # a slow/starved sample must not wedge the beat: it is abandoned past the timeout.
    monkeypatch.setattr(main, "_CPU_SAMPLE_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(main, "read_cpu_percent", lambda: time.sleep(0.5) or 12.3)
    assert await main._sample_cpu_percent() is None


def test_allowed_hosts_keeps_only_strings_and_never_widens() -> None:
    # ares pushes the hostname destinations of running hunts; anything malformed must degrade to
    # "no pushed hosts" (the registered networks stay the only way in), never to a wider set.
    assert main._allowed_hosts(["bank.internal", "echo.internal"]) == [
        "bank.internal",
        "echo.internal",
    ]
    assert main._allowed_hosts(["bank.internal", 42, None]) == ["bank.internal"]
    assert main._allowed_hosts(None) == []
    assert main._allowed_hosts("bank.internal") == []


# ── logging configuration: verbosity is ours to raise, never the dependencies' ──
def test_debug_log_level_does_not_enable_third_party_debug(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ARES_LOG_LEVEL=DEBUG must raise our verbosity only.

    ``websockets`` logs every frame it relays at DEBUG and a frame's repr renders the payload as
    hex, so letting the level reach the root logger would hex-dump the customer's own tunnelled
    traffic (in plaintext whenever the target speaks http) into their agent log.
    """
    monkeypatch.setattr(main.settings, "log_level", "DEBUG")
    main._configure_logging()

    assert logging.getLogger("ares.agent.tunnel").isEnabledFor(logging.DEBUG)
    for noisy in ("websockets", "httpx", "httpcore", "asyncio"):
        assert not logging.getLogger(noisy).isEnabledFor(logging.DEBUG), noisy


def test_the_enrollment_token_never_renders_in_a_log_or_repr() -> None:
    """The token is the one credential this process holds; it must not be printable by accident."""
    from agent.config import Settings

    settings = Settings(token="super-secret-enrollment-token")  # type: ignore[arg-type]
    assert "super-secret-enrollment-token" not in repr(settings)
    assert "super-secret-enrollment-token" not in str(settings)
    assert "super-secret-enrollment-token" not in f"{settings.token}"
    # ...but the real value is still reachable where it is genuinely needed.
    assert settings.token.get_secret_value() == "super-secret-enrollment-token"


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080",
        "https://host.docker.internal",
        "https://ares-api:8000",
        "https://staging.ares.assailai.com",  # the ares-v2 staging control plane
        "https://sidewinder-staging.ares.assailai.com",  # the Sidewinder staging control plane
        "https://peregrine.ares.assailai.com",
        "https://pr-42.preview.ares.assailai.com",  # the one pattern, on the preview wildcard zone
    ],
)
def test_insecure_allowed_for_the_named_local_and_vendor_hosts(url: str) -> None:
    # ARES_INSECURE skips TLS verification, so every host that satisfies the gate is named here
    # by hand: a loopback/dev host, a vendor staging host, or a vendor PR preview.
    assert main._insecure_allowed(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://ares.assailai.com",  # production: must always verify TLS
        "https://ares.assailai.com/api",
        "https://example.com",
        "https://not-assailai.com",  # a look-alike must not match the suffix
        "https://assailai.com.evil.net",
        # The three shapes the gate used to admit, and why each was wrong:
        "https://staging.evil.example",  # "staging" in host: an attacker picks the name
        "https://ares.staging.customer.example",  # ...including a real production self-host
        "https://box.local",  # .local is mDNS space anything on the LAN can answer for
        "https://anything.assailai.com",  # a suffix test covers a wildcard record added later
        "https://pr-42.preview.ares.assailai.com.evil.net",  # the preview pattern is anchored at both ends
        # names that do not exist in ares-v2 and used to be admitted by the wrong list:
        "https://staging.assailai.com",  # the real host is staging.ares.assailai.com
        "https://pr-42.assailai.com",  # the real host is pr-<n>.preview.ares.assailai.com
        "https://pr-42.preview.assailai.com",  # missing the ares label
        "https://prX.preview.ares.assailai.com",  # the number is required
    ],
)
def test_insecure_denied_for_production_and_foreign_hosts(url: str) -> None:
    # production keeps a verified certificate, and a look-alike domain must never qualify.
    assert main._insecure_allowed(url) is False


@pytest.mark.parametrize(
    "url", ["http://ares.assailai.com", "http://customer-host.example", "ws://anything"]
)
def test_plaintext_is_recognised_whatever_the_host(url: str) -> None:
    """``run`` refuses a non-https ARES_URL unless the insecure gate also passes, so plaintext is
    exactly as gated as unverified TLS. It used to be accepted in silence."""
    assert main._is_plaintext(url) is True
    assert main._insecure_allowed(url) is False


def test_https_to_a_gated_host_is_not_plaintext() -> None:
    assert main._is_plaintext("https://ares.assailai.com") is False


# --- which identity a start serves under --------------------------------------------------------
#
# The bug these cover: the agent used to short-circuit on any stored identity, so re-installing on
# a host whose /data volume was kept discarded the supplied ARES_TOKEN without a word. The
# container went on heartbeating as the old agent while the newly provisioned one sat at
# "Offline, never" in the dashboard, and both the agent log and the installer called it a success.


def _already_enrolled(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    supplied: str,
    minted_with: str | None,
) -> AgentState:
    """Put a registered identity on disk, as a kept /data volume would hold it.

    ``supplied`` is the ARES_TOKEN this start is handed; ``minted_with`` is the registration token
    the stored identity was enrolled with, or None for a state file written by an agent that
    predates the fingerprint.
    """
    state = AgentState(
        agent_id="already-here",
        agent_token="agtk-already-here",
        registration_token_fingerprint=fingerprint(minted_with) if minted_with else None,
    )
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)
    monkeypatch.setattr(main.settings, "token", SecretStr(supplied))
    save_state(main.settings.state_path, state)
    return state


def _record_register(
    monkeypatch: pytest.MonkeyPatch, *, result: AgentState | Exception
) -> list[list[str]]:
    """Patch _register to record the networks it was called with and then produce ``result``."""
    calls: list[list[str]] = []

    async def _register(_state: AgentState, networks: list[str]) -> AgentState:
        calls.append(networks)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(main, "_register", _register)
    return calls


async def test_a_restart_with_the_same_token_keeps_its_identity_and_never_registers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The most important case to get wrong quietly. The auto-update companion recreates the
    # container with Config.Env copied verbatim, so the same ARES_TOKEN comes back on every
    # version bump: a register call here would mint a duplicate agent each time a fleet upgrades.
    _already_enrolled(monkeypatch, tmp_path, supplied="ares_agt_one", minted_with="ares_agt_one")
    calls = _record_register(monkeypatch, result=AgentState("unexpected", "agtk-unexpected"))

    state = await main._enroll(["10.0.0.0/24"])

    assert state is not None and state.agent_id == "already-here"
    assert calls == []


async def test_a_start_with_no_token_at_all_keeps_its_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A hand-run container that supplies no ARES_TOKEN has nothing to compare against, and must
    # keep serving on its stored credentials exactly as it did before.
    _already_enrolled(monkeypatch, tmp_path, supplied="", minted_with="ares_agt_one")
    calls = _record_register(monkeypatch, result=AgentState("unexpected", "agtk-unexpected"))

    state = await main._enroll(["10.0.0.0/24"])

    assert state is not None and state.agent_id == "already-here"
    assert calls == []


async def test_a_different_token_re_enrolls_this_host_as_the_new_agent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The reported bug, fixed: the operator re-ran the installer with the token Ares minted for a
    # new agent, so that token gets presented and the host adopts the identity it names.
    _already_enrolled(monkeypatch, tmp_path, supplied="ares_agt_two", minted_with="ares_agt_one")
    adopted = AgentState("brand-new", "agtk-brand-new", fingerprint("ares_agt_two"))
    calls = _record_register(monkeypatch, result=adopted)

    state = await main._enroll(["10.0.0.0/24"])

    assert state is adopted
    assert calls == [["10.0.0.0/24"]]


async def test_a_spent_token_keeps_the_working_identity_and_is_not_presented_twice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    stored = _already_enrolled(
        monkeypatch, tmp_path, supplied="ares_agt_spent", minted_with="ares_agt_one"
    )
    calls = _record_register(
        monkeypatch, result=main.control_plane.RegistrationRejected("401 Unauthorized")
    )

    with caplog.at_level(logging.INFO, logger="ares.agent"):
        first = await main._enroll(["10.0.0.0/24"])

    # The credentials still work, so nothing is torn down over it.
    assert first is not None and first.agent_id == stored.agent_id
    assert len(calls) == 1
    # This exact phrase is what scripts/bootstrap.sh greps to fail the install, and it has to be
    # loud: the operator asked for a new agent and did not get one.
    kept = [r for r in caplog.records if "Keeping the existing agent identity" in r.getMessage()]
    assert [r.levelno for r in kept] == [logging.WARNING]
    assert "ARES_RESET=1" in kept[0].getMessage()

    # A second start must not spend another call on a token already known to be dead.
    second = await main._enroll(["10.0.0.0/24"])

    assert second is not None and second.agent_id == stored.agent_id
    assert len(calls) == 1


async def test_an_agent_that_predates_the_fingerprint_records_it_quietly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Every agent already deployed takes this path once, on the restart that upgrades it: it has
    # no fingerprint, and the ARES_TOKEN in its env is the original, long-spent one. So the
    # rejection is expected, and must neither alarm a whole fleet nor - via the marker bootstrap
    # greps - make an ordinary re-run of the installer look like a failed re-enrollment.
    _already_enrolled(monkeypatch, tmp_path, supplied="ares_agt_original", minted_with=None)
    calls = _record_register(
        monkeypatch, result=main.control_plane.RegistrationRejected("401 Unauthorized")
    )

    with caplog.at_level(logging.INFO, logger="ares.agent"):
        state = await main._enroll(["10.0.0.0/24"])

    assert state is not None and state.agent_id == "already-here"
    assert len(calls) == 1
    assert not any("Keeping the existing agent identity" in r.getMessage() for r in caplog.records)
    assert not any(r.levelno >= logging.WARNING for r in caplog.records)
    # ...and the answer is written down, so this costs one call per agent rather than one per
    # restart forever.
    assert load_state(main.settings.state_path).minted_with("ares_agt_original")


@pytest.mark.usefixtures("_instant_loop")
async def test_an_unreachable_ares_retries_instead_of_settling_for_the_old_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # "Ares was down on this boot" must never be read as "that token is spent". Falling back to
    # the stored identity here would let a single network blip during a re-install decide the
    # host's identity permanently, with the fingerprint written down to make it stick.
    _already_enrolled(monkeypatch, tmp_path, supplied="ares_agt_two", minted_with="ares_agt_one")
    adopted = AgentState("brand-new", "agtk-brand-new", fingerprint("ares_agt_two"))
    attempts: list[int] = []

    async def _register(_state: AgentState, _networks: list[str]) -> AgentState:
        attempts.append(1)
        if len(attempts) < 3:
            raise httpx.ConnectError("no route to host")
        return adopted

    monkeypatch.setattr(main, "_register", _register)

    state = await main._enroll(["10.0.0.0/24"])

    assert state is adopted
    assert len(attempts) == 3


async def test_a_first_install_still_enrolls_and_still_reports_a_rejected_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Unchanged behaviour, pinned because the branch above it is new: with nothing on disk a
    # refused token is fatal, and says so in the words bootstrap greps to fail fast.
    monkeypatch.setattr(main.settings, "data_dir", tmp_path)
    monkeypatch.setattr(main.settings, "token", SecretStr("ares_agt_new"))
    calls = _record_register(
        monkeypatch, result=main.control_plane.RegistrationRejected("401 Unauthorized")
    )

    with caplog.at_level(logging.ERROR, logger="ares.agent"):
        assert await main._enroll(["10.0.0.0/24"]) is None

    assert len(calls) == 1
    assert any("Registration token rejected" in r.getMessage() for r in caplog.records)


@pytest.mark.usefixtures("_instant_loop")
async def test_the_online_line_reports_the_name_ares_holds_not_ares_agent_name(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # ARES_AGENT_NAME is a request, not the answer: the deploy wizard's label overrides it at
    # enrollment. Printing the request as though it were the answer is exactly how a container
    # serving on an earlier install's credentials used to read as a success in `docker logs`.
    beats: list[object] = [{"name": "Heffe 2", "heartbeat_interval_seconds": 30}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))
    monkeypatch.setattr(main.settings, "agent_name", "Heffe 3")

    state = AgentState(agent_id="agent-1", agent_token="good-token")
    with caplog.at_level(logging.INFO, logger="ares.agent"):
        with pytest.raises(asyncio.CancelledError):
            await main._heartbeat_loop(state, Mock())

    online = next(r.getMessage() for r in caplog.records if "Agent online" in r.getMessage())
    assert 'Agent online as "Heffe 2" (agent agent-1).' == online
    # and the disagreement with what the operator asked for is called out rather than buried.
    mismatch = [r for r in caplog.records if "differs from ARES_AGENT_NAME" in r.getMessage()]
    assert [r.levelno for r in mismatch] == [logging.WARNING]


@pytest.mark.usefixtures("_instant_loop")
async def test_an_older_control_plane_sends_no_name_and_the_line_says_so(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Against a control plane that predates the field there is no authoritative name to print, so
    # the line falls back to the id and marks the name "local" -- it must not imply the dashboard
    # agrees, and it must not warn about a mismatch it cannot actually see.
    beats: list[object] = [{"heartbeat_interval_seconds": 30}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))
    monkeypatch.setattr(main.settings, "agent_name", "Heffe 3")

    state = AgentState(agent_id="agent-1", agent_token="good-token")
    with caplog.at_level(logging.INFO, logger="ares.agent"):
        with pytest.raises(asyncio.CancelledError):
            await main._heartbeat_loop(state, Mock())

    online = next(r.getMessage() for r in caplog.records if "Agent online" in r.getMessage())
    assert 'Agent online as agent agent-1 (local name "Heffe 3").' == online
    assert not any("differs from ARES_AGENT_NAME" in r.getMessage() for r in caplog.records)


# --- the cluster read runs beside the sweep, not before it --------------------------------------


@pytest.fixture
def _cluster_naming(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Cluster naming on and the control plane stubbed. Returns the failure reasons reported."""
    failed: list[str] = []

    async def _noop(*_a, **_k):
        return None

    async def _task_failed(_s, _t, _task_id, reason, **_k):
        failed.append(reason)

    monkeypatch.setattr(main.settings, "identify", True)
    monkeypatch.setattr(main.settings, "identify_kubernetes", True)
    for name in ("task_started", "task_progress", "task_completed"):
        monkeypatch.setattr(main.control_plane, name, _noop)
    monkeypatch.setattr(main.control_plane, "task_failed", _task_failed)
    return failed


async def test_the_cluster_read_does_not_hold_up_the_sweep(
    monkeypatch: pytest.MonkeyPatch, _cluster_naming: list[str]
) -> None:
    pending_when_sweep_began: list[bool] = []
    named: list[str | None] = []

    async def _inventory():
        await asyncio.sleep(0.2)  # a slow cluster API
        return {"10.0.0.5": KubernetesEvidence(service="web")}

    async def _fake_scan(cidr, ports, **kwargs):
        read = kwargs["identity"].kubernetes_inventory
        pending_when_sweep_began.append(not read.done())
        await kwargs["on_progress"](50)
        found = await read  # naming still gets the finished inventory
        named.append(found["10.0.0.5"].service)
        return []

    monkeypatch.setattr(main, "_kubernetes_inventory", _inventory)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)

    await main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})

    assert _cluster_naming == []
    assert pending_when_sweep_began == [True]
    assert named == ["web"]


async def test_a_cluster_read_nothing_used_does_not_outlive_its_task(
    monkeypatch: pytest.MonkeyPatch, _cluster_naming: list[str]
) -> None:
    reads: list[asyncio.Future] = []

    async def _inventory():
        await asyncio.Event().wait()  # a cluster API that never answers

    async def _fake_scan(cidr, ports, **kwargs):
        reads.append(kwargs["identity"].kubernetes_inventory)
        return []  # nothing live, so naming never awaits the read

    monkeypatch.setattr(main, "_kubernetes_inventory", _inventory)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)

    await main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})

    (read,) = reads
    await asyncio.wait([read], timeout=1.0)
    assert read.cancelled()


async def test_no_cluster_read_starts_when_cluster_naming_is_off(
    monkeypatch: pytest.MonkeyPatch, _cluster_naming: list[str]
) -> None:
    started: list[bool] = []
    reads: list[object] = []

    async def _inventory():
        started.append(True)
        return {}

    async def _fake_scan(cidr, ports, **kwargs):
        reads.append(kwargs["identity"].kubernetes_inventory)
        return []

    monkeypatch.setattr(main.settings, "identify_kubernetes", False)
    monkeypatch.setattr(main, "_kubernetes_inventory", _inventory)
    monkeypatch.setattr(main.scan, "scan_cidr", _fake_scan)

    await main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})

    assert reads == [None]
    assert started == []


def test_an_unreadable_cluster_token_costs_the_names_not_the_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # exists, so it passes the existence check, but reading it raises IsADirectoryError. That used
    # to escape into _run_task and fail the whole scan.
    monkeypatch.setattr(main.settings, "kube_api_url", "https://kube.test")
    monkeypatch.setattr(main.settings, "kube_token_file", str(tmp_path))
    assert main._kube_api() is None


def test_naming_waits_for_the_cluster_no_longer_than_its_allowance() -> None:
    inventory = Mock()
    probe = main._identity_probe(inventory, budget_seconds=400)
    assert probe is not None
    assert probe.kubernetes_wait == main.scan.naming_allowance(400) == 100.0
    assert main._identity_probe(inventory).kubernetes_wait is None


async def test_the_cluster_budget_setting_reaches_the_read(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float] = []

    async def _safe_collect(api, *, cluster, budget):
        seen.append(budget)
        return {}

    monkeypatch.setattr(main, "_kube_api", lambda: object())
    monkeypatch.setattr(main, "safe_collect", _safe_collect)
    monkeypatch.setattr(main.settings, "kube_budget_seconds", 7.5)
    await main._kubernetes_inventory()
    assert seen == [7.5]


@pytest.mark.parametrize("value", ["0", "-5", "601"])
def test_the_cluster_budget_is_bounded(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    from pydantic import ValidationError

    from agent.config import Settings

    monkeypatch.setenv("ARES_KUBE_BUDGET_SECONDS", value)
    with pytest.raises(ValidationError):
        Settings()


async def test_a_stalled_cluster_read_cannot_push_a_scan_past_its_budget(
    monkeypatch: pytest.MonkeyPatch, _cluster_naming: list[str]
) -> None:
    # the real _run_task and the real scan_cidr: a 0.4s scan budget gives naming 0.1s, and a
    # cluster API that never answers must cost the names, not hold the task open
    completed: list[list[dict]] = []

    async def _connect(ip: str, port: int, timeout: float) -> str:
        return "open" if (ip, port) == ("10.0.0.5", 80) else "down"

    async def _inventory():
        await asyncio.Event().wait()

    async def _task_completed(_s, _t, _task_id, hosts, **_kw):
        completed.append(hosts)

    monkeypatch.setattr(main.scan, "_connect", _connect)
    monkeypatch.setattr(main, "_kubernetes_inventory", _inventory)
    monkeypatch.setattr(main.control_plane, "task_completed", _task_completed)
    for source in ("reverse_dns", "tls", "http", "netbios"):
        monkeypatch.setattr(main.settings, f"identify_{source}", False)

    task = {
        "id": "t1",
        "target_network": "10.0.0.0/24",
        "tool_config": {"ports": [80], "timeout_seconds": 0.4},
    }
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(main._run_task("tok", task), timeout=5.0)
    assert loop.time() - started < 2.0
    assert _cluster_naming == []
    assert [hit["ip"] for hit in completed[0]] == ["10.0.0.5"]


# --- pausing from the dashboard (ARES-1700) -------------------------------------------------------


def test_the_reported_mode_pauses_and_resumes_the_agent() -> None:
    # beats reporting paused, then nothing, then active: when the first lands the agent pauses, a
    # beat without the field changes nothing (it is not a Resume), and active resumes it.
    main._apply_operational_mode("paused")
    assert main._paused.is_set()
    main._apply_operational_mode(None)
    assert main._paused.is_set()
    main._apply_operational_mode("active")
    assert not main._paused.is_set()


@pytest.mark.usefixtures("_instant_loop")
async def test_the_heartbeat_follows_the_mode_it_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    # when a real heartbeat says paused, then the loop leaves the agent paused.
    beats: list[object] = [{"operational_mode": "paused"}]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))

    with pytest.raises(asyncio.CancelledError):
        await main._heartbeat_loop(AgentState(agent_id="agent-1", agent_token="tok"), Mock())

    assert main._paused.is_set()


def _never_ending_scan(scanning: asyncio.Event, cancelled: list[bool]):
    """A scan_cidr stand-in that runs until something cancels it, recording that it was."""

    async def _scan(cidr: str, ports: list[int], **kwargs: object) -> list[dict]:
        scanning.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise
        return []

    return _scan


def _patch_task_posts(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    posts: dict[str, list[str]] = {"started": [], "completed": [], "released": [], "failed": []}

    async def _started(_s: object, _t: str, task_id: str) -> None:
        posts["started"].append(task_id)

    async def _completed(
        _s: object, _t: str, task_id: str, _hosts: list[dict], **_kw: object
    ) -> None:
        posts["completed"].append(task_id)

    async def _released(*, settings: object, token: str, task_id: str) -> None:
        posts["released"].append(task_id)

    async def _failed(_s: object, _t: str, task_id: str, *_a: object, **_kw: object) -> None:
        posts["failed"].append(task_id)

    monkeypatch.setattr(main.control_plane, "task_started", _started)
    monkeypatch.setattr(main.control_plane, "task_completed", _completed)
    monkeypatch.setattr(main.control_plane, "task_released", _released)
    monkeypatch.setattr(main.control_plane, "task_failed", _failed)
    return posts


async def test_a_pause_mid_scan_cancels_it_and_hands_the_task_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a scan in progress, when the agent is paused, then the scan is cancelled and the task is
    # handed back to rerun on Resume, never reported complete or failed.
    posts = _patch_task_posts(monkeypatch)
    scanning, cancelled = asyncio.Event(), []
    monkeypatch.setattr(main.scan, "scan_cidr", _never_ending_scan(scanning, cancelled))

    running = asyncio.create_task(
        main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})
    )
    await scanning.wait()
    main._paused.set()
    await running

    assert cancelled == [True]
    assert posts["released"] == ["t1"]
    assert posts["completed"] == [] and posts["failed"] == []


async def test_a_shutdown_mid_scan_still_cancels_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    # a shutdown is not a pause: when the process stops mid-scan, then the scan is cancelled with
    # its task and nothing is handed back. The lease does that if the process never returns.
    posts = _patch_task_posts(monkeypatch)
    scanning, cancelled = asyncio.Event(), []
    monkeypatch.setattr(main.scan, "scan_cidr", _never_ending_scan(scanning, cancelled))

    running = asyncio.create_task(
        main._run_task("tok", {"id": "t1", "target_network": "10.0.0.0/24"})
    )
    await scanning.wait()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running

    assert cancelled == [True]
    assert posts["released"] == []


async def test_handing_back_to_an_older_control_plane_is_not_an_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # an older control plane has no release route: when it answers 404, then the hand-back logs it
    # and carries on, because the task's lease covers it.
    async def _no_route(*, settings: object, token: str, task_id: str) -> None:
        request = httpx.Request("POST", "https://ares.test/api/v1/agent/tasks/t1/release")
        raise httpx.HTTPStatusError(
            "not found", request=request, response=httpx.Response(404, request=request)
        )

    monkeypatch.setattr(main.control_plane, "task_released", _no_route)

    with caplog.at_level(logging.WARNING, logger="ares.agent"):
        await main._hand_back("tok", "t1")

    assert any("its lease will" in record.getMessage() for record in caplog.records)


def _sleep_until(monkeypatch: pytest.MonkeyPatch, *, calls: int) -> None:
    """End the poll loop after ``calls`` sleeps, the way the heartbeat stub ends its loop."""
    seen = {"n": 0}

    async def _sleep(_seconds: float) -> None:
        seen["n"] += 1
        if seen["n"] >= calls:
            raise asyncio.CancelledError

    monkeypatch.setattr(main.asyncio, "sleep", _sleep)


async def test_a_paused_agent_does_not_ask_for_tasks(monkeypatch: pytest.MonkeyPatch) -> None:
    # with the agent paused, a few rounds of the poll loop never ask for a task.
    polled: list[bool] = []

    async def _poll(_s: object, _t: str) -> list[dict]:
        polled.append(True)
        return []

    monkeypatch.setattr(main.control_plane, "poll_tasks", _poll)
    _sleep_until(monkeypatch, calls=3)
    main._paused.set()

    with pytest.raises(asyncio.CancelledError):
        await main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok"))

    assert polled == []


async def test_claimed_tasks_not_yet_started_go_back_when_the_agent_is_paused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a poll that claimed two tasks, when a pause lands while the first runs, then the second
    # is handed back straight away rather than sitting out its lease.
    posts = _patch_task_posts(monkeypatch)
    ran: list[str] = []

    async def _poll(_s: object, _t: str) -> list[dict]:
        return [
            {"id": "t1", "target_network": "10.0.0.0/24"},
            {"id": "t2", "target_network": "10.0.1.0/24"},
        ]

    async def _run_task(_token: str, task: dict) -> None:
        ran.append(task["id"])
        main._paused.set()

    monkeypatch.setattr(main.control_plane, "poll_tasks", _poll)
    monkeypatch.setattr(main, "_run_task", _run_task)
    _sleep_until(monkeypatch, calls=1)

    with pytest.raises(asyncio.CancelledError):
        await main._poll_loop(AgentState(agent_id="agent-1", agent_token="tok"))

    assert ran == ["t1"]
    assert posts["released"] == ["t2"]


def test_the_agent_reports_that_it_honours_a_pause() -> None:
    # given this build, then it reports `pause`: the control plane picks the drawer's wording from
    # it, because an agent without it first finishes every scan task it already claimed.
    assert "pause" in main.control_plane.CAPABILITIES


# --- the ranges of running Network Assessments reach the tunnel on every beat (ARES-2634) -------


@pytest.mark.usefixtures("_instant_loop")
async def test_each_beat_hands_the_tunnel_the_assessed_ranges_it_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given three beats: one naming two ranges, one naming a different one, one without the field
    beats: list[object] = [
        {"scoped_networks": ["10.20.0.0/16", "192.168.7.0/24"]},
        {"scoped_networks": ["10.30.0.0/16", 42]},
        {},
    ]
    monkeypatch.setattr(main.control_plane, "heartbeat", _scripted_heartbeat(beats))
    tunnel = Mock()

    with pytest.raises(asyncio.CancelledError):
        await main._heartbeat_loop(AgentState(agent_id="agent-1", agent_token="tok"), tunnel)

    # then each beat replaces the set (malformed entries dropped), and the last one clears it
    pushed = [call.kwargs["scoped_networks"] for call in tunnel.sync.call_args_list]
    assert pushed == [["10.20.0.0/16", "192.168.7.0/24"], ["10.30.0.0/16"], []]
