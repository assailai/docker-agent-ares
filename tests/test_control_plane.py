"""What the task calls put on the wire (ARES-2634: the survey rides the complete body)."""

from __future__ import annotations

import json

import httpx
import pytest

from agent import control_plane
from agent.config import settings


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(204)

    def client(_settings: object) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url="https://ares.example", transport=httpx.MockTransport(handler)
        )

    monkeypatch.setattr(control_plane, "_client", client)
    return requests


async def test_a_scan_completion_carries_no_survey_key(sent: list[httpx.Request]) -> None:
    await control_plane.task_completed(settings, "tok", "t1", [{"ip": "10.0.0.5"}])

    assert json.loads(sent[0].content) == {"discovered_hosts": [{"ip": "10.0.0.5"}]}


async def test_a_survey_completion_carries_the_survey_beside_an_empty_inventory(
    sent: list[httpx.Request],
) -> None:
    survey = {"version": 1, "hosts": [], "hosts_scanned": 254}

    await control_plane.task_completed(settings, "tok", "s1", [], survey=survey)

    (request,) = sent
    assert request.url.path == "/api/v1/agent/tasks/s1/complete"
    assert json.loads(request.content) == {"discovered_hosts": [], "survey": survey}


def test_the_task_types_this_build_runs_are_the_ones_ares_sends() -> None:
    # mirrors AgentTaskType in ares/domain/enums.py, for the types this build handles
    assert {t.value for t in control_plane.TaskType} == {"local_network_scan", "network_survey"}
    assert "network_survey" in control_plane.CAPABILITIES
