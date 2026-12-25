"""The updater's Cloud Run backend, against a fake of the worker pool API.

What only Google can show (that a pool restarts a container that exits, that the bucket mount
behaves) is scripts/e2e_cloudrun.sh's job. These hold the decisions: what counts as a working
agent, what is put back when it is not, and that nothing but the image is ever changed.
"""

from __future__ import annotations

import copy
import json
import re
import types
from pathlib import Path

import httpx
import pytest

from updater import cloudrun, dockerd, main, verify
from updater.backend import (
    AGENT_RELEASE_KEY,
    ROLLBACK_IMAGES_KEY,
    ROLLBACK_RELEASE_KEY,
    Role,
    UpdatePlan,
)
from updater.cloudrun import CloudRunBackend
from updater.config import UpdaterSettings

_PARENT = "projects/acme-dev/locations/europe-west3"
_AGENT = "docker.io/assailai/ares-agent"
_UPDATER = "docker.io/assailai/ares-updater"
_OLD, _NEW = f"{_AGENT}@sha256:old", f"{_AGENT}@sha256:new"
_OLD_UPDATER, _NEW_UPDATER = f"{_UPDATER}@sha256:old", f"{_UPDATER}@sha256:new"


def _pool(name: str, image: str, **over: object) -> dict:
    """A worker pool as `gcloud run worker-pools deploy` leaves it, with everything an update must
    not lose: the secret, the bucket, the network and the service account."""
    return {
        "name": f"{_PARENT}/workerPools/{name}",
        "generation": "1",
        "observedGeneration": "1",
        "reconciling": False,
        "terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"},
        "etag": '"etag-1"',
        "annotations": {"team": "secops"},
        "scaling": {"manualInstanceCount": 1},
        "template": {
            "serviceAccount": f"{name}@acme-dev.iam.gserviceaccount.com",
            "vpcAccess": {"networkInterfaces": [{"network": "corp", "subnetwork": "apps"}]},
            "volumes": [{"name": "data", "gcs": {"bucket": "acme-dev-ares-agent"}}],
            "containers": [
                {
                    # not the pool's name: gcloud names a lone container itself
                    "name": "worker-1",
                    "image": image,
                    "env": [{"name": "ARES_TOKEN", "valueSource": {"secretKeyRef": {"secret": "t"}}}],
                    "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                }
            ],
        },
        **over,
    }


class _FakeCloudRun:
    """The two pools, a clock that only sleep advances, and the agent writing its marker.

    A PATCH that changes the template starts a rollout that takes ``rollout_seconds``, and ends
    failed for an image in ``fails``. While a pool serves an image the agent works on, the marker
    is rewritten every 30s, the way the agent does it; an image in ``never_contacts`` starts, which
    is all Cloud Run looks at, and never reaches Ares.
    """

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        agent: dict | None = None,
        updater: dict | None = None,
        fails: tuple[str, ...] = (),
        never_contacts: tuple[str, ...] = (),
        rollout_seconds: float = 40.0,
    ) -> None:
        self.now = 1_800_000_000.0
        self.pools = {
            p["name"]: p
            for p in (agent or _pool("ares-agent", _OLD), updater or _pool("ares-updater", _OLD_UPDATER))
        }
        self.fails, self.never_contacts = fails, never_contacts
        self.rollout_seconds = rollout_seconds
        self.serving = {n: self.image(n.rsplit("/", 1)[-1]) for n in self.pools}
        self.finishes: dict[str, float] = {}
        self.patches: list[dict] = []
        self.refuse: dict[tuple[str, str], int] = {}  # (method, pool) -> status
        self.on_sleep = lambda: None
        self.target_file = tmp_path / "update-target.json"
        self.marker = tmp_path / "last-contact"
        self._contacted = 0.0
        self._advance(0)

        monkeypatch.setenv("CLOUD_RUN_WORKER_POOL", "ares-updater")
        monkeypatch.setattr(cloudrun, "_parent", lambda: _PARENT)
        monkeypatch.setattr(
            cloudrun,
            "_client",
            lambda: httpx.Client(transport=httpx.MockTransport(self._handle), base_url=cloudrun._API),
        )
        monkeypatch.setattr(
            cloudrun,
            "time",
            types.SimpleNamespace(sleep=self._sleep, monotonic=lambda: self.now, time=lambda: self.now),
        )

    def settings(self, **over: object) -> UpdaterSettings:
        return UpdaterSettings(require_signature=False, target_file=self.target_file, **over)

    def pool(self, name: str) -> dict:
        return self.pools[f"{_PARENT}/workerPools/{name}"]

    def image(self, name: str) -> str:
        return self.pool(name)["template"]["containers"][0]["image"]

    def image_patches(self, name: str) -> list[str]:
        return [
            p["template"]["containers"][0]["image"]
            for p in self.patches
            if "template" in p and p["name"].endswith(f"/{name}")
        ]

    def _sleep(self, seconds: float) -> None:
        self._advance(seconds)
        self.on_sleep()

    def _advance(self, seconds: float) -> None:
        self.now += seconds
        for name, at in list(self.finishes.items()):
            if self.now < at:
                continue
            del self.finishes[name]
            pool, image = self.pools[name], self.pools[name]["template"]["containers"][0]["image"]
            pool["reconciling"] = False
            failed = image in self.fails
            pool["terminalCondition"]["state"] = "CONDITION_FAILED" if failed else "CONDITION_SUCCEEDED"
            if not failed:  # a failed rollout leaves the last revision that served in place
                pool["observedGeneration"] = pool["generation"]
                self.serving[name] = image
        agent = self.serving[f"{_PARENT}/workerPools/ares-agent"]
        if agent not in self.never_contacts and self.now - self._contacted >= 30:
            self._contacted = self.now
            self.marker.write_text(str(int(self.now)))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        name = request.url.path.removeprefix("/v2/")
        refused = self.refuse.get((request.method, name.rsplit("/", 1)[-1]))
        if refused:
            message = f"Permission 'run.workerpools.{request.method.lower()}' denied"
            return httpx.Response(refused, json={"error": {"code": refused, "message": message}})
        pool = self.pools.get(name)
        if pool is None:
            return httpx.Response(404, json={"error": {"message": "not found"}})
        if request.method == "GET":
            return httpx.Response(200, json=copy.deepcopy(pool))
        assert request.method == "PATCH"
        body = json.loads(request.read())
        if body["etag"] != pool["etag"]:
            return httpx.Response(409, json={"error": {"message": "etag mismatch"}})
        self.patches.append(copy.deepcopy(body))
        for field in request.url.params["updateMask"].split(","):
            pool[field] = body[field]
        generation = int(pool["generation"]) + 1
        pool.update(generation=str(generation), etag=f'"etag-{generation}"')
        if "template" in body:
            pool["reconciling"] = True
            self.finishes[name] = self.now + self.rollout_seconds
        elif name not in self.finishes and pool["terminalCondition"]["state"] == "CONDITION_SUCCEEDED":
            pool["observedGeneration"] = pool["generation"]
        return httpx.Response(200, json={"name": "operations/1", "done": False})


@pytest.fixture(autouse=True)
def _fresh_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """main keeps its caches in module globals; each test is a new updater process."""
    for cache in ("_verified", "_verified_self", "_self_retry_after", "_apply_retry_after"):
        monkeypatch.setattr(main, cache, {})
    for seen in ("_declined_downgrades", "_declined_rollbacks"):
        monkeypatch.setattr(main, seen, set())
    monkeypatch.setattr(main, "_agent_release_seen", None)
    monkeypatch.setattr(main, "_predecessor_removed", False)
    monkeypatch.setattr(main, "_said_unmanaged", False)
    monkeypatch.setattr(main, "_RELEASE_FILE", tmp_path / "no-release")


@pytest.fixture
def make(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    return lambda **kwargs: _FakeCloudRun(tmp_path, monkeypatch, **kwargs)


# --- which backend, and what it reads -----------------------------------------------------------


def test_a_worker_pool_picks_this_backend_and_nothing_else_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a host that is neither Kubernetes nor Docker
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    monkeypatch.setattr(dockerd.DockerBackend, "available", lambda _self: False)

    # then only Cloud Run's own variable selects it, so no existing install changes backend
    monkeypatch.delenv("CLOUD_RUN_WORKER_POOL", raising=False)
    assert main._pick_backend() is None
    monkeypatch.setenv("CLOUD_RUN_WORKER_POOL", "ares-updater")
    assert isinstance(main._pick_backend(), CloudRunBackend)


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({}, _OLD),
        ({"reconciling": True}, None),
        ({"generation": "2"}, None),  # asked for, not yet observed
        # what a failed rollout leaves behind: the template names an image that is not running
        (
            {"generation": "2", "terminalCondition": {"type": "Ready", "state": "CONDITION_FAILED"}},
            None,
        ),
    ],
    ids=["settled", "rolling-out", "not-observed", "failed"],
)
def test_the_running_image_is_the_one_serving(make, over: dict, expected: str | None) -> None:
    run = make(agent=_pool("ares-agent", _OLD, **over))

    assert CloudRunBackend().running_image(run.settings()) == expected


def test_no_agent_pool_means_nothing_to_update(make) -> None:
    run = make()
    del run.pools[f"{_PARENT}/workerPools/ares-agent"]

    assert CloudRunBackend().running_image(run.settings()) is None
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False
    assert run.patches == []


# --- moving the agent ---------------------------------------------------------------------------


def test_moving_the_agent_changes_its_image_and_nothing_else(make) -> None:
    # given an installed agent
    run = make()
    before = copy.deepcopy(run.pool("ares-agent"))

    # when it is moved
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0")) is True

    # then the image is the only difference in what is deployed: the secret, bucket, network,
    # service account and instance count are the operator's
    after = copy.deepcopy(run.pool("ares-agent"))
    assert after["template"]["containers"][0].pop("image") == _NEW
    before["template"]["containers"][0].pop("image")
    assert after["template"] == before["template"]
    assert after["scaling"] == before["scaling"]

    # and the release is stamped, the restore point is gone, and their own annotation is kept
    assert after["annotations"] == {"team": "secops", AGENT_RELEASE_KEY: "3.19.0"}
    assert CloudRunBackend().agent_release(run.settings()) == "3.19.0"
    # and the updater's own pool was not touched
    assert run.image_patches("ares-updater") == []


def test_an_agent_that_starts_but_never_reaches_ares_is_put_back(make) -> None:
    # given a new image Cloud Run is happy with, whose agent never gets an answer from Ares
    run = make(never_contacts=(_NEW,))

    # when the agent is moved to it
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0")) is False

    # then "ready" was not taken as proof: the old image is back and no release was stamped
    assert run.image_patches("ares-agent") == [_NEW, _OLD]
    assert run.pool("ares-agent")["annotations"] == {"team": "secops"}


def test_the_old_agents_last_heartbeats_do_not_vouch_for_the_new_one(make) -> None:
    # given the same broken image, and an old instance that heartbeats for 20s into the new rollout
    run = make(never_contacts=(_NEW,), rollout_seconds=10)
    up_at = run.now + 10

    def old_instance_lingers() -> None:
        if run.now <= up_at + 20:
            run.marker.write_text(str(int(run.now)))

    run.on_sleep = old_instance_lingers

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False
    assert run.image("ares-agent") == _OLD


def test_a_rollout_cloud_run_calls_failed_is_put_back_at_once(make) -> None:
    # given an image Cloud Run cannot start
    run = make(fails=(_NEW,))
    started = run.now

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False

    # then it is put back when that is known, not when the deadline passes
    assert run.image_patches("ares-agent") == [_NEW, _OLD]
    assert run.now - started < 60


def test_one_failed_read_does_not_end_the_wait(make) -> None:
    # given Cloud Run failing to answer once while the new agent comes up
    run = make()
    fails_at = run.now + 20

    def blip() -> None:
        run.refuse = {("GET", "ares-agent"): 503} if run.now == fails_at else {}

    run.on_sleep = blip

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0")) is True
    assert run.pool("ares-agent")["annotations"][AGENT_RELEASE_KEY] == "3.19.0"


def test_a_pool_whose_last_deploy_failed_is_reported_once(
    make, caplog: pytest.LogCaptureFixture
) -> None:
    # given an operator's mistyped image: the old revision still runs, so nothing else looks wrong
    failed = {"type": "Ready", "state": "CONDITION_FAILED"}
    run = make(agent=_pool("ares-agent", _OLD, generation="2", terminalCondition=failed))
    backend = CloudRunBackend()

    for _ in range(3):
        assert backend.running_image(run.settings()) is None

    assert caplog.text.count("the last deploy of worker pool ares-agent failed") == 1


@pytest.mark.parametrize("theirs_works", [True, False])
def test_an_operators_change_during_an_update_is_left_alone(make, theirs_works: bool) -> None:
    # given an operator who deploys an image of their own while a bad update is being waited on
    run = make(never_contacts=(_NEW,))
    theirs = f"{_AGENT}@sha256:operator"
    changes_at = run.now + 100

    def operator_deploys() -> None:
        pool = run.pool("ares-agent")
        if run.now >= changes_at and pool["template"]["containers"][0]["image"] == _NEW:
            pool["template"]["containers"][0]["image"] = theirs
            run.serving[pool["name"]] = theirs
            run.never_contacts = (_NEW,) if theirs_works else (_NEW, theirs)

    run.on_sleep = operator_deploys

    # then this update did not happen, whether or not theirs works
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0")) is False

    # and theirs stays: not replaced now, nor by a later reconcile, nor recorded as our release
    run.now += 1000
    CloudRunBackend().reconcile(run.settings())
    assert run.image("ares-agent") == theirs
    assert run.image_patches("ares-agent") == [_NEW]
    assert run.pool("ares-agent")["annotations"] == {"team": "secops"}


def test_a_pool_changed_since_it_was_read_is_not_overwritten(
    make, monkeypatch: pytest.MonkeyPatch
) -> None:
    # given somebody else's write landing between this updater's read and its own write
    run = make()
    real = cloudrun._set_image

    def raced(*args: object, **kwargs: object) -> None:
        run.pool("ares-agent")["etag"] = '"someone-else"'
        real(*args, **kwargs)

    monkeypatch.setattr(cloudrun, "_set_image", raced)

    # then Cloud Run refuses it, and the error reaches the loop, which tries again on its next tick
    with pytest.raises(httpx.HTTPStatusError, match="etag mismatch"):
        CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW))
    assert run.image("ares-agent") == _OLD


def test_a_missing_role_says_which_permission(make) -> None:
    # given an updater that may read the agent's pool and not update it
    run = make()
    run.refuse[("PATCH", "ares-agent")] = 403

    with pytest.raises(httpx.HTTPStatusError, match="Permission 'run.workerpools.patch' denied"):
        CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW))


def test_a_revision_name_the_operator_chose_is_not_reused(make) -> None:
    # given a pool deployed with --revision-suffix: a revision name can be used only once
    pool = _pool("ares-agent", _OLD)
    pool["template"]["revision"] = "ares-agent-first"
    run = make(agent=pool)

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is True
    assert "revision" not in run.pool("ares-agent")["template"]


def test_a_pool_with_a_sidecar_moves_only_the_container_named_for_the_agent(make) -> None:
    # given an operator's own container beside the agent
    pool = _pool("ares-agent", _OLD)
    pool["template"]["containers"][0]["name"] = "ares-agent"
    pool["template"]["containers"].append({"name": "proxy", "image": "acme/proxy:1"})
    run = make(agent=pool)

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is True
    images = {c["name"]: c["image"] for c in run.pool("ares-agent")["template"]["containers"]}
    assert images == {"ares-agent": _NEW, "proxy": "acme/proxy:1"}


def test_several_containers_and_none_named_for_the_agent_is_not_guessed_at(make) -> None:
    pool = _pool("ares-agent", _OLD)
    pool["template"]["containers"].append({"name": "proxy", "image": "acme/proxy:1"})
    run = make(agent=pool)

    assert CloudRunBackend().running_image(run.settings()) is None
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False
    assert run.patches == []


# --- the updater's own pool ---------------------------------------------------------------------


def test_the_agent_moves_before_the_updater(make) -> None:
    run = make()

    plan = UpdatePlan(agent=_NEW, updater=_NEW_UPDATER, release="3.19.0")
    assert CloudRunBackend().apply(run.settings(), plan) is True

    moved = [p["name"].rsplit("/", 1)[-1] for p in run.patches if "template" in p]
    assert moved == ["ares-agent", "ares-updater"]
    assert run.image("ares-updater") == _NEW_UPDATER


def test_the_updater_stays_put_when_the_agent_did_not_move(make) -> None:
    run = make(never_contacts=(_NEW,))

    plan = UpdatePlan(agent=_NEW, updater=_NEW_UPDATER)
    assert CloudRunBackend().apply(run.settings(), plan) is False
    assert run.image_patches("ares-updater") == []


def test_a_new_updater_that_cannot_start_is_put_back_and_the_agent_still_counts(make) -> None:
    run = make(fails=(_NEW_UPDATER,))

    plan = UpdatePlan(agent=_NEW, updater=_NEW_UPDATER)
    assert CloudRunBackend().apply(run.settings(), plan) is True
    assert run.image("ares-agent") == _NEW
    assert run.image_patches("ares-updater") == [_NEW_UPDATER, _OLD_UPDATER]


def test_a_new_updater_is_not_believed_on_the_first_look(make) -> None:
    # given an updater image that Cloud Run calls ready, and then failed a moment later
    run = make()
    ready_at = run.now + run.rollout_seconds

    def fails_after_all() -> None:
        pool = run.pool("ares-updater")
        if run.now > ready_at and run.image("ares-updater") == _NEW_UPDATER:
            pool["terminalCondition"]["state"] = "CONDITION_FAILED"

    run.on_sleep = fails_after_all

    CloudRunBackend().apply(run.settings(), UpdatePlan(updater=_NEW_UPDATER))
    assert run.image("ares-updater") == _OLD_UPDATER


def test_it_knows_itself_only_in_the_pool_its_settings_name(
    make, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make()
    me = CloudRunBackend().inspect_self(run.settings())
    assert (me.role, me.image) == (Role.OWNER, _OLD_UPDATER)

    # in a pool of any other name it updates the agent and leaves every updater alone
    monkeypatch.setenv("CLOUD_RUN_WORKER_POOL", "something-else")
    assert CloudRunBackend().inspect_self(run.settings()).role is Role.UNMANAGED


def test_no_right_to_its_own_pool_does_not_cost_the_agent_its_updates(
    make, monkeypatch: pytest.MonkeyPatch
) -> None:
    # given an updater granted the agent's pool and not its own
    run = make()
    run.refuse[("GET", "ares-updater")] = 403
    run.target_file.write_text(json.dumps({"version": "3.19.0"}))
    monkeypatch.setattr(main, "settings", run.settings())

    # when a new version is wanted
    main._tick(CloudRunBackend())

    # then the agent gets it
    assert run.image("ares-agent") == f"{_AGENT}:3.19.0"
    assert run.image_patches("ares-updater") == []


def test_an_outage_is_not_mistaken_for_a_choice_to_leave_the_updater_alone(make) -> None:
    run = make()
    run.refuse[("GET", "ares-updater")] = 503

    with pytest.raises(httpx.HTTPStatusError):
        CloudRunBackend().inspect_self(run.settings())


# --- an updater stopped halfway -----------------------------------------------------------------


class _Stopped(BaseException):
    """Cloud Run taking the updater's instance away. Not an Exception, so nothing can catch it."""


def _stop_halfway(run: _FakeCloudRun, *, after: float = 60) -> None:
    """Start moving the agent to _NEW, and stop that updater ``after`` seconds in."""
    stops_at = run.now + after

    def stop() -> None:
        if run.now >= stops_at:
            raise _Stopped

    run.on_sleep = stop
    with pytest.raises(_Stopped):
        CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0"))
    run.on_sleep = lambda: None


def test_the_way_back_is_recorded_in_the_request_that_moves_the_image(make) -> None:
    run = make()
    CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW, release="3.19.0"))

    first = run.patches[0]
    assert first["template"]["containers"][0]["image"] == _NEW
    assert json.loads(first["annotations"][ROLLBACK_IMAGES_KEY]) == [
        {"name": "ares-agent", "image": _OLD}
    ]
    assert first["annotations"][ROLLBACK_RELEASE_KEY] == "3.19.0"
    assert AGENT_RELEASE_KEY not in first["annotations"]  # wanted, not yet proven


def test_a_new_updater_finishes_a_move_that_worked(make) -> None:
    run = make()
    _stop_halfway(run, after=30)

    CloudRunBackend().reconcile(run.settings())

    assert run.image_patches("ares-agent") == [_NEW]
    assert run.pool("ares-agent")["annotations"] == {"team": "secops", AGENT_RELEASE_KEY: "3.19.0"}


# at 360s the old agent is still heartbeating most of the way through the wait, and its last one is
# recent enough to be mistaken for the new agent's
@pytest.mark.parametrize("rollout_seconds", [40, 360])
def test_a_new_updater_undoes_a_move_that_did_not(make, rollout_seconds: float) -> None:
    run = make(never_contacts=(_NEW,), rollout_seconds=rollout_seconds)
    _stop_halfway(run)

    CloudRunBackend().reconcile(run.settings())

    assert run.image_patches("ares-agent") == [_NEW, _OLD]
    assert run.pool("ares-agent")["annotations"] == {"team": "secops"}


def test_the_updater_does_not_follow_an_agent_still_on_trial(
    make, monkeypatch: pytest.MonkeyPatch
) -> None:
    # given a broken release, and an updater stopped while it waited on it
    run = make(never_contacts=(_NEW,))
    _stop_halfway(run)

    # when the next updater cannot finish that move, but otherwise carries on
    monkeypatch.setattr(CloudRunBackend, "reconcile", lambda *_: None)
    monkeypatch.setattr(main, "settings", run.settings())
    run.target_file.write_text(json.dumps({"version": "3.19.0"}))
    main._tick(CloudRunBackend())

    # then it does not take the agent for updated, and move itself to the same release
    assert CloudRunBackend().running_image(run.settings()) is None
    assert run.image_patches("ares-updater") == []


@pytest.mark.parametrize("theirs_works", [True, False])
def test_an_operators_change_after_an_interrupted_update_is_left_alone(
    make, theirs_works: bool
) -> None:
    # given an operator who, finding an update stopped halfway, deploys an image of their own.
    # gcloud keeps the pool's annotations, so what the update recorded is still there
    theirs = f"{_AGENT}@sha256:operator"
    run = make(never_contacts=(_NEW,) if theirs_works else (_NEW, theirs))
    _stop_halfway(run)
    pool = run.pool("ares-agent")
    pool["template"]["containers"][0]["image"] = theirs
    run.serving[pool["name"]] = theirs

    CloudRunBackend().reconcile(run.settings())

    # then it is neither replaced nor recorded as the release the update was going to
    assert run.image("ares-agent") == theirs
    assert run.pool("ares-agent")["annotations"] == {"team": "secops"}


@pytest.mark.parametrize("raw", ["not json", "[]", '{"name": "ares-agent"}'])
def test_an_unreadable_way_back_is_cleared_and_restores_nothing(make, raw: str) -> None:
    run = make(never_contacts=(_NEW,))
    _stop_halfway(run)
    run.pool("ares-agent")["annotations"][ROLLBACK_IMAGES_KEY] = raw

    CloudRunBackend().reconcile(run.settings())

    assert run.image_patches("ares-agent") == [_NEW]
    assert run.pool("ares-agent")["annotations"] == {"team": "secops"}


def test_a_put_back_that_fails_is_finished_later(make, caplog: pytest.LogCaptureFixture) -> None:
    # given a broken release, and Cloud Run refusing writes by the time that is known
    run = make(never_contacts=(_NEW,))

    def refuse_writes() -> None:
        run.refuse[("PATCH", "ares-agent")] = 503

    run.on_sleep = refuse_writes
    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False
    assert run.image("ares-agent") == _NEW
    assert f"gcloud run worker-pools update ares-agent --image {_OLD}" in caplog.text

    # when it takes them again
    run.on_sleep = run.refuse.clear
    CloudRunBackend().reconcile(run.settings())

    # then the old image goes back without anybody's help
    assert run.image("ares-agent") == _OLD


# --- the marker, and the whole loop -------------------------------------------------------------


@pytest.mark.parametrize("content", [None, "", "soon", "nan"])
def test_a_marker_that_says_nothing_is_not_proof(make, content: str | None) -> None:
    run = make(never_contacts=(_OLD, _NEW))
    run.marker.unlink(missing_ok=True)
    if content is not None:
        run.marker.write_text(content)

    assert CloudRunBackend().apply(run.settings(), UpdatePlan(agent=_NEW)) is False


def test_a_marker_that_is_a_link_is_not_followed(make, tmp_path: Path) -> None:
    # the agent's side of the bucket is untrusted, so a link out of it is not opened
    run = make(never_contacts=(_OLD, _NEW))
    run.marker.unlink(missing_ok=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("1")
    run.marker.symlink_to(elsewhere)

    assert cloudrun._last_contact(run.settings()) is None


def test_a_failed_update_waits_before_it_is_tried_again(
    make, monkeypatch: pytest.MonkeyPatch
) -> None:
    # given a release whose agent never works here
    broken = f"{_AGENT}:3.19.0"
    run = make(never_contacts=(broken,))
    run.target_file.write_text(json.dumps({"version": "3.19.0"}))
    monkeypatch.setattr(main, "settings", run.settings())

    # when the loop comes round again after undoing it
    main._tick(CloudRunBackend())
    main._tick(CloudRunBackend())

    # then it was tried once
    assert run.image_patches("ares-agent") == [broken, _OLD]


def test_cosign_logs_in_as_the_platform_only_on_cloud_run(monkeypatch: pytest.MonkeyPatch) -> None:
    # given the command cosign is run with
    ran: list[list[str]] = []

    def run(cmd: list[str], **_: object) -> types.SimpleNamespace:
        ran.append(cmd)
        return types.SimpleNamespace(returncode=1, stdout="", stderr="no")

    monkeypatch.setattr(verify.subprocess, "run", run)
    settings = UpdaterSettings(require_signature=True)

    # when an image is verified on Docker or Kubernetes, and then on Cloud Run
    monkeypatch.delenv("CLOUD_RUN_WORKER_POOL", raising=False)
    verify.verify(_NEW, settings)
    monkeypatch.setenv("CLOUD_RUN_WORKER_POOL", "ares-updater")
    verify.verify(_NEW, settings)

    # then only Cloud Run, whose images are in a private repository, gets a login
    elsewhere, here = ran
    assert "--k8s-keychain" not in elsewhere
    assert sorted(here) == sorted([*elsewhere, "--k8s-keychain"])


def test_the_token_is_asked_for_on_every_request(monkeypatch: pytest.MonkeyPatch) -> None:
    # a wait can outlive the token it started with
    issued = iter(["first", "second"])
    monkeypatch.setattr(
        cloudrun, "_metadata", lambda _path: json.dumps({"access_token": next(issued)})
    )
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["Authorization"])
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler), auth=cloudrun._MetadataToken()) as run:
        run.get("https://run.googleapis.com/v2/a")
        run.get("https://run.googleapis.com/v2/b")

    assert seen == ["Bearer first", "Bearer second"]


def test_both_pools_are_looked_for_where_this_one_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = {
        "instance/region": "projects/123456789/regions/europe-west3",
        "project/project-id": "acme-dev",
    }
    monkeypatch.setattr(cloudrun, "_metadata", answers.__getitem__)
    cloudrun._parent.cache_clear()
    try:
        assert cloudrun._parent() == _PARENT
    finally:
        cloudrun._parent.cache_clear()


# --- the documented install ---------------------------------------------------------------------

_REPO = Path(__file__).resolve().parents[1]


def _readme_section() -> str:
    readme = (_REPO / "README.md").read_text()
    start = readme.index("### Option E: Google Cloud Run")
    return readme[start : readme.index("\n### ", start + 10)]


#: what the live check has to name for itself
_NAMED_BY_THE_CHECK = {"--image", "--network", "--subnet", "--set-secrets", "--set-env-vars"}


def _deploys(text: str) -> list[dict[str, str]]:
    """The flags of each `gcloud run worker-pools deploy` in ``text``, in order, with what they are
    set to unless that is a name of the live check's own."""
    commands = re.findall(r"run worker-pools deploy ((?:[^\n]*\\\n)*[^\n]*)", text)
    flags = [dict(re.findall(r'(--[a-z-]+) ("[^"]*"|\S+)', command)) for command in commands]
    return [
        {flag: "" if flag in _NAMED_BY_THE_CHECK else value for flag, value in found.items()}
        for found in flags
    ]


def _roles(text: str) -> set[str]:
    return set(re.findall(r"--role (roles/[A-Za-z.]+)", text))


def test_the_live_check_deploys_what_the_readme_tells_people_to() -> None:
    # given the README's agent and updater, and the ones scripts/e2e_cloudrun.sh proves
    documented = _deploys(_readme_section())
    check = (_REPO / "scripts" / "e2e_cloudrun.sh").read_text()
    proven = _deploys(check)

    # then they are the same, but for the settings the check needs to point at its stand-in Ares
    assert len(documented) == 2
    for deployed in proven:
        deployed.pop("--set-env-vars")
    assert proven == documented

    # and so are the roles: a wider one in either place would go unproven, or unnoticed
    assert _roles(_readme_section()) == _roles(check)


def test_removing_an_install_from_a_new_shell_cannot_delete_anything_else() -> None:
    # given that `gcloud storage rm --recursive gs://` deletes every bucket in the project, and that
    # an install is removed long after the shell that made it, and its variables, are gone
    section = _readme_section()
    removal = section[section.index("To remove it all") :]

    # then the block sets every name it uses, and even an empty one leaves part of the bucket's name
    used = set(re.findall(r"\$\{?([A-Z_]+)", removal))
    assert used <= set(re.findall(r"\b([A-Z_]+)=<", removal))
    assert re.findall(r"storage rm --recursive (.+)", removal) == ['"gs://$PROJECT-ares-agent"']


def test_the_agents_login_is_not_readable_by_everybody_who_can_view_the_project() -> None:
    # given that Google lets project viewers read every new bucket, then the install takes that away
    assert re.search(
        r'remove-iam-policy-binding "gs://\$BUCKET" \\\n\s+--member "projectViewer:\$PROJECT" '
        r"--role roles/storage\.legacyObjectReader",
        _readme_section(),
    )


def test_the_install_pulls_what_it_verified_through_a_repository_of_its_own() -> None:
    # given that Cloud Run serves a Docker Hub image that is not popular through a mirror that
    # refuses it as often as not
    section = _readme_section()

    # then both pools are deployed from the operator's repository, at the digests just verified
    images = re.findall(r'--image "([^"]+)"', section)
    assert set(images) == {
        "$HUB/${ARES_AGENT_DIGEST#docker.io/}",
        "$HUB/${ARES_UPDATER_DIGEST#docker.io/}",
    }


def test_the_bucket_is_mounted_as_the_user_the_agent_runs_as() -> None:
    # given the uid and gid the agent image creates
    dockerfile = (_REPO / "Dockerfile").read_text()
    ids = dict(re.findall(r"^ARG (UID|GID)=(\d+)$", dockerfile, re.M))

    # then the README mounts /data as that user: the agent is not root and could not write otherwise
    assert f"mount-options=uid={ids['UID']};gid={ids['GID']}" in _readme_section()
