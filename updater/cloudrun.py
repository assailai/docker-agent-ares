"""Cloud Run backend: move the agent's worker pool, and then this updater's own, to a new image.

A worker pool is Cloud Run's always-on container with no port, which is the shape of both halves of
an Ares install. The agent runs in one pool and this updater in another, never as a sidecar: every
container of an instance shares its service account, so a sidecar would hand the target-facing agent
the right to replace its own image. Two pools keep that right here, as the projected ServiceAccount
token does on Kubernetes.

They share the agent's /data, a Cloud Storage bucket this side mounts read-only. The version to move
to arrives through it, and so does the proof that a move worked. Cloud Run reports a worker pool
ready once its container has started and checks nothing after that: one that exits at once, over and
over, still reads as ready (scripts/e2e_cloudrun.sh), and so does an agent that cannot work. What
shows it working is ``last-contact``, which the agent writes after each answered heartbeat, so a move
counts only once that is newer than the rollout.

Cloud Run does not go back to the previous image by itself, so this does. The previous image is also
recorded on the pool in the request that replaces it, because an updater stopped halfway (Google
moves instances for maintenance) would otherwise leave nobody to undo a bad move: whoever starts
next settles it in :meth:`CloudRunBackend.reconcile`.
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Generator
from enum import StrEnum
from functools import lru_cache
from pathlib import Path

import httpx

from updater.backend import (
    AGENT_RELEASE_KEY,
    ROLLBACK_DEADLINE_KEY,
    ROLLBACK_IMAGES_KEY,
    ROLLBACK_RELEASE_KEY,
    Role,
    SelfInspection,
    UpdatePlan,
    read_restore_point,
)
from updater.config import UpdaterSettings

logger = logging.getLogger("ares.updater.cloudrun")

_API = "https://run.googleapis.com/v2"
_METADATA = "http://metadata.google.internal/computeMetadata/v1"
#: set by Cloud Run in every worker pool container, to the pool's own name
_POOL_ENV = "CLOUD_RUN_WORKER_POOL"
_TIMEOUT = 60.0

_ROLLOUT_INTERVAL = 5.0
# consecutive clean polls before a pool with no other proof of life is believed
_ROLLOUT_SETTLE_CHECKS = 3
# Covers a cold image pull, the minute or more Google says a new instance can wait for its VPC
# connection, the 30s between marker writes, and the marker's own delay through the bucket mount.
# Under the 15 minutes after which the dashboard calls an update failed.
_ROLLOUT_DEADLINE = 420.0
# The outgoing instance keeps heartbeating until it is stopped (SIGTERM, then 10s), so a contact
# this soon after the rollout could still be the old agent's.
_HANDOVER_SECONDS = 30.0
# how old the marker may be and still mean "working now": written every 30s, read through a mount
# that may cache it for 60s
_CONTACT_FRESH_SECONDS = 120.0
# the marker is one epoch timestamp; the agent writes it, so the read is bounded
_MAX_CONTACT_BYTES = 64

_ROLLBACK_KEYS = (ROLLBACK_IMAGES_KEY, ROLLBACK_DEADLINE_KEY, ROLLBACK_RELEASE_KEY)


class _Rollout(StrEnum):
    UP = "up"
    PENDING = "pending"
    FAILED = "failed"


class _MetadataToken(httpx.Auth):
    """Signs each request with the pool's own service account.

    Asked for per request, not per client: one rollout can outlive the token it started with, and
    the metadata server answers from its cache.
    """

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        token = json.loads(_metadata("instance/service-accounts/default/token"))["access_token"]
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


def on_cloud_run() -> bool:
    return bool(os.environ.get(_POOL_ENV))


class CloudRunBackend:
    def available(self) -> bool:
        return on_cloud_run()

    def running_image(self, settings: UpdaterSettings) -> str | None:
        """The agent's image, once Cloud Run says that image is the one serving.

        After a failed rollout the pool still names the image that failed while the previous
        revision goes on running, so the template alone would report a move that never happened.
        """
        with _client() as run:
            pool = _get_pool(run, settings.container_name)
        if pool is None or _rollout(pool) is not _Rollout.UP:
            return None
        return _image_in(pool, container=settings.container_name)

    def agent_release(self, settings: UpdaterSettings) -> str | None:
        """The release this updater stamped on the agent's pool. The agent's service account has no
        Cloud Run permission, so the agent cannot write it."""
        with _client() as run:
            pool = _get_pool(run, settings.container_name)
        return None if pool is None else _annotations(pool).get(AGENT_RELEASE_KEY)

    def reconcile(self, settings: UpdaterSettings) -> None:
        """Settle a move an updater started and was stopped before finishing."""
        with _client() as run:
            pool = _get_pool(run, settings.container_name)
            if pool is None:
                return
            annotations = _annotations(pool)
            raw = annotations.get(ROLLBACK_IMAGES_KEY)
            if not raw:
                return
            try:
                deadline = float(annotations.get(ROLLBACK_DEADLINE_KEY, "0"))
            except ValueError:
                deadline = 0.0
            if time.time() < deadline:
                return  # still inside the time the move was given
            contact = _last_contact(settings)
            working = contact is not None and time.time() - contact < _CONTACT_FRESH_SECONDS
            if _rollout(pool) is _Rollout.UP and working:
                logger.info("the recorded rollout is up; stamping its release and clearing the point")
                _annotate(run, pool, _settled(annotations, annotations.get(ROLLBACK_RELEASE_KEY)))
                return
            previous = read_restore_point(raw)
            if not previous:
                _annotate(run, pool, _settled(annotations, None))
                return
            image = previous[0]["image"]
            logger.error("the rollout recorded at the last update never came up; restoring %s", image)
            _set_image(run, pool, settings.container_name, image, _settled(annotations, None))

    def inspect_self(self, settings: UpdaterSettings) -> SelfInspection:
        name = settings.self_container_name
        if os.environ.get(_POOL_ENV) != name:
            return SelfInspection(role=Role.UNMANAGED)
        with _client() as run:
            try:
                pool = _get_pool(run, name)
            except httpx.HTTPStatusError as exc:
                # An install that grants this updater the agent's pool and not its own is a choice
                # (change control), and must not cost the agent its updates.
                if exc.response.status_code != httpx.codes.FORBIDDEN:
                    raise
                pool = None
        image = None if pool is None else _image_in(pool, container=name)
        if image is None:
            return SelfInspection(role=Role.UNMANAGED)
        return SelfInspection(role=Role.OWNER, image=image)

    def remove_predecessor(self, settings: UpdaterSettings) -> None:
        """Nothing to remove: Cloud Run stops the old revision's instance itself."""

    def apply(self, settings: UpdaterSettings, plan: UpdatePlan) -> bool:
        """Move the agent's pool and see it work, then move this updater's own.

        Blocks for up to ``_ROLLOUT_DEADLINE`` per pool. The updater's own move normally ends this
        process partway through the wait. Still being here means the new revision has not replaced
        it, which is what leaves somebody to put the old image back.
        """
        with _client() as run:
            if plan.agent and not _move(
                run, settings, settings.container_name, plan.agent, release=plan.release, is_agent=True
            ):
                return False
            if plan.updater:
                _move(
                    run, settings, settings.self_container_name, plan.updater, release=None, is_agent=False
                )
        return True


def _move(
    run: httpx.Client,
    settings: UpdaterSettings,
    name: str,
    image: str,
    *,
    release: str | None,
    is_agent: bool,
) -> bool:
    """Put ``image`` on the pool and wait for it to work; put the old one back when it does not."""
    pool = _get_pool(run, name)
    previous = None if pool is None else _image_in(pool, container=name)
    if pool is None or previous is None:
        logger.error("worker pool %s is gone, or has no container of that name; not updating it", name)
        return False
    annotations = _annotations(pool)
    if is_agent:
        # in the same request as the image, so there is no moment with a new image and no way back
        annotations[ROLLBACK_IMAGES_KEY] = json.dumps(
            [{"name": name, "image": previous}], separators=(",", ":")
        )
        annotations[ROLLBACK_DEADLINE_KEY] = f"{time.time() + _ROLLOUT_DEADLINE:.0f}"
        if release:
            annotations[ROLLBACK_RELEASE_KEY] = release
    _set_image(run, pool, name, image, annotations)
    logger.info("moving worker pool %s to %s; waiting for it to come up", name, image)

    if _await_rollout(run, settings, name, image, is_agent=is_agent):
        logger.info("worker pool %s is up on %s", name, image)
        if is_agent:
            pool = _get_pool(run, name)
            if pool is not None:
                _annotate(run, pool, _settled(_annotations(pool), release))
        return True

    # read again rather than reusing what was read before the move: an operator may have changed
    # the pool meanwhile, and their image is not ours to replace
    pool = _get_pool(run, name)
    if pool is None:
        logger.warning("worker pool %s was removed during the update", name)
        return False
    if _image_in(pool, container=name) != image:
        logger.warning("worker pool %s was changed during the update; leaving it as it is", name)
        if is_agent:  # or the next reconcile would put our previous image over theirs
            _annotate(run, pool, _settled(_annotations(pool), None))
        return False
    logger.error("worker pool %s did not come up on %s; putting %s back", name, image, previous)
    try:
        _set_image(run, pool, name, previous, _settled(_annotations(pool), None))
    except httpx.HTTPError as exc:
        logger.error(
            "could not put worker pool %s back (%s). Restore it by hand: "
            "gcloud run worker-pools update %s --image %s",
            name,
            exc,
            name,
            previous,
        )
    return False


def _await_rollout(
    run: httpx.Client, settings: UpdaterSettings, name: str, image: str, *, is_agent: bool
) -> bool:
    """Whether the pool came up on ``image`` inside the deadline, and, for the agent, whether the
    new instance then reached Ares."""
    deadline = time.monotonic() + _ROLLOUT_DEADLINE
    up_since: float | None = None
    checks = 0
    while time.monotonic() < deadline:
        time.sleep(_ROLLOUT_INTERVAL)
        pool = _get_pool(run, name)
        if pool is None or _image_in(pool, container=name) != image:
            return False  # removed, or moved on by somebody else: not this rollout any more
        state = _rollout(pool)
        if state is _Rollout.FAILED:
            return False
        if state is _Rollout.PENDING:
            up_since, checks = None, 0
            continue
        checks += 1
        if up_since is None:
            up_since = time.time()
        if is_agent:
            contact = _last_contact(settings)
            if contact is not None and contact > up_since + _HANDOVER_SECONDS:
                return True
        elif checks >= _ROLLOUT_SETTLE_CHECKS:
            return True
    return False


def _rollout(pool: dict) -> _Rollout:
    """Whether the pool is running what it was last asked to run."""
    if pool.get("reconciling"):
        return _Rollout.PENDING
    state = (pool.get("terminalCondition") or {}).get("state")
    # before the generations: a failed rollout leaves observedGeneration on the last one that
    # served, for good, so comparing them first would read a failure as still in progress
    if state == "CONDITION_FAILED":
        return _Rollout.FAILED
    # int64, which this API sends as strings
    if pool.get("observedGeneration") != pool.get("generation"):
        return _Rollout.PENDING
    return _Rollout.UP if state == "CONDITION_SUCCEEDED" else _Rollout.PENDING


def _last_contact(settings: UpdaterSettings) -> float | None:
    """When the agent last reached Ares, from the marker it keeps beside the version handoff.

    Opened the way main._read_target opens the handoff, for the same reason: the container this one
    is isolated from writes it.
    """
    path: Path = settings.target_file.with_name("last-contact")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        return float(os.read(fd, _MAX_CONTACT_BYTES))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


def _annotations(pool: dict) -> dict[str, str]:
    return dict(pool.get("annotations") or {})


def _settled(annotations: dict[str, str], release: str | None) -> dict[str, str]:
    """``annotations`` without the restore point, stamped with ``release`` when a move proved it.

    The only place AGENT_RELEASE_KEY is written, so the downgrade floor never sits on a release
    that did not run.
    """
    kept = {key: value for key, value in annotations.items() if key not in _ROLLBACK_KEYS}
    if release:
        kept[AGENT_RELEASE_KEY] = release
    return kept


def _container_in(pool: dict, *, container: str) -> dict | None:
    """The container this updater manages. ``gcloud`` names a lone container itself, so one that is
    alone needs no matching name; beside others, only an exact name will do."""
    containers = (pool.get("template") or {}).get("containers") or []
    if len(containers) == 1:
        return containers[0]
    return next((c for c in containers if c.get("name") == container), None)


def _image_in(pool: dict, *, container: str) -> str | None:
    found = _container_in(pool, container=container)
    return None if found is None else found.get("image")


def _set_image(
    run: httpx.Client, pool: dict, container: str, image: str, annotations: dict[str, str]
) -> None:
    """Replace one container's image and nothing else the pool was deployed with."""
    template = json.loads(json.dumps(pool["template"]))
    # a revision name is used once, so one the operator chose would make every later move fail
    template.pop("revision", None)
    found = _container_in({"template": template}, container=container)
    if found is None:
        raise ValueError(f"worker pool has no container {container}")
    found["image"] = image
    _patch(run, pool, {"template": template, "annotations": annotations})


def _annotate(run: httpx.Client, pool: dict, annotations: dict[str, str]) -> None:
    _patch(run, pool, {"annotations": annotations})


def _patch(run: httpx.Client, pool: dict, changes: dict) -> None:
    """Write ``changes`` onto the pool as it was read. The etag makes Cloud Run refuse the write if
    anybody changed the pool since, and the next tick starts again from what is there now."""
    resp = run.patch(
        f"/{pool['name']}",
        params={"updateMask": ",".join(sorted(changes))},
        json={"name": pool["name"], "etag": pool.get("etag", ""), **changes},
    )
    _raise_for_status(resp)


def _get_pool(run: httpx.Client, name: str) -> dict | None:
    resp = run.get(f"/{_parent()}/workerPools/{name}")
    if resp.status_code == httpx.codes.NOT_FOUND:
        return None
    _raise_for_status(resp)
    return resp.json()


def _raise_for_status(resp: httpx.Response) -> None:
    """raise_for_status, with Google's own reason in the message: a missing role is a bare 403
    otherwise, and which one is missing is all the operator needs."""
    if not resp.is_error:
        return
    try:
        reason = resp.json()["error"]["message"]
    except (ValueError, KeyError, TypeError):
        reason = resp.text[:200]
    raise httpx.HTTPStatusError(
        f"Cloud Run answered {resp.status_code} to {resp.request.method} {resp.request.url.path}: {reason}",
        request=resp.request,
        response=resp,
    )


def _metadata(path: str) -> str:
    resp = httpx.get(f"{_METADATA}/{path}", headers={"Metadata-Flavor": "Google"}, timeout=10.0)
    resp.raise_for_status()
    return resp.text


@lru_cache(maxsize=1)
def _parent() -> str:
    """``projects/<id>/locations/<region>``: both pools are where this one is."""
    region = _metadata("instance/region").rsplit("/", 1)[-1]
    return f"projects/{_metadata('project/project-id')}/locations/{region}"


def _client() -> httpx.Client:
    return httpx.Client(base_url=_API, auth=_MetadataToken(), timeout=_TIMEOUT)
