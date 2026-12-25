"""Companion auto-updater: keep the agent, and itself, on the version the server marks current.

Reads the desired version from the shared file the agent writes, and on drift verifies the
target image's signature and applies it via the platform (Docker recreate / k8s rolling
update / Cloud Run revision). The agent stays unprivileged; only this updater touches the runtime.

The agent moves first. The updater follows to the same release once the agent is on it (in the same
tick when both are behind), verified against the same signer, so a fix in the updater reaches every
install rather than only the ones that are reinstalled (ARES-2049).
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import time
from pathlib import Path

from pydantic import BaseModel

from updater import tlsconf, verify
from updater.backend import Backend, Role, SelfInspection, UpdatePlan
from updater.cloudrun import CloudRunBackend
from updater.config import repo_of, settings, tag_of
from updater.dockerd import DockerBackend
from updater.kube import K8sBackend

logger = logging.getLogger("ares.updater")

# k8s wins if both somehow look available (e.g. a socket mounted inside a pod).
_BACKENDS: list[Backend] = [K8sBackend(), CloudRunBackend(), DockerBackend()]


def _configure_logging() -> None:
    """Raise the verbosity of ``ares.*`` only, never of the dependencies.

    Same reasoning as the agent's: handing the level to ``basicConfig`` sets the **root** level and
    would enable third-party DEBUG (httpcore traces every request over the docker socket). Root
    stays INFO; only our own loggers follow ``ARES_LOG_LEVEL``.
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("ares").setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))


def _pick_backend() -> Backend | None:
    return next((backend for backend in _BACKENDS if backend.available()), None)


# The handoff the agent writes is one small JSON object, `{"version": "x.y.z"}`, so a few hundred
# bytes is already generous. The bound matters because the agent writes this file and the updater
# is the privileged half: an unbounded read of a file the unprivileged container controls is a way
# to push this process past its memory limit and restart it on demand.
_MAX_TARGET_BYTES = 4096


def _read_target() -> str | None:
    """The version the agent wants, or None when there is nothing usable to read.

    Opened rather than read whole: the file comes from the container this one is isolated from, so
    it is opened without following a symlink and without blocking on a FIFO, checked to be an
    ordinary file, and read up to a small bound. Anything else is ignored rather than fatal, since
    a missing or malformed handoff just means no update is queued.
    """
    try:
        fd = os.open(settings.target_file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return None  # not written yet, or not a plain file we may open: no update is queued
    try:
        handle = os.fdopen(fd, "rb")
    except OSError:
        # the wrapper owns the descriptor once it exists, so this is the one window in which
        # closing it is still ours to do. The updater reads this file on every tick, forever.
        os.close(fd)
        return None
    with handle:
        try:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                logger.warning("ignoring update target at %s: not a regular file", settings.target_file)
                return None
            raw = handle.read(_MAX_TARGET_BYTES + 1)
        except OSError:
            return None
    if len(raw) > _MAX_TARGET_BYTES:
        logger.warning("ignoring update target at %s: larger than %d bytes", settings.target_file, _MAX_TARGET_BYTES)
        return None
    try:
        target = json.loads(raw)
    except (ValueError, RecursionError):
        # RecursionError is a RuntimeError, not a ValueError, so deeply nested input needs naming
        # here or it would escape the handler and end the tick.
        logger.warning("ignoring malformed update target at %s", settings.target_file)
        return None
    version = target.get("version") if isinstance(target, dict) else None
    return version if isinstance(version, str) and version else None


# in-memory cache of target version -> the digest ref cosign verified for it. Lets a steady
# state skip re-verifying every tick (an updater restart re-verifies once rather than
# re-applying); the updater mounts the shared data dir read-only, so this stays in memory.
_verified: dict[str, str] = {}  # for the agent's image
_verified_self: dict[str, str] = {}  # for this updater's own
# target version -> monotonic time before which moving the updater is not tried again. A failed
# move (no such image in the repo it runs from, or a successor that crashes) would otherwise repeat
# on every tick, every poll_seconds, for as long as the target stands.
_self_retry_after: dict[str, float] = {}
_SELF_RETRY_SECONDS = 1800.0
# target version -> monotonic time before which applying it to the AGENT is not tried again. A
# replacement that did not stay up (docker), or a rollout that was rolled back (k8s), would
# otherwise repeat every poll_seconds for as long as the target stands: pull, create, wait, delete,
# and a cosign subprocess each time.
_apply_retry_after: dict[str, float] = {}
_APPLY_RETRY_SECONDS = 1800.0
_predecessor_removed = False
_said_unmanaged = False
# the release this image was built as (Dockerfile.updater writes it); absent outside an image
_RELEASE_FILE = Path(__file__).with_name("RELEASE")
# Anchored at BOTH ends, which is load-bearing rather than tidy. _resolve builds f"{repo}:{target}"
# and an OCI reference may carry a tag *and* a digest, where the digest wins. Left open at the end,
# "3.99.0@sha256:<an old release's digest>" read as 3.99.0, cleared the floor, verified (that digest
# carries a genuine main signature) and pulled the old image: the downgrade this guard exists to
# stop, wearing a newer release's name. The same opening admitted "3.15.0-rc1" and "3.15.0 ".
_RELEASE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_declined_downgrades: set[str] = set()  # the updater's own move
# the agent's. Separate, because either guard may be off while the other is on.
_declined_rollbacks: set[str] = set()
# The highest agent release this updater has read from the stamp. Monotonic, like the agent's scope
# bound: a successful read raises it, a failed read leaves it. This is what keeps a transient API or
# engine error from dropping the floor back to the updater's own baked release for a tick. Read
# through _read_agent_release and passed into the floor functions, never reached as a global by them.
_agent_release_seen: str | None = None


class _Resolution(BaseModel):
    current: bool
    pinned: str | None = None  # the verified digest to move to; None when refused (fail-closed)


def _resolve(
    *, running: str, target: str, repo: str, role: str, cache: dict[str, str]
) -> _Resolution:
    """Whether ``running`` is already on ``target``, and if not, the verified image to move to.

    ``role`` (``agent`` / ``updater``) is the cosign ``ares.image`` annotation the signature must
    carry, so a repointed tag serving the other image's digest fails verification (see verify.verify).
    """
    if tag_of(running) == target or cache.get(target) == running:
        return _Resolution(current=True)  # on the target's own tag (initial deploy) or its digest
    image = f"{repo}:{target}"
    logger.info("update requested: target %s (%s)", target, image)
    # the verified digest ref, or None (fail-closed). release=target binds the signature to the
    # version this tag claims to be.
    pinned = verify.verify(image, settings, role=role, release=target)
    if pinned is None:
        return _Resolution(current=False)
    cache[target] = pinned
    if running == pinned:
        return _Resolution(current=True)  # already running the verified digest; cache primed
    return _Resolution(current=False, pinned=pinned)


def _release_key(version: str) -> tuple[int, int, int] | None:
    """``3.14.0`` (or ``v3.14.0``) -> ``(3, 14, 0)``; None when it is not a plain release.

    A suffix of any kind makes it None, ``3.15.0-rc1`` and ``3.99.0@sha256:...`` alike. See the
    anchors on :data:`_RELEASE` for why the second one matters.
    """
    match = _RELEASE.match(version)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _own_release() -> str | None:
    try:
        return _RELEASE_FILE.read_text().strip() or None
    except OSError:
        return None  # not an image build: a checkout, or the tests


def _read_agent_release(backend: Backend) -> str | None:
    """The agent's recorded release, remembered across ticks so the floor never drops on a failed read.

    A temporary API or engine error used to null the observation for that tick, which pulled the
    floor back to this updater's own baked release and reopened the gap :func:`_agent_floor` closes.
    So a read that fails keeps the last value that was read successfully, and a successful read only
    ever raises it (monotonic by release, like the agent's scope bound). The one place the stamp is
    read, so ``_tick`` and ``_report_floor`` share this try/except instead of each keeping their own.
    """
    global _agent_release_seen
    try:
        stamped = backend.agent_release(settings)
    except Exception as exc:  # noqa: BLE001 - a failed read must never drop the floor
        logger.debug("could not read the agent's recorded release: %s", exc)
        return _agent_release_seen
    new_key = _release_key(stamped or "")
    seen_key = _release_key(_agent_release_seen or "")
    if new_key is not None and (seen_key is None or new_key > seen_key):
        _agent_release_seen = stamped
    return _agent_release_seen


def _floor() -> tuple[int, int, int] | None:
    """The release the agent is not taken below, or None when the guard is off entirely.

    None in a checkout and in the tests, where no RELEASE is baked in, which is what lets
    ``scripts/e2e_updater.sh`` drive the loop with ``3.19`` and ``99.99.99-nope``. It is also None
    for an image whose RELEASE is not a plain ``x.y.z`` - ``Dockerfile.updater`` refuses to build
    one, and ``main`` says so at startup if one ever reaches a host anyway.

    Applies to the UPDATER's own moves. The agent's floor is :func:`_agent_floor`, which is this
    or higher.
    """
    return _release_key(_own_release() or "")


def _agent_floor(observed: str | None) -> tuple[int, int, int] | None:
    """The release the agent is not taken below: the highest this install is known to have reached.

    This used to be :func:`_floor` alone, the updater's own baked release, which stops advancing
    whenever self-update is off or the updater cannot identify its own container. The agent keeps
    moving forward meanwhile, so an updater on 3.15.0 beside an agent on 3.18.0 would still accept
    3.16.0 from a rogue control plane and reinstate everything fixed in between.

    So the floor is also what the agent is observed to be on (``observed``), read from a record the
    agent cannot write via :func:`_read_agent_release`, which keeps its last value across a failed
    read so one transient error cannot drop the floor.

    Still fails open rather than closed - an install with no stamp yet and no baked release has no
    floor - because a floor that can wedge an install is worse than one that narrows an attack.
    """
    floors = [key for key in (_floor(), _release_key(observed or "")) if key is not None]
    return max(floors) if floors else None


def _is_backwards(target: str) -> bool:
    """True when ``target`` is older than this updater's own release, or is no release at all while
    that one is known. The updater never moves itself backwards: marking an older release current
    moves the agent back, but an updater taken below 3.14.0 could never update itself again."""
    own = _floor()
    if own is None:
        return False  # no release baked in, so nothing to compare against
    wanted = _release_key(target)
    return wanted is None or wanted < own


def _rollback_reason(target: str, *, observed: str | None) -> tuple[str, bool] | None:
    """Why the agent must not be moved to ``target``, and whether an operator may override it.

    ``(reason, overridable)``, or None when the target is fine. Two refusals, and only one of
    them is a judgement call:

    * **not a release at all** - ``latest``, ``sha-<...>``, a branch tag, a version carrying a
      digest. CI signs those too, so the signature gate does not narrow them, and no operator
      rollback needs them: the thing an operator rolls back *to* is a release. Never overridable,
      because that is the shape the floor can be walked around with (see :data:`_RELEASE`).
    * **below the floor** - a genuine older release. This is the one an operator may legitimately
      want, so ``ARES_UPDATE_ALLOW_DOWNGRADE`` admits it.

    ``observed`` is the agent's recorded release, passed in from :func:`_read_agent_release` so this
    reaches no module state of its own.
    """
    floor = _agent_floor(observed)
    if floor is None:
        return None  # the guard is off: see _floor
    wanted = _release_key(target)
    if wanted is None:
        return (f"{target} is not a release version", False)
    if wanted < floor:
        return (f"{target} is older than {'.'.join(str(part) for part in floor)}", True)
    return None


def _agent_may_move(target: str, *, observed: str | None) -> bool:
    """Whether the agent may be moved to ``target`` at all, before any image is verified.

    The signature gate proves an image was built and signed by this repo's workflow. It does not
    prove the version is the current one, and the version handoff is the untrusted half: it comes
    from the control plane, and it is WRITTEN by the agent container, whose compromise is the
    thing the signature gate exists to survive. Without this, naming an old but genuinely signed
    release reintroduces every vulnerability fixed since, and naming a signed non-release build
    (``latest``, ``sha-<...>``, a branch tag - CI signs those too) picks from a far larger pool.

    The floor is the higher of two releases: this updater's own baked release, and the release the
    agent is recorded as being on (``observed``, from :func:`_read_agent_release`). The baked one is
    set at image build from the single version source, out of reach of the environment and of /data;
    the agent's recorded one is read from a container label or Deployment annotation the agent cannot
    write. Taking the higher is what closed the old gap, where self-update being off (or an updater
    that cannot identify its own container) froze the floor at the updater's install release while
    the agent moved past it, so a rogue control plane could reinstate anything fixed in between.

    It fails open rather than closed, which weakens the guard but can never freeze an install:
    a checkout has no baked release and no stamp, so the guard is off entirely. ``main`` still
    reports the floor and its two sources once at startup, so an operator can see which one is in
    force.
    """
    refusal = _rollback_reason(target, observed=observed)
    if refusal is None:
        return True
    reason, overridable = refusal
    said = target in _declined_rollbacks
    _declined_rollbacks.add(target)
    if overridable and settings.allow_downgrade:
        if not said:
            logger.warning("ARES_UPDATE_ALLOW_DOWNGRADE is set; moving the agent back (%s)", reason)
        return True
    if not said:
        logger.warning(
            "refusing to move the agent to %s: %s%s",
            target,
            reason,
            " (set ARES_UPDATE_ALLOW_DOWNGRADE=true on this host to override)"
            if overridable
            else "; only a plain x.y.z release is ever applied, with or without the override",
        )
    return False


def _self_target(me: SelfInspection, target: str) -> str | None:
    """The verified image this updater should move to, or None to stay where it is. An image
    cosign refuses starts the retry wait, so the next ticks do not ask again."""
    if not settings.self_update or me.role is not Role.OWNER or me.image is None:
        return None
    if _is_backwards(target):
        if target not in _declined_downgrades:
            own = _own_release()
            logger.info("staying on release %s rather than moving back to %s", own, target)
            _declined_downgrades.add(target)
        return None
    if time.monotonic() < _self_retry_after.get(target, 0.0):
        return None
    # derived from this updater's own image, as the agent's is from the agent's: it can only move to
    # a new tag of the image it already runs.
    mine = _resolve(
        running=me.image,
        target=target,
        repo=repo_of(me.image),
        role="updater",
        cache=_verified_self,
    )
    if not mine.current and mine.pinned is None:
        _self_retry_after[target] = time.monotonic() + _SELF_RETRY_SECONDS
    return mine.pinned


def _settle_role(backend: Backend, me: SelfInspection) -> None:
    """What a role asks for once per process: an owner removes a predecessor that handed over to it
    and could not remove itself; an updater that cannot find its own container says so."""
    global _predecessor_removed, _said_unmanaged
    if me.role is Role.OWNER and not _predecessor_removed:
        backend.remove_predecessor(settings)
        _predecessor_removed = True
    if me.role is Role.UNMANAGED and settings.self_update and not _said_unmanaged:
        logger.info(
            "cannot identify its own container as %s; updating the agent only "
            "(ARES_UPDATE_SELF_CONTAINER_NAME names it)",
            settings.self_container_name,
        )
        _said_unmanaged = True


def _tick(backend: Backend) -> None:
    # Before the target is even read: a restore point left by a previous process is owed whether
    # or not an update is queued now, and on the shipped Kubernetes topology the process that
    # recorded it was destroyed by its own patch (see K8sBackend.reconcile).
    try:
        backend.reconcile(settings)
    except Exception as exc:  # noqa: BLE001 - a failed reconcile must not stop the update loop
        logger.warning("could not reconcile the last update (%s); will try again", exc)
    target = _read_target()
    if not target:
        return
    # read once per tick, so the floor below tracks the agent rather than this updater's own baked
    # release (see _agent_floor), and kept across a failed read so one transient error cannot drop it.
    observed = _read_agent_release(backend)
    me = backend.inspect_self(settings)
    if me.role is Role.STANDBY:
        return  # another container holds this updater's name: a handoff to this one is in flight
    _settle_role(backend, me)
    # before running_image and before _resolve: a refused target must still cost nothing, and a
    # cosign subprocess every poll_seconds for a target that stands forever is not nothing.
    if not _agent_may_move(target, observed=observed):
        return
    running = backend.running_image(settings)
    if running is None:
        return  # no agent yet
    if time.monotonic() < _apply_retry_after.get(target, 0.0):
        return  # this target was applied and did not stick; wait before spending another verify

    # the repo is derived from the running agent's image, so the updater can only move to a new
    # tag of the same image the agent already runs (ARES_UPDATE_IMAGE_REPO overrides it).
    agent = _resolve(
        running=running,
        target=target,
        repo=settings.image_repo or repo_of(running),
        role="agent",
        cache=_verified,
    )
    if not agent.current and agent.pinned is None:
        return  # the agent's update was refused; the updater waits for the agent
    plan = UpdatePlan(agent=agent.pinned, updater=_self_target(me, target), release=target)
    if not (plan.agent or plan.updater):
        return
    try:
        applied = backend.apply(settings, plan)
    finally:
        # a Docker handoff that succeeds never returns here, and k8s replaces this process with the
        # rollout. Still being here means the updater was not replaced: wait before trying again.
        if plan.updater:
            _self_retry_after[target] = time.monotonic() + _SELF_RETRY_SECONDS
    if plan.agent and not applied:
        # Outside the finally on purpose: a transient apiserver or engine error propagates and is
        # retried on the next tick, because freezing updates for half an hour over one 500 is
        # worse than the churn it would save. This is the clean "we tried and undid it" answer.
        _verified.pop(target, None)  # a retry re-verifies rather than reusing an old attestation
        _apply_retry_after[target] = time.monotonic() + _APPLY_RETRY_SECONDS
        logger.warning(
            "the agent did not reach %s and was left where it was; not trying again for %.0f minutes",
            target,
            _APPLY_RETRY_SECONDS / 60,
        )


def _report_floor(backend: Backend) -> None:
    """Say once, at startup, what the agent's rollback floor is and where it comes from.

    Two sources: this updater's own baked release, and the release the agent is recorded as
    being on. The floor is the higher of them, so turning self-update off no longer freezes it at
    the release the updater was installed as while the agent moves past it.
    """
    own = _own_release()
    stamped = _read_agent_release(backend)
    if own is not None and _floor() is None:
        logger.error(
            "RELEASE is %r, which is not a plain x.y.z; this updater contributes no floor. "
            "This image should not have been built - report it.",
            own,
        )
    floor = _agent_floor(stamped)
    if floor is None:
        logger.info(
            "the agent's downgrade floor is off: no baked release%s",
            "" if stamped is None else f" and {stamped!r} is not a plain x.y.z",
        )
        return
    logger.info(
        "the agent is not moved below release %s (this updater is %s; the agent is recorded as %s)",
        ".".join(str(part) for part in floor),
        own or "a checkout",
        stamped or "not yet stamped",
    )
    if stamped is None and not settings.self_update:
        logger.warning(
            "self-update is off and nothing has stamped the agent's release yet, so the floor is "
            "this updater's own until the next update stamps one."
        )


def main() -> None:
    _configure_logging()
    # Before anything reaches out: cosign is a subprocess, so SSL_CERT_FILE is the only way to
    # hand it the host's CAs on a network that inspects TLS.
    tlsconf.install_ca_bundle()
    backend = _pick_backend()
    if backend is None:
        logger.error(
            "no Docker socket, and not running in Kubernetes or a Cloud Run worker pool; the updater "
            "cannot apply updates."
        )
        raise SystemExit(1)
    logger.info(
        "%s watching %s and itself (%s, self-update %s) every %ss",
        type(backend).__name__,
        settings.container_name,
        settings.self_container_name,
        "on" if settings.self_update else "off",
        settings.poll_seconds,
    )
    _report_floor(backend)
    while True:
        try:
            _tick(backend)
        except Exception as exc:  # noqa: BLE001 - keep the updater alive through any transient error
            logger.error("update check failed: %s", exc)
        time.sleep(settings.poll_seconds)


if __name__ == "__main__":
    main()
