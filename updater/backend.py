"""The platform backend contract the updater applies through (Docker, Kubernetes or Cloud Run)."""

from __future__ import annotations

import json
import logging
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel

from updater.config import UpdaterSettings

logger = logging.getLogger("ares.updater.backend")


class Role(StrEnum):
    """Where this updater stands relative to the container its settings name as itself."""

    OWNER = "owner"  # this process runs in that container: it acts
    STANDBY = "standby"  # another container holds the name (a handoff in flight, or a leftover)
    UNMANAGED = "unmanaged"  # nothing by that name: the agent still updates, the updater never does


class SelfInspection(BaseModel):
    role: Role
    image: str | None = None  # the image this updater runs, when it is the OWNER


class UpdatePlan(BaseModel):
    """Verified image refs to move to; None leaves that container as it is."""

    agent: str | None = None
    updater: str | None = None
    # The x.y.z release those images are. Carried on the plan rather than re-derived from the
    # image reference, because the reference applied is a digest and a digest names no version.
    release: str | None = None


#: Annotation and label keys the updater stamps where the agent cannot write them: the agent has
#: no engine socket and no Kubernetes credentials, so these are out of reach of the container
#: whose compromise the signature gate exists to survive.
AGENT_RELEASE_KEY = "ares.assailai.com/agent-release"
ROLLBACK_IMAGES_KEY = "ares.assailai.com/rollback-images"
ROLLBACK_DEADLINE_KEY = "ares.assailai.com/rollback-deadline"
#: The release an in-flight Kubernetes rollout is MOVING TO, recorded with the restore point and
#: promoted to AGENT_RELEASE_KEY only once the rollout is proven up. Stamping on apply (before the
#: rollout came up) left the floor on a release that never ran after a failed rollout, which then
#: refused a genuine fix release below it as a downgrade.
ROLLBACK_RELEASE_KEY = "ares.assailai.com/rollback-release"


class Backend(Protocol):
    def available(self) -> bool:
        """True if this backend can run here (the Docker socket / an in-cluster service account /
        a Cloud Run worker pool)."""
        ...

    def running_image(self, settings: UpdaterSettings) -> str | None:
        """The image ref the agent is currently running, or None if it is not deployed yet."""
        ...

    def agent_release(self, settings: UpdaterSettings) -> str | None:
        """The release the agent is on, as recorded by whoever last moved it, or None.

        A container label (Docker), or an annotation on the Deployment (Kubernetes) or the worker
        pool (Cloud Run), so the downgrade floor can track the agent rather than this updater's own
        baked release.
        """
        ...

    def reconcile(self, settings: UpdaterSettings) -> None:
        """Finish or undo a move a previous updater process started and could not see through.

        The Kubernetes updater is a sidecar in the Deployment it patches, under Recreate, so its
        own PATCH destroys it before it can wait on the rollout. A no-op on Docker, where the
        process survives its own change. On Cloud Run it settles a move whose updater was stopped
        partway.
        """
        ...

    def inspect_self(self, settings: UpdaterSettings) -> SelfInspection:
        """Whether this updater holds its own container name, and the image it runs if so."""
        ...

    def remove_predecessor(self, settings: UpdaterSettings) -> None:
        """Remove an updater that handed over to this one but failed to remove itself."""
        ...

    def apply(self, settings: UpdaterSettings, plan: UpdatePlan) -> bool:
        """Move the agent, then this updater, to the plan's images.

        True when the agent reached the plan's image, or there was none to move. False when the
        move was refused or undone and the image the agent was on still stands, which is what
        tells the caller not to record the target as applied. A Docker handoff that succeeds ends
        this process; returning at all means the updater was not replaced.
        """
        ...


def read_restore_point(raw: str) -> list[dict] | None:
    """The previous container images recorded at the last update, or None when the annotation is not
    a readable list of ``{name, image}`` (logged as the reason to clear it).

    Only ``name`` and ``image`` are carried out of each entry, never the whole dict, so nothing in
    the annotation beyond those two can ride back into the pod template on a restore.
    """
    try:
        parsed = json.loads(raw)
    except ValueError:
        logger.error("restore point %r is not readable; clearing it", raw[:200])
        return None
    if not isinstance(parsed, list) or not all(
        isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("image"), str)
        for c in parsed
    ):
        logger.error("restore point %r is not a container list; clearing it", raw[:200])
        return None
    return [{"name": c["name"], "image": c["image"]} for c in parsed]
