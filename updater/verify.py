"""Verify a target image's cosign signature and pin it to the verified digest (fail-closed).

cosign is the root of trust: a tampered version-handoff cannot get malicious code to run,
because the updater refuses any image it cannot verify and applies the exact digest cosign
verified, not the mutable tag (which could be repointed between the check and the pull).
"""

from __future__ import annotations

import json
import logging
import re
import subprocess

from updater.cloudrun import on_cloud_run
from updater.config import UpdaterSettings, repo_of

logger = logging.getLogger("ares.updater.verify")

_COSIGN_TIMEOUT = 120
# enough for cosign's "none of the expected identities matched ... got subjects [...]" line, which
# carries the certificate subject we need to diagnose a mismatch (300 chars used to clip it).
_STDERR_LOG_CHARS = 800

# The first release whose images carry the cosign annotations (ares.image / ares.release). Anything
# older was signed before this scheme, so it has only the bare signature to check. Kept in step with
# the annotation added in .github/workflows/docker-build.yml and required by the install scripts.
_ANNOTATED_SINCE = (3, 17, 0)
# a plain x.y.z release, the only shape the floor ever lets reach verify (see main._release_key).
_RELEASE_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def _carries_annotations(release: str | None) -> bool:
    """Whether an image for ``release`` is expected to carry the cosign annotations.

    Only 3.17.0 and later are signed with ``ares.image`` / ``ares.release``, so requiring them on an
    older target (a deliberate rollback below the floor) would refuse a genuinely signed image for
    having no annotation to carry. The signer identity and issuer are still verified for those; what
    cannot be checked below 3.17.0 is which image and which release a bare signature is for, which is
    the known limit of the override reaching pre-annotation builds.
    """
    if release is None:
        return False
    match = _RELEASE_RE.match(release)
    return match is not None and (int(match[1]), int(match[2]), int(match[3])) >= _ANNOTATED_SINCE


def verify(
    image_ref: str,
    settings: UpdaterSettings,
    *,
    role: str | None = None,
    release: str | None = None,
) -> str | None:
    """The pinned digest ref (``repo@sha256:...``) to apply, or None if the image is not
    acceptable. Pinning to the digest cosign verified closes the verify-then-pull TOCTOU. In
    dev (signature verification off) the tag is returned unpinned.

    ``role`` (``agent`` / ``updater``) and ``release`` (the target x.y.z) are the cosign annotations
    the signature must carry, so a repointed tag handing over an older signed digest, or the OTHER
    image's digest, fails here rather than being pinned and started. They are required only for
    3.17.0 and later, which is the first release that carries them (see :func:`_carries_annotations`).
    """
    if not settings.require_signature:
        logger.warning(
            "Signature verification is DISABLED (dev only); applying %s unverified.", image_ref
        )
        return image_ref

    cmd = ["cosign", "verify", image_ref, "--output", "json"]
    if on_cloud_run():
        # Cloud Run pulls through a private Artifact Registry repository, where the signature is
        # too. This is cosign's name for "log in as the platform identity this runs as".
        cmd.append("--k8s-keychain")
    if settings.cosign_key:
        cmd += ["--key", settings.cosign_key]
    elif settings.cosign_identity and settings.cosign_issuer:
        cmd += [
            "--certificate-identity-regexp",
            settings.cosign_identity,
            "--certificate-oidc-issuer",
            settings.cosign_issuer,
            "--certificate-github-workflow-repository",
            settings.cosign_source_repository,
            "--certificate-github-workflow-ref",
            settings.cosign_source_ref,
        ]
    else:
        logger.error(
            "require_signature is on but no cosign key or identity is configured; refusing %s.",
            image_ref,
        )
        return None

    # Bind the signature to which image this is and which release it claims, so a genuine signature
    # over the wrong bytes no longer satisfies the check. Required from 3.17.0 up; a pre-3.17.0
    # rollback target (only reachable with ARES_UPDATE_ALLOW_DOWNGRADE) has only the bare signature.
    if role is not None and _carries_annotations(release):
        cmd += ["-a", f"ares.image={role}", "-a", f"ares.release={release}"]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_COSIGN_TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.error("cosign could not run (%s); refusing %s.", exc, image_ref)
        return None
    if result.returncode != 0:
        # log what we expected alongside what cosign saw: an identity mismatch is otherwise
        # indistinguishable from an unsigned image, and the two have very different fixes.
        logger.error(
            "signature verification FAILED for %s (expected signer %s, issuer %s): %s",
            image_ref,
            settings.cosign_key or settings.cosign_identity,
            settings.cosign_issuer,
            result.stderr.strip()[:_STDERR_LOG_CHARS],
        )
        return None

    digest = _verified_digest(result.stdout)
    if digest is None:
        logger.error("verified %s but could not read its digest from cosign; refusing.", image_ref)
        return None
    pinned = f"{repo_of(image_ref)}@{digest}"
    logger.info("signature verified for %s (pinned to %s).", image_ref, pinned)
    return pinned


def _verified_digest(cosign_json: str) -> str | None:
    """The manifest digest cosign attested, from ``cosign verify --output json`` (a list of
    verified payloads, each carrying critical.image.docker-manifest-digest)."""
    try:
        digest = json.loads(cosign_json)[0]["critical"]["image"]["docker-manifest-digest"]
    except (ValueError, KeyError, IndexError, TypeError):
        return None
    return digest if isinstance(digest, str) and digest.startswith("sha256:") else None
