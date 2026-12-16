"""What a cosign signature has to say before an image is pinned and started.

Keyless signing proves only "this repository's workflow produced these bytes", which every
historical build and the other image also satisfy. So a repointed Docker Hub tag could hand the
verifier an older signed digest and it would pin it, start it and report the requested version as
verified. Two annotations signed in at build time, `ares.image` and `ares.release`, close that.

These tests run the real shell function against a stubbed container runtime, because the question
is what cosign is actually asked for.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "scripts/bootstrap.sh"
VERIFY = ROOT / "scripts/verify-images.sh"
BUILD = ROOT / ".github/workflows/docker-build.yml"
AUTO_TAG = ROOT / ".github/workflows/auto-tag.yml"
BASH = shutil.which("bash") or "/bin/bash"

_DIGEST = "sha256:" + "ab" * 32


def _function(name: str, script: Path) -> str:
    match = re.search(
        rf"^{name}\(\) \{{\n.*?^\}}\n", script.read_text(), re.DOTALL | re.MULTILINE
    )
    assert match, f"{script.name} no longer defines {name}"
    return match.group(0)


def _source_claims(script: Path) -> str:
    """The script's OWN certificate-claim constants, not copies of them.

    The identity above is deliberately fake, because what these tests read is the argument list
    rather than a real signature. These two are taken from the script so adding another one does
    not leave the stub shell undefined under ``set -u``, which is what reading them by hand did.
    """
    lines = re.findall(r"^COSIGN_SOURCE_\w+=.*$", script.read_text(), flags=re.M)
    assert lines, f"{script.name} no longer pins the certificate's repository and ref"
    return "\n".join(lines)


def _cosign_args(script: Path, ref: str) -> tuple[int, list[str]]:
    """What ``verify_image`` would hand cosign for ``ref``, and whether it got that far.

    The container runtime is a shell function: pulls succeed, ``image inspect`` answers with a
    digest for both repositories (the script greps out the one it asked about), and ``run``
    records its arguments instead of starting anything.
    """
    harness = f"""
set -u
COSIGN_IMAGE="ghcr.io/sigstore/cosign/cosign:v2"
COSIGN_IDENTITY="^identity$"
COSIGN_ISSUER="https://token.actions.githubusercontent.com"
{_source_claims(script)}
ANNOTATED_SINCE="3.17.0"
EXTRA_CA_VOLUME=""
error() {{ printf 'error: %s\\n' "$*" >&2; }}
host_ca_dir() {{ printf ''; }}
cosign_ca_args() {{ :; }}
runtime() {{
    case "$1" in
        pull) return 0 ;;
        image) printf 'docker.io/assailai/ares-agent@{_DIGEST}\\n'
               printf 'docker.io/assailai/ares-updater@{_DIGEST}\\n'
               printf 'ghcr.io/other/thing@{_DIGEST}\\n' ;;
        run) printf '%s\\n' "$@" >> "$ARGS_FILE"; return 0 ;;
    esac
}}
RUNTIME=runtime
{_function("version_lt", script)}
{_function("repo_of", script)}
{_function("ensure_cosign", script)}
{_function("verify_image", script)}
verify_image "$1" >/dev/null
"""
    with tempfile.NamedTemporaryFile("w+", suffix=".args") as sink:
        done = subprocess.run(
            [BASH, "-c", harness, "_", ref],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "ARGS_FILE": sink.name},
        )
        sink.seek(0)
        return done.returncode, sink.read().splitlines()


_SCRIPTS = pytest.mark.parametrize("script", [BOOTSTRAP, VERIFY], ids=lambda p: p.name)


@_SCRIPTS
def test_a_release_reference_demands_both_annotations(script: Path) -> None:
    code, args = _cosign_args(script, "docker.io/assailai/ares-agent:3.18.0")
    assert code == 0
    assert "ares.image=agent" in args
    assert "ares.release=3.18.0" in args


@_SCRIPTS
def test_a_pre_3_17_0_release_is_verified_without_the_annotations(script: Path) -> None:
    """Pre-3.17.0 images predate the annotation scheme, so a deliberate rollback to one (the
    documented `ARES_VERSION=3.14.3 bash scripts/bootstrap.sh`) verifies the bare signature:
    requiring an annotation it cannot carry would refuse a genuinely signed image. cosign is still
    invoked with the signer identity and issuer."""
    code, args = _cosign_args(script, "docker.io/assailai/ares-agent:3.14.3")
    assert code == 0
    assert "verify" in args
    assert "--certificate-identity-regexp" in args
    assert not any(arg.startswith("ares.image=") for arg in args)
    assert not any(arg.startswith("ares.release=") for arg in args)


@_SCRIPTS
def test_the_updater_is_asked_for_its_own_role(script: Path) -> None:
    """Without this the two images are interchangeable, and the updater is the one holding the
    Docker socket or the Deployment-patching ServiceAccount."""
    code, args = _cosign_args(script, "docker.io/assailai/ares-updater:3.18.0")
    assert code == 0
    assert "ares.image=updater" in args
    assert "ares.image=agent" not in args


@_SCRIPTS
def test_a_reference_carrying_both_a_tag_and_a_digest_still_names_its_release(
    script: Path,
) -> None:
    """The form verify-images.sh writes into a manifest, and the one kubelet pulls."""
    code, args = _cosign_args(script, f"docker.io/assailai/ares-agent:3.18.0@{_DIGEST}")
    assert code == 0
    assert "ares.release=3.18.0" in args


@_SCRIPTS
@pytest.mark.parametrize(
    "ref",
    [
        f"docker.io/assailai/ares-agent@{_DIGEST}",  # names no release at all
        "docker.io/assailai/ares-agent:main",  # a branch build
        "docker.io/assailai/ares-agent:sha-abc1234",  # a commit build
        "docker.io/assailai/ares-agent:latest",
    ],
)
def test_a_reference_that_is_not_a_release_asks_for_no_release(script: Path, ref: str) -> None:
    """A branch, PR or sha build carries no ``ares.release`` in its signature, so demanding one
    would refuse it. The role annotation is still required, which is what stops a swap."""
    code, args = _cosign_args(script, ref)
    assert code == 0
    assert "ares.image=agent" in args
    assert not any(arg.startswith("ares.release=") for arg in args)


@_SCRIPTS
def test_an_image_that_is_not_ours_is_refused_rather_than_verified(script: Path) -> None:
    """There is no role to ask for, so there is nothing a signature could be bound to."""
    code, args = _cosign_args(script, "ghcr.io/other/thing:1.0.0")
    assert code != 0
    assert "verify" not in args


# --- the signing half has to agree with the verifying half --------------------------------------


def _sign_step() -> dict:
    document = yaml.safe_load(BUILD.read_text())
    steps = document["jobs"]["build-and-push"]["steps"]
    matching = [step for step in steps if step.get("name") == "Sign the image"]
    assert len(matching) == 1, "docker-build.yml no longer has exactly one signing step"
    return matching[0]


def test_the_build_signs_in_the_role_and_the_release() -> None:
    """A verifier asking for an annotation nothing signs refuses every image there is."""
    step = _sign_step()
    assert "ares.image=${role}" in step["run"]
    assert "ares.release=${RELEASE}" in step["run"]
    assert step["env"]["RELEASE"] == "${{ inputs.release_version }}"


def test_a_build_that_is_not_a_release_signs_no_release() -> None:
    """The input defaults to empty, and the step omits the annotation when it is.

    That is what lets a release tag repointed at a branch build fail the check.
    """
    document = yaml.safe_load(BUILD.read_text())
    release_input = document[True]["workflow_call"]["inputs"]["release_version"]
    assert release_input["default"] == ""
    assert release_input["required"] is False
    assert 'if [ -n "$RELEASE" ]; then' in _sign_step()["run"]


def test_the_release_build_passes_the_version_it_cut() -> None:
    document = yaml.safe_load(AUTO_TAG.read_text())
    images = document["jobs"]["images"]
    assert images["with"]["release_version"] == "${{ needs.tag.outputs.version }}"


# --- whose run signed it ------------------------------------------------------------------------
#
# The SAN names this workflow, and `on: workflow_call` in a public repository means anyone can run
# this workflow. So the SAN is identical for a run that belongs to a stranger, and a registry token
# was all it took to get a signature the whole fleet trusts. The certificate also carries who the
# run belonged to and on which ref, neither of which a caller chooses.


def _claim(path: Path, name: str) -> str:
    match = re.search(rf'^{name}="(.+)"$', path.read_text(), re.M)
    assert match, f"{path.name} no longer pins {name}"
    return match.group(1)


@_SCRIPTS
def test_the_verifier_ties_the_signature_to_this_repository_and_ref(script: Path) -> None:
    # given the arguments the script hands cosign for a release
    _, args = _cosign_args(script, "docker.io/assailai/ares-agent:3.17.0")

    # then it asks for the certificate's own source repository and ref, not the SAN alone
    assert "--certificate-github-workflow-repository" in args
    assert args[args.index("--certificate-github-workflow-repository") + 1] == (
        "assailai/docker-agent-ares"
    )
    assert "--certificate-github-workflow-ref" in args
    assert args[args.index("--certificate-github-workflow-ref") + 1] == "refs/heads/main"


def test_all_three_verifiers_demand_the_same_repository_and_ref() -> None:
    """Two that agree and one that does not is one install path still taking any caller's run."""
    config = (ROOT / "updater/config.py").read_text()
    python_repo = re.search(r'cosign_source_repository: str = "(.+)"', config)
    python_ref = re.search(r'cosign_source_ref: str = "(.+)"', config)
    assert python_repo and python_ref, "updater/config.py no longer pins the source claims"

    repos = {_claim(BOOTSTRAP, "COSIGN_SOURCE_REPO"), _claim(VERIFY, "COSIGN_SOURCE_REPO")}
    refs = {_claim(BOOTSTRAP, "COSIGN_SOURCE_REF"), _claim(VERIFY, "COSIGN_SOURCE_REF")}
    assert repos == {python_repo.group(1)}, f"the verifiers disagree on the repository: {repos}"
    assert refs == {python_ref.group(1)}, f"the verifiers disagree on the ref: {refs}"


def test_the_updater_passes_the_source_claims_to_cosign() -> None:
    verify_py = (ROOT / "updater/verify.py").read_text()
    assert '"--certificate-github-workflow-repository"' in verify_py
    assert '"--certificate-github-workflow-ref"' in verify_py
    assert "settings.cosign_source_repository" in verify_py
    assert "settings.cosign_source_ref" in verify_py


def test_the_build_refuses_a_caller_that_is_not_this_repository() -> None:
    """The guard has to be the FIRST step and must not read `push`.

    Everything after it either checks out the caller's code or asks for the OIDC token, and a
    build that signs nothing still gets a token.
    """
    document = yaml.safe_load(BUILD.read_text())
    steps = document["jobs"]["build-and-push"]["steps"]
    guard = steps[0]
    assert guard["if"] == "github.repository != 'assailai/docker-agent-ares'", guard
    assert "exit 1" in guard["run"]
    # nothing before it, and nothing in its condition that an input could turn off
    assert "inputs." not in guard["if"]


def test_the_release_annotation_matches_the_commit_being_built() -> None:
    """`release_version` is an input, so on its own it says only what the caller claimed."""
    run = _sign_step()["run"]
    assert "scripts/read-version.sh" in run, (
        "the signed release is not checked against the version the checked out commit holds"
    )
    assert 'if [ "$built" != "$RELEASE" ]; then' in run
    assert run.index("$built") < run.index('args+=(-a "ares.release=${RELEASE}")')
