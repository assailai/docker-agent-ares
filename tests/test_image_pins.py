"""The images' pins, and what the updater's cosign build is anchored to.

Nothing visible breaks when one of these goes wrong (a drifted pin still installs, a forgotten
override still builds), so these tests are the only place it fails.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_PIN = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==(\S+)")
_SHA256 = "[0-9a-f]{64}"
_GIT_SHA = "[0-9a-f]{40}"
_SEMVER = r"v\d+\.\d+\.\d+"
# Alpine's package index, ADDed in front of each runtime stage's `apk upgrade` so BuildKit cannot
# serve that upgrade from a cache built before Alpine published the fix (ARES-2157)
_APK_INDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/APKINDEX.tar.gz"


def _pins(name: str) -> dict[str, str]:
    """Package name (normalised, extras dropped) to pinned version, for one requirements file."""
    lines = (ROOT / name).read_text().splitlines()
    matches = [_PIN.match(line.strip()) for line in lines]
    return {m.group(1).lower().replace("_", "-"): m.group(2) for m in matches if m}


def _hashes(name: str) -> dict[str, int]:
    """Package name to how many artifact hashes the lock records for it."""
    counts: dict[str, int] = {}
    current = ""
    for line in (ROOT / name).read_text().splitlines():
        match = _PIN.match(line.strip())
        if match:
            current = match.group(1).lower().replace("_", "-")
            counts[current] = 0
        elif "--hash=sha256:" in line and current:
            counts[current] += line.count("--hash=sha256:")
    return counts


def _updater_dockerfile() -> str:
    return (ROOT / "Dockerfile.updater").read_text()


def _runtime_stage(dockerfile: str) -> str:
    """The stage the image ships: everything after the last FROM."""
    return dockerfile[dockerfile.rindex("\nFROM ") :]


@pytest.mark.parametrize(
    ("agent_file", "updater_file"),
    [
        ("requirements.txt", "requirements-updater.txt"),
        ("requirements-lock.txt", "requirements-updater-lock.txt"),
    ],
    ids=["direct", "locked"],
)
def test_updater_pins_match_what_the_agent_tests_run_against(
    agent_file: str, updater_file: str
) -> None:
    # given the agent's and the updater's pins, direct and then transitive
    agent = _pins(agent_file)
    updater = _pins(updater_file)

    # when the updater's pins are compared to the agent's
    drifted = {pkg: (ver, agent.get(pkg)) for pkg, ver in updater.items() if agent.get(pkg) != ver}

    # then every updater pin is the version the test suite ran, transitive packages included: the
    # updater ships no tests of its own, so the agent's run is the only evidence either image has
    assert updater, f"{updater_file} pins nothing"
    assert not drifted, f"updater pins differ from {agent_file} (updater, agent): {drifted}"


@pytest.mark.parametrize(
    "lock",
    ["requirements-lock.txt", "requirements-updater-lock.txt", "requirements-dev-lock.txt"],
)
def test_every_locked_package_carries_an_artifact_hash(lock: str) -> None:
    # given the lock
    hashes = _hashes(lock)

    # then every package names at least one artifact. A pin says WHICH version; only a hash says
    # which bytes, and a lock entry silently missing its hashes would pass --require-hashes while
    # pinning nothing about the artifact itself
    assert hashes, f"{lock} pins nothing"
    assert not [pkg for pkg, count in hashes.items() if count == 0], (
        f"{lock}: package(s) with no --hash: {[p for p, c in hashes.items() if c == 0]}"
    )


@pytest.mark.parametrize(
    ("source", "lock"),
    [
        ("requirements.txt", "requirements-lock.txt"),
        ("requirements-updater.txt", "requirements-updater-lock.txt"),
        # the test environment is locked too: it runs on a main-ref runner beside the job that
        # signs the release images, and shares an Actions cache namespace with it
        ("requirements-dev.txt", "requirements-dev-lock.txt"),
    ],
)
def test_the_lock_is_in_step_with_the_file_it_was_compiled_from(source: str, lock: str) -> None:
    # given the hand-edited pins and the generated lock
    direct = _pins(source)
    locked = _pins(lock)

    # then the lock carries each of them at the same version. A stale lock is the quiet failure
    # here: the build would keep installing the OLD version of a package someone just bumped,
    # hashes and all, and nothing else would notice
    stale = {pkg: (ver, locked.get(pkg)) for pkg, ver in direct.items() if locked.get(pkg) != ver}
    assert direct, f"{source} pins nothing"
    assert not stale, f"{lock} is out of step with {source} (wanted, locked): {stale}"


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.updater"])
def test_every_shipped_install_checks_hashes(name: str) -> None:
    # given the image's Dockerfile
    dockerfile = (ROOT / name).read_text()

    # when the steps that resolve packages from an index are collected (installing wheels the
    # builder stage already produced is not a resolution: those came from a checked resolve)
    resolving = [
        args
        for args in re.findall(r"pip (?:install|wheel)([^\n\\]*(?:\\\n[^\n\\]*)*)", dockerfile)
        if "-r " in args
    ]

    # then each one is hash-checked against a lock, so a build installs the recorded artifacts or
    # it fails - never whatever the index happens to serve that day
    assert resolving, f"{name} resolves no Python packages"
    assert not [args for args in resolving if "--require-hashes" not in args], (
        f"{name}: pip resolves without --require-hashes: {resolving}"
    )
    assert not [args for args in resolving if "-lock.txt" not in args], (
        f"{name}: pip resolves from something other than a lock: {resolving}"
    )


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.updater"])
def test_every_stage_starts_from_a_digest(name: str) -> None:
    # given every FROM that contributes to the shipped image
    froms = re.findall(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", (ROOT / name).read_text(), re.M)

    # then each names an immutable digest. A floating tag lets the REGISTRY decide the base layers
    # at build time; with a digest that choice is a reviewed commit, which Dependabot proposes.
    # `apk upgrade` still takes Alpine's current packages, so this costs no freshness (ARES-2157).
    assert froms, f"{name} has no FROM"
    assert not [ref for ref in froms if not re.search(rf"@sha256:{_SHA256}$", ref)], (
        f"{name}: stage(s) not pinned by digest: {[r for r in froms if '@sha256:' not in r]}"
    )


def test_every_pip_install_in_the_updater_image_reads_the_pinned_file() -> None:
    # given the updater Dockerfile
    dockerfile = (ROOT / "Dockerfile.updater").read_text()

    # when its pip installs are collected
    installs = re.findall(r"pip install([^\n]*)", dockerfile)
    unpinned = [args for args in installs if "-r /tmp/requirements-updater-lock.txt" not in args]

    # then each one installs from the locked file, never a bare package list
    assert installs, "Dockerfile.updater installs no Python packages"
    assert not unpinned, f"pip install without the locked file: {unpinned}"


def test_cosign_is_built_from_the_commit_its_tag_pointed_at() -> None:
    # given the updater Dockerfile, which builds cosign from source (ARES-2046)
    dockerfile = _updater_dockerfile()

    # when the tag's commit pin is read
    commit = re.search(pattern=rf"^ARG COSIGN_COMMIT=({_GIT_SHA})$", string=dockerfile, flags=re.M)

    # then it is a full commit id and the clone is refused anywhere else: this is what stands in
    # for the release checksum the download used to be checked against
    assert commit, "no full commit id pinned for the cosign tag"
    assert re.search(r'actual="\$\(git -C /src rev-parse HEAD\)"', dockerfile)
    assert '"${actual}" != "${COSIGN_COMMIT}"' in dockerfile


def test_the_cosign_toolchain_is_pinned_and_cannot_fetch_another() -> None:
    # given the builder stage's base image
    dockerfile = _updater_dockerfile()
    builder = re.search(
        pattern=r"^FROM --platform=\$BUILDPLATFORM (\S+) AS cosign$", string=dockerfile, flags=re.M
    )

    # when it and the go environment are checked, then the image is pinned by digest and go may not
    # download the newer toolchain a go.mod could ask for
    assert builder, "no cosign builder stage"
    assert re.search(rf"@sha256:{_SHA256}$", builder.group(1)), builder.group(1)
    assert "GOTOOLCHAIN=local" in dockerfile


def test_the_compress_override_only_runs_while_upstream_ships_the_vulnerable_version() -> None:
    # given the override's two versions and where the guard and the `go get` sit
    dockerfile = _updater_dockerfile()
    upstream = re.search(
        pattern=rf"^ARG COSIGN_COMPRESS_UPSTREAM=({_SEMVER})$", string=dockerfile, flags=re.M
    )
    override = re.search(
        pattern=rf"^ARG COSIGN_COMPRESS_OVERRIDE=({_SEMVER})$", string=dockerfile, flags=re.M
    )
    guard_at = dockerfile.find('"${upstream}" != "${COSIGN_COMPRESS_UPSTREAM}"')
    override_at = dockerfile.find(
        'go get "github.com/klauspost/compress@${COSIGN_COMPRESS_OVERRIDE}"'
    )

    # then upstream's version is checked before it is raised: a cosign that already ships something
    # else must fail the build, or a later COSIGN_VERSION bump keeps the override (and may
    # downgrade compress)
    assert upstream and override, "the compress override's versions are not pinned"
    assert 0 <= guard_at < override_at, "the override is not guarded, or the guard runs after it"


def test_the_image_runs_the_cosign_it_built() -> None:
    # given the updater Dockerfile
    dockerfile = _updater_dockerfile()

    # then cosign comes from the builder stage, and no step downloads a release over it
    assert "COPY --from=cosign /out/cosign /usr/local/bin/cosign" in dockerfile
    assert "releases/download" not in dockerfile


def test_the_updater_image_knows_its_own_release_from_the_one_version_source() -> None:
    # given the updater Dockerfile
    dockerfile = _updater_dockerfile()

    # then it writes updater/RELEASE from agent/__version__.py, which main._is_backwards reads to
    # keep the updater from moving itself backwards; never from an ENV, which a successor would
    # inherit from the older updater that started it
    assert "COPY agent/__version__.py /tmp/release.py" in dockerfile
    assert "> updater/RELEASE" in dockerfile
    assert "test -s updater/RELEASE" in dockerfile
    assert "ARES_UPDATE_RELEASE" not in dockerfile


def test_the_build_refuses_a_release_that_is_not_a_plain_version() -> None:
    # given the step that writes updater/RELEASE
    dockerfile = _updater_dockerfile()

    # then it also checks the shape. main._floor parses this file with a pattern anchored at both
    # ends, so a RELEASE of "3.15.0-rc1" reads as "no release", the floor reads as unknown, and
    # the image ships with the agent's downgrade guard silently switched off. The build is the
    # only cheap place to catch that (ARES-2327 review)
    assert "is not a plain x.y.z" in dockerfile
    assert 'case "${release}" in' in dockerfile
    assert "*[!0-9.]* | *..* | .* | *. )" in dockerfile
    assert "tr -cd . | wc -c" in dockerfile


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.updater"])
def test_every_shipped_image_takes_alpines_current_packages(name: str) -> None:
    # given an image whose base, python:3.12-alpine, is rebuilt on its own schedule: on 2026-11-07
    # Alpine had zlib 1.4-r0 (CVE-2026-4738) while the base still had 1.3.2-r1 (ARES-2046)
    stage = _runtime_stage((ROOT / name).read_text())

    # when the runtime stage's first RUN is read, continuation lines included
    first = re.findall(pattern=r"^RUN ((?:.*\\\n)*.*)$", string=stage, flags=re.M)[0]

    # then it upgrades Alpine's packages, and does not end in a bare `|| true` (the agent's install
    # RUN used to, which hid a failed apk add)
    assert first.startswith("apk upgrade --no-cache"), f"{name}: first RUN is not apk upgrade"
    assert not re.search(pattern=r"\|\| true\s*$", string=first), f"{name}: a failure is masked"


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.updater"])
def test_the_upgrade_reruns_when_alpine_publishes(name: str) -> None:
    # given a runtime stage whose `apk upgrade` is cached by docker-build.yml (cache-from:
    # type=gha). Its key is the base layer plus the command string, so on an unmoved
    # python:3.12-alpine the upgrade is served from the cache and the image ships whatever Alpine
    # held when the layer was FIRST built: on 2026-11-12 that was krb5-libs 1.22.2-r1 and nine High
    # CVEs, two days after Alpine built 1.22.3-r0 (ARES-2157)
    stage = _runtime_stage((ROOT / name).read_text())

    # when the step before that first RUN is read
    index_at = stage.find(f"ADD {_APK_INDEX_URL} ")
    upgrade_at = stage.find("RUN apk upgrade --no-cache")

    # then Alpine's package index is fetched immediately in front of it, so BuildKit refetches the
    # URL, sees the new bytes and reruns the upgrade. `latest-stable`, never a pinned branch: the
    # base rebases onto the next Alpine on its own schedule, and a pinned branch stops changing and
    # freezes this layer again, which is the whole bug
    assert index_at >= 0, f"{name}: the runtime stage does not ADD {_APK_INDEX_URL}"
    assert index_at < upgrade_at, f"{name}: the index is fetched after the upgrade, so it is no key"
    assert "/v3." not in _APK_INDEX_URL, "a pinned Alpine branch stops changing and freezes the layer"
    between = stage[stage.index("\n", index_at) : upgrade_at]
    assert not re.search(pattern=r"^(?:ADD|COPY|RUN|ARG|ENV)\b", string=between, flags=re.M), (
        f"{name}: a step sits between the index and the upgrade, so the upgrade can still be cached"
    )
