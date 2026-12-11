"""What release-tag-guard.yml decides about a version bump.

Anyone with push access can create `v<next-version>` on a commit of their own, since the next
version is readable from agent/__version__.py and a `v*` creation rule would stop auto-tag.yml
too. The bump then merges and the documented install URLs name that tag. The guard evaluates the
tag before the merge instead.

Run against real throwaway repositories rather than asserted structurally, because the question is
what `git ls-remote` answers and only git can say.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
GUARD = _REPO / ".github/workflows/release-tag-guard.yml"

_GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
}


def _guard_step() -> str:
    """The `run:` body of the guard's only checking step."""
    document = yaml.safe_load(GUARD.read_text())
    steps = document["jobs"]["tag-is-free"]["steps"]
    matching = [step for step in steps if "run" in step]
    assert len(matching) == 1, "release-tag-guard.yml no longer has exactly one run step"
    return matching[0]["run"]


def _git(cwd: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True, env=_GIT_ENV
    )
    return done.stdout.strip()


def _install_version_reader(tree: Path) -> None:
    """Put the repository's own scripts/read-version.sh into a throwaway tree.

    The workflow calls it by path after its checkout, so a rehearsal needs it there too, and the
    real file rather than a copy: a rehearsal that parsed the version its own way would prove
    nothing about what the release reads.
    """
    scripts = tree / "scripts"
    scripts.mkdir(exist_ok=True)
    reader = scripts / "read-version.sh"
    reader.write_text((_REPO / "scripts/read-version.sh").read_text())
    reader.chmod(0o755)


def _version_file(version: str) -> str:
    return f'"""The release this tree builds."""\n\n__version__ = "{version}"\n'


class Rehearsal:
    """One rehearsed pull request: the guard's exit status and what it printed."""

    def __init__(self, returncode: int, output: str) -> None:
        self.returncode = returncode
        self.output = output

    @property
    def refused(self) -> bool:
        return self.returncode != 0


@pytest.fixture
def rehearse(tmp_path: Path):
    """Build an origin with ``tags``, branch a PR that sets ``bump``, and run the guard on it."""

    def run(*, base: str, bump: str, tags: tuple[str, ...] = (), raw: str | None = None):
        origin = tmp_path / "origin"
        origin.mkdir()
        _git(origin, "init", "-q", "-b", "main")
        (origin / "agent").mkdir()
        _install_version_reader(origin)
        (origin / "agent/__version__.py").write_text(_version_file(base))
        _git(origin, "add", "-A")
        _git(origin, "commit", "-qm", "base")
        base_sha = _git(origin, "rev-parse", "HEAD")
        for tag in tags:
            _git(origin, "tag", tag)

        work = tmp_path / "work"
        _git(tmp_path, "clone", "-q", str(origin), str(work))
        (work / "agent/__version__.py").write_text(
            raw if raw is not None else _version_file(bump)
        )

        done = subprocess.run(
            ["bash", "-c", _guard_step()],
            cwd=work,
            capture_output=True,
            text=True,
            env={**_GIT_ENV, "BASE_SHA": base_sha},
        )
        return Rehearsal(done.returncode, done.stdout + done.stderr)

    return run


def test_a_bump_to_a_version_nobody_has_tagged_is_allowed(rehearse) -> None:
    result = rehearse(base="3.16.0", bump="3.17.0")
    assert result.refused is False
    assert "v3.17.0 does not exist yet" in result.output


def test_a_bump_onto_a_tag_somebody_else_already_pushed_is_refused(rehearse) -> None:
    """The attack: the next version is readable from the file, so the tag can be made first."""
    result = rehearse(base="3.16.0", bump="3.17.0", tags=("v3.17.0",))
    assert result.refused is True
    assert "v3.17.0 already exists" in result.output
    assert "install URLs" in result.output


def test_an_unrelated_tag_does_not_block_the_bump(rehearse) -> None:
    """Every past release is tagged, so matching loosely would refuse every bump there is."""
    result = rehearse(base="3.16.0", bump="3.17.0", tags=("v3.16.0", "v3.15.0", "v3.170.0"))
    assert result.refused is False


def test_editing_the_file_without_moving_the_version_is_not_a_bump(rehearse) -> None:
    """The guard runs on any change to that path, and most of them are not releases."""
    result = rehearse(
        base="3.16.0",
        bump="3.16.0",
        tags=("v3.16.0",),
        raw=_version_file("3.16.0") + "\n# a comment\n",
    )
    assert result.refused is False
    assert "nothing to check" in result.output


def test_a_version_the_guard_cannot_read_fails_rather_than_passing(rehearse) -> None:
    """Fail closed: an unreadable version must not read as "no tag to worry about"."""
    result = rehearse(base="3.16.0", bump="", raw="VERSION = '3.17.0'\n")
    assert result.refused is True
    assert "Could not parse" in result.output


def test_a_pull_request_that_does_not_touch_the_version_file_exits_early(rehearse) -> None:
    """With no paths filter the guard runs on every PR, so it must cost nothing when the version
    file is untouched: it returns before parsing it or reaching the network."""
    result = rehearse(base="3.16.0", bump="3.16.0")  # writes identical bytes: no diff
    assert result.refused is False
    assert "unchanged in this PR" in result.output


def test_the_guard_runs_on_every_pull_request_with_no_paths_filter() -> None:
    """A required check that a `paths:` filter skipped would sit pending forever and block every PR
    that does not touch the version file. So the guard runs on every PR with no paths filter and
    exits early when the file is unchanged, which is a check that can stop the merge."""
    document = yaml.safe_load(GUARD.read_text())
    triggers = document[True] if True in document else document["on"]
    assert "pull_request" in triggers
    pull_request = triggers["pull_request"]
    assert pull_request is None or "paths" not in pull_request
    assert "git diff --quiet" in _guard_step()  # the early exit that replaces the paths filter
    assert document["permissions"] == {"contents": "read"}
