"""The one parser for agent/__version__.py.

The release's name was read by a sed expression written out in both release workflows, in the
signing step, in the e2e check and in the updater image build. Five copies of one parser, each
free to drift from the others, and a release is exactly the thing where two answers is worse than
none: the tag, the images, the signature annotation and the RELEASE file baked into the updater
all have to agree or the downgrade guard reads as unknown.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from agent.__version__ import __version__

_REPO = Path(__file__).resolve().parents[1]
READER = _REPO / "scripts" / "read-version.sh"

# the sed capture every copy carried. One file is allowed to hold it.
_THE_PARSER = '__version__ = "\\(.*\\)"'

_GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
}


def _read(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(READER), *args],
        cwd=cwd or _REPO,
        capture_output=True,
        text=True,
        env=_GIT_ENV,
        timeout=30,
    )


def test_with_no_argument_it_reads_the_working_trees_version() -> None:
    # given the repository as it stands, when the reader is run with nothing to point it at
    done = _read()

    # then it answers what the module itself holds, which is what every release artifact is named
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == __version__


def test_a_path_is_read_as_a_file(tmp_path: Path) -> None:
    # given a version file somewhere else, which is how the updater image build reads it
    elsewhere = tmp_path / "release.py"
    elsewhere.write_text('"""doc"""\n\n__version__ = "9.9.9"\n')

    # when the reader is pointed at it
    done = _read(str(elsewhere))

    # then that file is what it parses
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "9.9.9"


def test_a_commit_is_read_through_git(tmp_path: Path) -> None:
    # given a repository whose version has moved on since an earlier commit
    repo = tmp_path / "repo"
    (repo / "agent").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, env=_GIT_ENV)
    (repo / "agent/__version__.py").write_text('__version__ = "1.2.3"\n')
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, env=_GIT_ENV)
    subprocess.run(["git", "commit", "-qm", "one"], cwd=repo, check=True, env=_GIT_ENV)
    first = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, env=_GIT_ENV
    ).stdout.strip()
    (repo / "agent/__version__.py").write_text('__version__ = "1.3.0"\n')
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, env=_GIT_ENV)
    subprocess.run(["git", "commit", "-qm", "two"], cwd=repo, check=True, env=_GIT_ENV)

    # when each is asked for, which is what auto-tag.yml does for a tag and for its parent
    now = _read(cwd=repo)
    then = _read(first, cwd=repo)

    # then the commit is read at the commit, not from the working tree
    assert (now.stdout.strip(), then.stdout.strip()) == ("1.3.0", "1.2.3")


@pytest.mark.parametrize(
    ("what", "body"),
    [
        ("a file with no version line", '"""nothing here"""\n'),
        ("single quotes", "__version__ = '3.0.0'\n"),
        ("something after the closing quote", '__version__ = "3.0.0"  # noqa\n'),
        ("not at the start of the line", '    __version__ = "3.0.0"\n'),
    ],
    ids=lambda value: value if isinstance(value, str) and " " in value else "body",
)
def test_a_file_it_cannot_parse_prints_nothing_and_fails(
    what: str, body: str, tmp_path: Path
) -> None:
    # given a version file that is not the shape this project writes
    candidate = tmp_path / "release.py"
    candidate.write_text(body)

    # when the reader is pointed at it
    done = _read(str(candidate))

    # then it fails rather than printing a half-parsed answer: every caller tests the output for
    # emptiness and stops, so a guess here would become the release's name
    assert done.returncode == 1, f"{what}: {done.stdout!r}"
    assert done.stdout == ""


def test_a_commit_that_does_not_exist_prints_nothing_and_fails(tmp_path: Path) -> None:
    # given a repository, when a commit it does not hold is asked for - which is what auto-tag.yml
    # does for the first commit's parent
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, env=_GIT_ENV)
    done = _read("deadbeef", cwd=repo)

    # then nothing comes back, and git's own complaint is not printed either
    assert done.returncode == 1
    assert done.stdout == ""


_SEARCHED = [
    *sorted((_REPO / ".github/workflows").glob("*.yml")),
    *sorted(_REPO.glob("Dockerfile*")),
    *sorted((_REPO / "scripts").glob("*.sh")),
]


def test_there_is_one_parser_in_the_tree() -> None:
    # given every workflow, Dockerfile and script that could read the version
    assert _SEARCHED, "nothing to search"

    # then only the reader carries the parse
    copies = [
        path.relative_to(_REPO)
        for path in _SEARCHED
        if path != READER and _THE_PARSER in path.read_text()
    ]
    assert not copies, (
        f"{copies} parse agent/__version__.py themselves; call scripts/read-version.sh instead"
    )


def test_everything_that_needs_the_version_asks_the_reader_for_it() -> None:
    # given the places that have to know which release they are building
    needs_it = {
        ".github/workflows/auto-tag.yml",
        ".github/workflows/release-tag-guard.yml",
        ".github/workflows/docker-build.yml",
        ".github/workflows/e2e.yml",
        "Dockerfile.updater",
    }

    # then each of them calls the reader rather than parsing the file
    missing = {
        name for name in needs_it if "read-version.sh" not in (_REPO / name).read_text()
    }
    assert not missing, f"{sorted(missing)} no longer call scripts/read-version.sh"


def test_the_reader_is_executable_and_runs_under_plain_sh() -> None:
    # given the script, which the updater image runs with busybox ash and no bash at all
    text = READER.read_text()

    # then it asks for sh, and the tree keeps it executable so `./scripts/read-version.sh` works
    assert text.startswith("#!/bin/sh\n")
    assert os.access(READER, os.X_OK)
    assert "bash" not in text
