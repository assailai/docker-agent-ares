"""What the release workflows are allowed to run, and with what rights.

Nothing visible breaks when one of these goes wrong, which is the whole problem: a workflow that
loads a third-party action by a tag the upstream can move keeps working perfectly right up to the
moment someone else decides what it runs. The signing job holds the Docker Hub token and
`id-token: write`, so code that lands in it can push and cosign-sign under the identity every
deployed updater trusts. That is the 2025 tj-actions/changed-files shape, and these tests are the
only place it fails.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

WORKFLOWS = sorted((Path(__file__).resolve().parent.parent / ".github/workflows").glob("*.yml"))
# `uses:` with its ref, as a step or a reusable-workflow call. Local `./...` calls have no ref.
_USES = re.compile(r"^\s*(?:-\s+)?uses:\s+(?P<ref>\S+)", re.M)
_SHA_PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def _uses(workflow: Path) -> list[str]:
    return _USES.findall(workflow.read_text())


def test_there_are_workflows_to_check() -> None:
    # the glob silently passing is the one way every test below becomes a no-op
    assert WORKFLOWS, "no workflows found"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_third_party_action_is_pinned_to_a_commit(workflow: Path) -> None:
    # given every action this workflow loads
    refs = _uses(workflow)

    # when the ones from outside this repository are picked out (a ./ reference is this repo's own
    # file at this repo's own commit, so there is nothing for an upstream to move)
    external = [ref for ref in refs if not ref.startswith("./")]

    # then each resolves to a full commit id, never a tag. The version lives in a trailing comment
    # so Dependabot can still propose the bump, as a reviewable change rather than a silent one.
    unpinned = [ref for ref in external if not _SHA_PINNED.match(ref)]
    assert not unpinned, f"{workflow.name}: tag-pinned action(s): {unpinned}"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_pinned_action_records_the_version_it_is(workflow: Path) -> None:
    # given the lines that pin an action by commit
    lines = [
        line
        for line in workflow.read_text().splitlines()
        if re.search(r"uses:\s+[^.\s][^\s]*@[0-9a-f]{40}", line)
    ]

    # then each carries the version as a comment: a bare 40-hex id tells a reviewer nothing, and
    # Dependabot reads that comment to know what it is bumping from
    missing = [line.strip() for line in lines if not re.search(r"#\s*v?\d+\.\d+", line)]
    assert not missing, f"{workflow.name}: pinned without a version comment: {missing}"


def _driver_opts_image(step: dict) -> str | None:
    """The builder image inside setup-buildx-action's `driver-opts`, if it names one.

    That value is a newline-separated list of driver-specific `key=value` settings, of which
    `image=` is the one deciding which BuildKit container the job starts.
    """
    opts = (step.get("with") or {}).get("driver-opts")
    if isinstance(opts, str):
        opts = opts.splitlines()
    if not isinstance(opts, list):
        return None
    for opt in opts:
        key, sep, value = str(opt).strip().partition("=")
        if sep and key == "image":
            return value
    return None


def _images_run(workflow: Path) -> list[str]:
    """Every image reference a workflow asks a runner to *execute*, with where it came from.

    Four places: a job `container:`, a `services:` entry, the `image:` input of a step, and the
    `image=` setting inside a step's `driver-opts` - buildx's builder is named there rather than in
    a plain `image:`. Not the matrix entries that name what is being built - those are push
    destinations, and a digest is the output of that build rather than an input to it.
    """
    document = yaml.safe_load(workflow.read_text())
    found: list[str] = []
    for job in (document.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for spec in [job.get("container"), *(job.get("services") or {}).values()]:
            if isinstance(spec, str):
                found.append(spec)
            elif isinstance(spec, dict) and spec.get("image"):
                found.append(spec["image"])
        for step in job.get("steps") or []:
            image = (step.get("with") or {}).get("image")
            if isinstance(image, str):
                found.append(image)
            driver_image = _driver_opts_image(step)
            if driver_image:
                found.append(driver_image)
    return [ref for ref in found if "${{" not in ref]


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_container_image_a_workflow_runs_is_pinned_by_digest(workflow: Path) -> None:
    # given every image this workflow asks a runner to execute
    images = _images_run(workflow)

    # then each is a digest. setup-qemu-action defaults to tonistiigi/binfmt:latest and runs it
    # --privileged in the job holding the Docker Hub token and id-token: write, so a pinned action
    # with a floating image pins nothing at all - it just moves who gets to decide what runs
    # (ARES-2327 review). An action whose image is left implicit says nothing here at all, which
    # is what the companion test below is for.
    floating = [ref for ref in images if "@sha256:" not in ref]
    assert not floating, f"{workflow.name}: image(s) not pinned by digest: {floating}"


# Actions that start a container of their own and name the image to run only if told to. Leaving
# the value out is NOT neutral: each one then runs the upstream tag below, which is precisely what
# whoever can move that tag wants. The test above cannot see any of these, because there is nothing
# in the workflow file to see - which is what this table is for.
_IMPLICIT_IMAGE_ACTIONS = [
    # action, how to read the image out of one of its steps, what it runs when that is left unset
    (
        "docker/setup-qemu-action",
        lambda step: (step.get("with") or {}).get("image"),
        "tonistiigi/binfmt:latest",
    ),
    ("docker/setup-buildx-action", _driver_opts_image, "moby/buildkit:buildx-stable-1"),
]


def _steps_using(action: str) -> list[tuple[Path, dict]]:
    return [
        (workflow, step)
        for workflow in WORKFLOWS
        for job in (yaml.safe_load(workflow.read_text()).get("jobs") or {}).values()
        for step in (isinstance(job, dict) and job.get("steps")) or []
        if str(step.get("uses", "")).startswith(f"{action}@")
    ]


@pytest.mark.parametrize(
    ("action", "read_image", "upstream_default"),
    _IMPLICIT_IMAGE_ACTIONS,
    ids=[action for action, _, _ in _IMPLICIT_IMAGE_ACTIONS],
)
def test_the_signing_job_pins_every_image_an_action_runs_for_it(
    action: str, read_image: Callable[[dict], str | None], upstream_default: str
) -> None:
    # given every step that loads this action
    steps = _steps_using(action)

    # then each says which image to run, by digest. Both of these start a container in the job
    # holding the Docker Hub token and id-token: write - the emulator --privileged, and the builder
    # as the thing that actually produces the bytes `cosign sign` signs (ARES-2351)
    assert steps, f"no workflow uses {action} any more; drop its row from _IMPLICIT_IMAGE_ACTIONS"
    for workflow, step in steps:
        image = read_image(step) or ""
        assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", image), (
            f"{workflow.name}: {action} runs its default {upstream_default}, "
            f"not a pinned image (got {image!r})"
        )


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_workflow_declares_its_permissions(workflow: Path) -> None:
    # given the workflow source
    text = workflow.read_text()

    # then it says what the GITHUB_TOKEN may do, at the workflow or the job level. Without a
    # block it takes the repository default, which an org setting can widen underneath it with no
    # change here - tests.yml ran that way until ARES-2327.
    assert re.search(r"^\s*permissions:\s*$", text, re.M), (
        f"{workflow.name}: no permissions: block, so it runs with the repository default"
    )


# --- what a signed image is allowed to be built from --------------------------------------------
#
# A release reads no shared cache and writes none, and installs only from hash-checked locks. Why
# a `type=gha` namespace is not the signing job's alone is in Release Integrity in SECURITY.md.

_BUILD = Path(__file__).resolve().parent.parent / ".github/workflows/docker-build.yml"


def _build_steps() -> list[dict]:
    document = yaml.safe_load(_BUILD.read_text())
    return [
        step
        for job in (document.get("jobs") or {}).values()
        for step in job.get("steps") or []
        if str(step.get("uses", "")).startswith("docker/build-push-action@")
    ]


# These inputs are GitHub expressions, so asking what one SAYS is the wrong question: two
# spellings that behave identically would disagree, and `inputs.push && '' || <cache>` reads
# exactly like a gate while handing back the cache on the run it was written to keep away from
# one (`a && b || c` yields c whenever b is falsy, and an empty string is). So the tests below
# evaluate the expression for a release and for a pull request and look at the answer.

_TOKEN = re.compile(
    r"\s*(?:(?P<string>'(?:[^']|'')*')"
    r"|(?P<op>&&|\|\||==|!=|[!(),])"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_.-]*))"
)


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens, at = [], 0
    while at < len(text):
        found = _TOKEN.match(text, at)
        if not found:
            assert not text[at:].strip(), f"cannot read {text[at:]!r}"
            break
        at = found.end()
        kind = next(k for k in ("string", "op", "name") if found.group(k) is not None)
        tokens.append((kind, found.group(kind)))
    return tokens


def _truthy(value: object) -> bool:
    """GitHub's falsy set: false, 0, the empty string and null."""
    return value not in (False, 0, "", None)


def _as_input(value: object) -> str:
    """What an action actually receives once GitHub has substituted the expression."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return ""
    return str(value)


class _Reader:
    """The slice of GitHub's expression language these workflow inputs use."""

    def __init__(self, tokens: list[tuple[str, str]], context: dict) -> None:
        self.tokens, self.at, self.context = tokens, 0, context

    def _peek(self) -> str | None:
        return self.tokens[self.at][1] if self.at < len(self.tokens) else None

    def _take(self, expected: str | None = None) -> tuple[str, str]:
        assert self.at < len(self.tokens), f"expression ends early, wanted {expected!r}"
        kind, text = self.tokens[self.at]
        assert expected is None or text == expected, f"wanted {expected!r}, found {text!r}"
        self.at += 1
        return kind, text

    def disjunction(self) -> object:
        left = self.conjunction()
        while self._peek() == "||":
            self._take()
            right = self.conjunction()
            left = left if _truthy(left) else right
        return left

    def conjunction(self) -> object:
        left = self.comparison()
        while self._peek() == "&&":
            self._take()
            right = self.comparison()
            left = right if _truthy(left) else left
        return left

    def comparison(self) -> object:
        left = self.unary()
        while self._peek() in ("==", "!="):
            _, operator = self._take()
            right = self.unary()
            left = (left == right) if operator == "==" else (left != right)
        return left

    def unary(self) -> object:
        if self._peek() == "!":
            self._take()
            return not _truthy(self.unary())
        return self.primary()

    def primary(self) -> object:
        kind, text = self._take()
        if kind == "string":
            return text[1:-1].replace("''", "'")
        if text == "(":
            inner = self.disjunction()
            self._take(")")
            return inner
        assert kind == "name", f"unexpected {text!r}"
        if text in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[text]
        if self._peek() == "(":
            return self.call(text)
        value = self.context
        for part in text.split("."):
            assert isinstance(value, dict) and part in value, f"no {text!r} in this context"
            value = value[part]
        return value

    def call(self, name: str) -> object:
        self._take("(")
        arguments: list[object] = []
        if self._peek() != ")":
            arguments.append(self.disjunction())
            while self._peek() == ",":
                self._take()
                arguments.append(self.disjunction())
        self._take(")")
        assert name == "format", f"this reader knows no function {name!r}"
        template, rest = str(arguments[0]), arguments[1:]
        return re.sub(r"\{(\d+)\}", lambda m: _as_input(rest[int(m.group(1))]), template)


def _resolve(value: object, context: dict) -> str:
    """A workflow input after GitHub has substituted every `${{ }}` in it."""

    def one(found: re.Match[str]) -> str:
        reader = _Reader(_tokenize(found.group(1)), context)
        answer = reader.disjunction()
        assert reader.at == len(reader.tokens), f"trailing tokens in {found.group(1)!r}"
        return _as_input(answer)

    return re.sub(r"\$\{\{(.*?)\}\}", one, _as_input(value), flags=re.S)


def _a_build(*, push: bool, dockerfile: str = "Dockerfile") -> dict:
    return {"inputs": {"push": push}, "matrix": {"dockerfile": dockerfile}}


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        # the trap the cache gate has to avoid, written the way it would be written
        ("${{ inputs.push && '' || 'cache' }}", "cache"),
        ("${{ !inputs.push && 'cache' || '' }}", ""),
        # an equivalent spelling has to give the equivalent answer, or these tests are pinning
        # prose rather than behaviour
        ("${{ inputs.push == false && 'cache' || '' }}", ""),
        ("${{ inputs.push }}", "true"),
        ("${{ format('type=gha,scope={0}', matrix.dockerfile) }}", "type=gha,scope=Dockerfile"),
    ],
)
def test_the_expression_reader_matches_githubs_own_rules(expression: str, expected: str) -> None:
    # given a release build, when each expression is resolved the way Actions would resolve it
    # then the answer is GitHub's, including `a && b || c` handing back c for a falsy b
    assert _resolve(expression, _a_build(push=True)) == expected


@pytest.mark.parametrize("key", ["cache-from", "cache-to"])
def test_a_release_neither_reads_nor_writes_the_shared_cache(key: str) -> None:
    # given every build step in the workflow that pushes and signs
    steps = _build_steps()
    assert steps, "docker-build.yml runs no build-push-action any more"

    # then on a release the setting resolves to nothing at all, whichever way it is spelled
    for step in steps:
        value = (step.get("with") or {}).get(key)
        if value is None:
            continue
        resolved = _resolve(value, _a_build(push=True))
        assert resolved == "", (
            f"'{step.get('name')}' resolves {key} to {resolved!r} on a release"
        )


@pytest.mark.parametrize("key", ["cache-from", "cache-to"])
def test_a_pull_request_build_still_gets_its_cache(key: str) -> None:
    # An expression that resolved to nothing on BOTH branches would pass the test above while
    # quietly costing every pull request a cold build, so the gate has to be shown to be a gate.
    for step in _build_steps():
        value = (step.get("with") or {}).get(key)
        if value is None:
            continue
        resolved = _resolve(value, _a_build(push=False, dockerfile="Dockerfile.updater"))
        assert resolved.startswith("type=gha"), f"'{step.get('name')}' resolves {key} to nothing"
        assert "scope=Dockerfile.updater" in resolved, (
            f"'{step.get('name')}' shares one cache scope between the two images: {resolved!r}"
        )


def _builds_cold(step: dict, *, push: bool) -> bool:
    # the action reads `no-cache` as a boolean input, so only a literal "true" turns it on; an
    # absent setting, "false" and an expression resolving to nothing all leave the cache in play
    return _resolve((step.get("with") or {}).get("no-cache", False), _a_build(push=push)) == "true"


def _scan_and_publish_builds() -> tuple[list[dict], dict]:
    """The job's builds, told apart by what they do rather than by their names: the scan builds
    load into the local engine, in workflow order, and the one publishing build pushes."""
    steps = _build_steps()
    scanned = [step for step in steps if (step.get("with") or {}).get("load")]
    published = [step for step in steps if "push" in (step.get("with") or {})]
    assert scanned and len(published) == 1, [step.get("name") for step in steps]
    return scanned, published[0]


def _platforms(step: dict) -> set[str]:
    return {p.strip() for p in str((step.get("with") or {}).get("platforms", "")).split(",") if p.strip()}


def test_a_release_scans_a_cold_build_and_signs_the_layers_it_scanned() -> None:
    # given the scan builds and the publishing build
    scanned, published = _scan_and_publish_builds()

    # then the first scan build, the one that resolves the packages, does so from the commit
    assert _builds_cold(scanned[0], push=True), (
        "the image the vulnerability gate reads is assembled from a cache on a release"
    )

    # and nothing after it is a second cold build: each reuses the builder's own layers from the
    # scan builds. Both Dockerfiles `apk add` without a pinned index, so a second cold build can
    # resolve different packages, and the gate would then pass on bytes that are not signed
    for later in [*scanned[1:], published]:
        assert not _builds_cold(later, push=True), (
            f"'{later.get('name')}' resolves its packages again, so the image that is signed need "
            "not be the image that passed the gate"
        )


def test_every_published_platform_is_scanned() -> None:
    # given the scan builds, each loading one platform, and the build that publishes
    scanned, published = _scan_and_publish_builds()
    for step in scanned:
        assert len(_platforms(step)) == 1, f"'{step.get('name')}' loads {_platforms(step)}"

    # then every platform that is pushed and signed was built for the gate first. `apk` resolves
    # each architecture separately, so a scanned amd64 image says nothing about the arm64 one
    covered = set().union(*(_platforms(step) for step in scanned))
    assert _platforms(published) <= covered, (
        f"published but never scanned: {sorted(_platforms(published) - covered)}"
    )


def test_the_gate_reads_every_image_the_scan_builds_load() -> None:
    # given the gate and the tags the scan builds load under
    document = yaml.safe_load(_BUILD.read_text())
    steps = [step for job in document["jobs"].values() for step in job.get("steps") or []]
    gates = [step for step in steps if "GRYPE" in (step.get("env") or {})]
    assert len(gates) == 1, "docker-build.yml has no single vulnerability gate step"
    scanned, _ = _scan_and_publish_builds()

    # then the gate scans each of them: a platform built for the gate and never handed to it
    # would pass on nothing
    for step in scanned:
        tag = str(step["with"]["tags"])
        assert tag in gates[0]["run"], f"the gate never scans {tag}, built by '{step.get('name')}'"


# --- and what the other main-ref jobs run -------------------------------------------------------


def test_the_test_job_installs_from_a_hash_checked_lock() -> None:
    # The tests run on main in the same cache namespace as the signing build, so an unhashed
    # install here is a way for an upstream to run code beside it without a reviewed commit.
    body = (Path(__file__).resolve().parent.parent / ".github/workflows/tests.yml").read_text()

    assert "--require-hashes -r requirements-dev-lock.txt" in body, (
        "tests.yml no longer installs from the hash-checked dev lock"
    )
    assert "pip install --upgrade pip" not in body, (
        "tests.yml fetches a new pip from PyPI on every main-ref run, which is itself unpinned code"
    )
    assert "pip install -r requirements-dev.txt" not in body, (
        "tests.yml still has an unhashed install of requirements-dev.txt"
    )


_E2E_SCRIPTS = sorted(
    (Path(__file__).resolve().parent.parent / "scripts").glob("e2e_*.sh")
)
# e2e_updater.sh is a hand-run demo against alpine tags and is not wired into any workflow; the
# two below are, by .github/workflows/e2e.yml.
_E2E_IN_CI = {"e2e_self_update.sh", "e2e_autoupdate_k8s.sh"}


# `name:tag` for the public bases these scripts pull, with the digest that should follow it.
# Comments are stripped before the scan, so prose naming an image is not read as a pull.
_PUBLIC_IMAGE = re.compile(
    r"\b(registry|alpine|busybox):([A-Za-z0-9_][A-Za-z0-9_.-]*)(@sha256:[0-9a-f]{64})?"
)


def _code(path: Path) -> str:
    return "\n".join(line.split("#", 1)[0] for line in path.read_text().splitlines())


@pytest.mark.parametrize(
    "script", [s for s in _E2E_SCRIPTS if s.name in _E2E_IN_CI], ids=lambda p: p.name
)
def test_every_public_image_an_e2e_run_pulls_is_pinned_by_digest(script: Path) -> None:
    # given every public base the script names outside a comment
    refs = _PUBLIC_IMAGE.findall(_code(script))

    # then each carries a digest. These scripts run on main beside the signing job, so an image
    # whose tag someone else can repoint is code arriving without a reviewed commit.
    bare = [f"{name}:{tag}" for name, tag, digest in refs if not digest]
    assert not bare, f"{script.name}: image(s) not pinned by digest: {sorted(set(bare))}"
