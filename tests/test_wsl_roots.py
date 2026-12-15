"""The installer on WSL behind a TLS-inspecting proxy.

Docker Desktop runs cosign and the agent in its own VM, so they trust only the public roots while
Windows trusts the proxy's. After a check fails on an untrusted certificate, the installer reads
the roots Windows trusts, puts them in a volume, and checks once more (``adopt_windows_roots``).
An install that does not hit that failure must run exactly as before, which is most of what is
pinned here.

Two things keep that stored copy honest. Windows' own verdict decides what goes in, so a root the
machine distrusts is not exported just for sitting in the Root store. And every install rewrites
the copy from the stores as they are that day, so re-running the installer is what propagates a
revocation.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

from agent import tlsconf as agent_tlsconf
from updater import tlsconf as updater_tlsconf

_REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = _REPO / "scripts" / "bootstrap.sh"
VERIFY = _REPO / "scripts" / "verify-images.sh"
ROOTS_E2E = _REPO / "scripts" / "e2e_windows_roots.sh"
TESTS_WORKFLOW = _REPO / ".github/workflows/tests.yml"
BASH = shutil.which("bash") or "/bin/bash"

_AGENT_DIGEST = "sha256:" + "a" * 64
_UPDATER_DIGEST = "sha256:" + "b" * 64
_VOLUME_MOUNT = "ares-agent-ca:/certs:ro"
_UNTRUSTED = (
    "Error: setting up clients and keys: getting rekor public keys: updating local metadata and "
    "targets: error updating to TUF remote mirror: tuf: failed to download 13.root.json: Get "
    '"https://tuf-repo-cdn.sigstore.dev/13.root.json": tls: failed to verify certificate: '
    "x509: certificate signed by unknown authority"
)
_WRONG_SIGNATURE = "Error: no matching signatures: missing or incorrect annotation"
# what Windows PowerShell prints through WSL: CRLF line endings
_WINDOWS_ROOTS = (
    "-----BEGIN CERTIFICATE-----\r\nQ09SUE9SQVRFIFJPT1Q=\r\n-----END CERTIFICATE-----\r\n"
    "-----BEGIN CERTIFICATE-----\r\nUFVCTElDIFJPT1Q=\r\n-----END CERTIFICATE-----\r\n"
)


def _function(name: str, script: Path = BOOTSTRAP) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script.read_text(), re.S | re.M)
    assert match, f"{script.name} no longer defines {name}"
    return match.group(0)


def _constants(script: Path = BOOTSTRAP) -> str:
    """The script's own one-line values for everything the functions under test read. The
    PowerShell heredoc is left out here; :func:`_windows_roots_script` reads it."""
    # COSIGN_\w+ rather than a list of three: a harness that hand-copies the script's constants
    # goes quietly out of date, and under `set -u` the stub shell then dies somewhere unrelated.
    names = r"COSIGN_\w+|ANNOTATED_SINCE|EXTRA_CA_\w+|CA_\w+|WINDOWS_(?!ROOTS_PS)\w+"
    return "\n".join(re.findall(rf"^(?:{names})=.*$", script.read_text(), flags=re.M))


def _windows_roots_script() -> str:
    heredoc = r"^WINDOWS_ROOTS_PS=\"\$\(cat <<'PS'\n(.*?)\nPS\n\)\"$"
    match = re.search(heredoc, BOOTSTRAP.read_text(), re.S | re.M)
    assert match, "bootstrap.sh no longer reads the Windows roots through WINDOWS_ROOTS_PS"
    return match.group(1)


class _Install(NamedTuple):
    status: int
    output: str
    #: every call the engine received, one line each
    calls: list[str]
    #: what landed in the roots volume, or "" when nothing did
    seeded: str
    #: the arguments PowerShell was started with, one per line, or [] when it never was
    powershell: list[str]


def _verify_on(
    workdir: Path,
    *,
    platform: str = "wsl",
    cosign_says: str = _UNTRUSTED,
    windows_roots: str | None = _WINDOWS_ROOTS,
    windows_trusts_the_proxy: bool = True,
    engine_stores_roots: bool = True,
) -> _Install:
    """Run the installer's verify_images for both images against a stub engine.

    cosign fails with ``cosign_says`` unless it was handed the roots volume and Windows trusts the
    proxy, which is what an inspecting network does. ``windows_roots`` is what PowerShell prints;
    None means there is no PowerShell to start."""
    calls = workdir / "calls"
    seeded = workdir / "seeded"
    powershell_argv = workdir / "powershell-argv"
    for path in (calls, seeded, powershell_argv):
        path.touch()
    stubs = workdir / "bin"
    stubs.mkdir()
    (stubs / "timeout").write_text('#!/bin/sh\nshift\nexec "$@"\n')
    if windows_roots is not None:
        (stubs / "powershell.exe").write_text(
            f'#!/bin/sh\nprintf \'%s\\n\' "$@" > {shlex.quote(str(powershell_argv))}\n'
            'printf \'%s\' "$WINDOWS_ROOTS"\n'
        )
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    functions = "\n".join(
        _function(name)
        for name in (
            "version_lt",
            "repo_of",
            "cosign_ca_args",
            "first_error_line",
            "cosign_advice",
            "shell_words",
            "ensure_cosign",
            "verify_image",
            "windows_roots_pem",
            "seed_ca_volume",
            "store_windows_roots",
            "adopt_windows_roots",
            "verify_images",
        )
    )
    harness = f"""
set -euo pipefail
step() {{ :; }}
info() {{ echo "INFO $1"; }}
warn() {{ echo "WARN $1"; }}
error() {{ echo "ERROR $1"; }}
host_ca_dir() {{ :; }}
engine() {{
    echo "$*" >> {shlex.quote(str(calls))}
    case "$1" in
        pull|rm) return 0 ;;
        volume) [ "$ENGINE_STORES_ROOTS" = yes ] ;;
        image)
            [ "$3" = "$COSIGN_IMAGE" ] && return 0
            printf 'docker.io/assailai/ares-agent@{_AGENT_DIGEST}\\n'
            printf 'docker.io/assailai/ares-updater@{_UPDATER_DIGEST}\\n' ;;
        create) echo seed-container ;;
        cp) cp "$2" {shlex.quote(str(seeded))} ;;
        run)
            case " $* " in
                *" {_VOLUME_MOUNT} "*) [ "$WINDOWS_TRUSTS_THE_PROXY" = yes ] && return 0 ;;
            esac
            printf '%s' "$COSIGN_SAYS"; return 1 ;;
    esac
}}
RUNTIME=engine
PLATFORM={platform}
IMAGE=docker.io/assailai/ares-agent:3.17.0
UPDATER_IMAGE=docker.io/assailai/ares-updater:3.17.0
{_constants()}
WINDOWS_ROOTS_PS={shlex.quote(_windows_roots_script())}
{functions}
verify_images
echo "VERIFIED $IMAGE $UPDATER_IMAGE"
echo "EXTRA_CA_VOLUME=$EXTRA_CA_VOLUME"
"""
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "COSIGN_SAYS": cosign_says,
        "WINDOWS_ROOTS": windows_roots or "",
        "WINDOWS_TRUSTS_THE_PROXY": "yes" if windows_trusts_the_proxy else "no",
        "ENGINE_STORES_ROOTS": "yes" if engine_stores_roots else "no",
    }
    done = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, env=env, timeout=30)
    return _Install(
        status=done.returncode,
        output=done.stdout + done.stderr,
        calls=calls.read_text().splitlines(),
        seeded=seeded.read_text(),
        powershell=powershell_argv.read_text().splitlines(),
    )


def _cosign_runs(install: _Install) -> list[str]:
    return [call for call in install.calls if call.startswith("run ")]


def test_an_inspecting_proxy_on_wsl_is_answered_with_the_roots_windows_trusts(
    tmp_path: Path,
) -> None:
    # given WSL behind a proxy whose root Windows trusts and cosign does not
    # when the installer verifies both images
    install = _verify_on(tmp_path)

    # then both verify, on their digests, and nothing was asked of the operator
    assert install.status == 0, install.output
    assert (
        f"VERIFIED docker.io/assailai/ares-agent@{_AGENT_DIGEST} "
        f"docker.io/assailai/ares-updater@{_UPDATER_DIGEST}"
    ) in install.output
    assert (
        "INFO This network inspects TLS. Checking again with the root certificates Windows trusts."
        in install.output
    )
    assert "EXTRA_CA_VOLUME=ares-agent-ca" in install.output
    # the roots went in without Windows' carriage returns, through a container that never ran
    assert install.seeded == _WINDOWS_ROOTS.replace("\r", "")
    assert "volume create ares-agent-ca" in install.calls
    assert any(call.startswith("create -v ares-agent-ca:/certs ") for call in install.calls)
    assert "rm -f seed-container" in install.calls
    # one failed check, its retry, and the updater's check already carrying the roots
    runs = _cosign_runs(install)
    assert len(runs) == 3
    assert _VOLUME_MOUNT not in runs[0]
    assert all(
        _VOLUME_MOUNT in run and "SSL_CERT_DIR=/certs:/etc/ssl/certs" in run for run in runs[1:]
    )


def test_the_powershell_reaches_windows_as_one_line_with_no_double_quote(tmp_path: Path) -> None:
    # given WSL behind an inspecting proxy, when the installer reads the roots Windows trusts
    install = _verify_on(tmp_path)

    # then PowerShell is handed a single line: WSL passes each argument to Windows as one quoted
    # string, which a newline or a double quote inside it would break
    command = install.powershell[install.powershell.index("-Command") + 1 :]
    assert len(command) == 1
    assert '"' not in command[0]
    assert "Cert:\\LocalMachine\\Root" in command[0]


def test_the_check_is_retried_once_and_then_reports_what_cosign_said(tmp_path: Path) -> None:
    # given WSL behind a proxy whose root Windows does not trust either
    # when the installer verifies the agent image
    install = _verify_on(tmp_path, windows_trusts_the_proxy=False)

    # then it gives up after one retry, and the report is that retry's, roots volume and all
    assert install.status == 1
    runs = _cosign_runs(install)
    assert len(runs) == 2
    assert f"ERROR cosign: {_UNTRUSTED}" in install.output
    reproduce = next(line for line in install.output.splitlines() if "Reproduce it with:" in line)
    assert _VOLUME_MOUNT in reproduce
    assert "VERIFIED" not in install.output


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_nothing_changes_anywhere_but_wsl(platform: str, tmp_path: Path) -> None:
    # given the same inspecting proxy on a host that is not WSL
    install = _verify_on(tmp_path, platform=platform)

    # then Windows is never asked, nothing is stored, and the check fails exactly as it did
    assert install.status == 1
    assert install.powershell == []
    assert not any(call.startswith(("volume", "create", "cp")) for call in install.calls)
    assert len(_cosign_runs(install)) == 1
    assert f"ERROR cosign: {_UNTRUSTED}" in install.output


def test_a_signature_that_does_not_match_is_never_retried(tmp_path: Path) -> None:
    # given WSL, and cosign reaching everything and refusing the signature
    install = _verify_on(tmp_path, cosign_says=_WRONG_SIGNATURE)

    # then that is the answer: different roots cannot change it, so Windows is not asked
    assert install.status == 1
    assert install.powershell == []
    assert len(_cosign_runs(install)) == 1
    assert f"ERROR cosign: {_WRONG_SIGNATURE}" in install.output


def test_wsl_without_powershell_says_so_and_fails_as_before(tmp_path: Path) -> None:
    # given WSL behind an inspecting proxy, with interop off so there is no PowerShell to start
    install = _verify_on(tmp_path, windows_roots=None)

    # then the operator is told the roots could not be read, followed by the usual report
    assert install.status == 1
    assert (
        "WARN This network inspects TLS, and the root certificates Windows trusts could not be read."
        in install.output
    )
    assert f"ERROR cosign: {_UNTRUSTED}" in install.output
    assert not any(call.startswith(("volume", "create", "cp")) for call in install.calls)


def test_a_windows_that_trusts_nothing_says_that_rather_than_blaming_the_read(
    tmp_path: Path,
) -> None:
    # given WSL behind an inspecting proxy, and a Windows that answers with no root it accepts for
    # TLS server authentication - which is what revoking the proxy's root looks like
    install = _verify_on(tmp_path, windows_roots="")

    # then that is what the operator is told. It used to read as "could not be read", which sends
    # someone to look at WSL interop for a machine that is answering perfectly well
    assert install.status == 1
    assert (
        "WARN This network inspects TLS, and Windows trusts no root for TLS server authentication."
        in install.output
    )
    assert len(_cosign_runs(install)) == 1
    assert f"ERROR cosign: {_UNTRUSTED}" in install.output


def test_an_engine_that_will_not_store_the_roots_is_not_retried(tmp_path: Path) -> None:
    # given WSL behind an inspecting proxy, on an engine that refuses to create the roots volume
    install = _verify_on(tmp_path, engine_stores_roots=False)

    # then the operator hears why, cosign is not run again without the roots it was meant to get,
    # and its own report follows
    assert install.status == 1
    assert (
        "WARN This network inspects TLS, and the engine would not store the roots Windows trusts "
        "in the ares-agent-ca volume." in install.output
    )
    assert len(_cosign_runs(install)) == 1
    assert not any(call.startswith(("create", "cp")) for call in install.calls)
    assert f"ERROR cosign: {_UNTRUSTED}" in install.output


@pytest.mark.parametrize("script", [BOOTSTRAP, VERIFY], ids=lambda path: path.name)
def test_the_roots_land_where_the_agent_and_the_updater_read_them(script: Path) -> None:
    # given where the scripts mount the roots volume, and what the installer names the file in it
    mount = re.search(r'^EXTRA_CA_MOUNT="(.+)"$', script.read_text(), re.M)
    file_name = re.search(r'^CA_FILE_NAME="(.+)"$', BOOTSTRAP.read_text(), re.M)
    assert mount and file_name

    # then both images read that directory, and take a file with that name
    assert mount.group(1) == str(agent_tlsconf.EXTRA_CA_DIR) == str(updater_tlsconf.EXTRA_CA_DIR)
    assert Path(file_name.group(1)).suffix in agent_tlsconf._PEM_SUFFIXES
    assert Path(file_name.group(1)).suffix in updater_tlsconf._PEM_SUFFIXES


def _agent_run_args(workdir: Path, *, extra_ca_volume: str) -> list[str]:
    """The arguments start_container hands the engine's `run` on WSL."""
    argv = workdir / "argv"
    harness = f"""
set -euo pipefail
step() {{ :; }}
info() {{ :; }}
error() {{ echo "ERROR $1"; }}
host_ca_dir() {{ :; }}
replace_existing() {{ :; }}
engine() {{
    [ "$1" = run ] || return 0
    shift
    printf '%s\\n' "$@" > {shlex.quote(str(argv))}
}}
RUNTIME=engine
PLATFORM=wsl
TOKEN=ares_agt_test
CONTAINER_NAME=ares-agent
VOLUME_NAME=ares-agent-data
IMAGE=docker.io/assailai/ares-agent@{_AGENT_DIGEST}
{_constants()}
EXTRA_CA_VOLUME={shlex.quote(extra_ca_volume)}
{_function("start_container")}
start_container
"""
    subprocess.run(
        [BASH, "-c", harness], check=True, env={"PATH": "/usr/bin:/bin"}, timeout=30
    )
    return argv.read_text().splitlines()


def test_the_agent_gets_the_roots_its_verification_needed(tmp_path: Path) -> None:
    # given an install whose verification adopted the roots Windows trusts
    # when the agent is started
    args = _agent_run_args(tmp_path, extra_ca_volume="ares-agent-ca")

    # then it reaches Ares through the same proxy with them, read-only
    assert args[args.index(_VOLUME_MOUNT) - 1] == "-v"


def test_an_agent_whose_verification_needed_nothing_gets_nothing(tmp_path: Path) -> None:
    # given an install whose verification passed first time, when the agent is started
    args = _agent_run_args(tmp_path, extra_ca_volume="")

    # then its arguments carry no roots volume
    assert not any("/certs" in arg for arg in args)


def _resync_on(
    workdir: Path,
    *,
    platform: str = "wsl",
    volume_exists: bool = True,
    windows_roots: str | None = _WINDOWS_ROOTS,
    engine_stores_roots: bool = True,
) -> _Install:
    """Run the installer's resync_windows_roots against a stub engine.

    ``volume_exists`` is whether an earlier install already left a roots volume behind."""
    calls = workdir / "calls"
    seeded = workdir / "seeded"
    powershell_argv = workdir / "powershell-argv"
    for path in (calls, seeded, powershell_argv):
        path.touch()
    stubs = workdir / "bin"
    stubs.mkdir()
    (stubs / "timeout").write_text('#!/bin/sh\nshift\nexec "$@"\n')
    if windows_roots is not None:
        (stubs / "powershell.exe").write_text(
            f'#!/bin/sh\nprintf \'%s\\n\' "$@" > {shlex.quote(str(powershell_argv))}\n'
            'printf \'%s\' "$WINDOWS_ROOTS"\n'
        )
    for stub in stubs.iterdir():
        stub.chmod(0o755)

    functions = "\n".join(
        _function(name)
        for name in (
            "windows_roots_pem",
            "seed_ca_volume",
            "store_windows_roots",
            "resync_windows_roots",
        )
    )
    harness = f"""
set -euo pipefail
step() {{ :; }}
info() {{ echo "INFO $1"; }}
warn() {{ echo "WARN $1"; }}
engine() {{
    echo "$*" >> {shlex.quote(str(calls))}
    case "$1 ${{2:-}}" in
        "volume inspect") [ "$VOLUME_EXISTS" = yes ] ;;
        "volume create") [ "$ENGINE_STORES_ROOTS" = yes ] ;;
        "create "*) echo seed-container ;;
        "cp "*) cp "$2" {shlex.quote(str(seeded))} ;;
        *) return 0 ;;
    esac
}}
RUNTIME=engine
PLATFORM={platform}
{_constants()}
WINDOWS_ROOTS_PS={shlex.quote(_windows_roots_script())}
{functions}
resync_windows_roots
echo "RESYNCED"
"""
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "WINDOWS_ROOTS": windows_roots or "",
        "VOLUME_EXISTS": "yes" if volume_exists else "no",
        "ENGINE_STORES_ROOTS": "yes" if engine_stores_roots else "no",
    }
    done = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, env=env, timeout=30)
    return _Install(
        status=done.returncode,
        output=done.stdout + done.stderr,
        calls=calls.read_text().splitlines(),
        seeded=seeded.read_text(),
        powershell=powershell_argv.read_text().splitlines(),
    )


def test_every_install_rewrites_the_stored_roots_from_todays_windows_stores(
    tmp_path: Path,
) -> None:
    # given a host where an earlier install stored a roots volume, and Windows now trusts one root
    only_one = "-----BEGIN CERTIFICATE-----\r\nUFVCTElDIFJPT1Q=\r\n-----END CERTIFICATE-----\r\n"

    # when the installer is re-run
    resync = _resync_on(tmp_path, windows_roots=only_one)

    # then the volume holds what Windows trusts today, not what the earlier install put there
    assert resync.status == 0, resync.output
    assert resync.seeded == only_one.replace("\r", "")
    assert "INFO Replaced the stored copy with the roots Windows trusts today." in resync.output


def test_the_resync_happens_before_anything_is_verified() -> None:
    # given the calls the installer makes, in order
    calls = [line.split("#", 1)[0].strip() for line in _function("main").splitlines()]

    # then the roots are re-read first, so the check that follows is made against today's roots
    assert calls.index("resync_windows_roots") < calls.index("verify_images")


def test_a_host_with_no_stored_roots_is_left_alone(tmp_path: Path) -> None:
    # given a first install, or one whose volume an operator removed
    resync = _resync_on(tmp_path, volume_exists=False)

    # then Windows is not read and nothing is created: there is no stale copy to replace
    assert resync.status == 0, resync.output
    assert resync.powershell == []
    assert resync.calls == ["volume inspect ares-agent-ca"]


@pytest.mark.parametrize("platform", ["linux", "macos"])
def test_nothing_is_resynced_anywhere_but_wsl(platform: str, tmp_path: Path) -> None:
    # given a host with no Windows behind it
    resync = _resync_on(tmp_path, platform=platform)

    # then the installer does not even ask the engine about the volume
    assert resync.status == 0, resync.output
    assert resync.calls == []
    assert resync.powershell == []


def test_roots_windows_no_longer_reports_are_dropped_rather_than_kept(tmp_path: Path) -> None:
    # given a host where Windows now trusts nothing for TLS server authentication, which is what
    # revoking the one root an inspecting proxy used looks like
    resync = _resync_on(tmp_path, windows_roots="")

    # then the stored copy is emptied, never left holding the roots it is meant to drop, and the
    # operator is told so before the verification that may now fail
    assert resync.status == 0, resync.output
    assert resync.seeded.strip() == ""
    assert (
        "WARN Windows reports no roots for TLS server authentication, so the stored copy now "
        "holds none." in resync.output
    )


def test_a_windows_that_cannot_be_asked_keeps_the_stored_copy_and_says_which_it_is(
    tmp_path: Path,
) -> None:
    # given a re-install where Windows cannot be reached at all: WSL interop off, or a read that
    # ran past its timeout, which is what a slow PowerShell behind an inspecting proxy looks like
    resync = _resync_on(tmp_path, windows_roots=None)

    # then the stored copy is LEFT ALONE rather than emptied. Wiping it here would turn a slow
    # read into a failed verification, and it is not a revocation
    assert resync.status == 0, resync.output
    assert resync.calls == ["volume inspect ares-agent-ca"]
    assert resync.seeded == ""

    # and the operator is told what actually happened, not that Windows trusts nothing
    assert (
        "WARN Windows could not be asked which roots it trusts, so the stored copy is still the "
        "one an earlier install took." in resync.output
    )
    assert "reports no roots" not in resync.output


def test_an_engine_that_will_not_rewrite_the_volume_says_so_and_the_install_goes_on(
    tmp_path: Path,
) -> None:
    # given an engine that refuses, when the installer re-reads the roots
    resync = _resync_on(tmp_path, engine_stores_roots=False)

    # then the install is not stopped by it, and the operator hears the copy is still the old one
    assert resync.status == 0, resync.output
    assert "RESYNCED" in resync.output
    assert (
        "WARN The engine would not rewrite the ares-agent-ca volume, so it still holds the roots "
        "an earlier install stored." in resync.output
    )


def test_both_callers_read_and_store_the_roots_through_the_same_function() -> None:
    # given the two places that put the roots Windows trusts into the volume
    adopt = _function("adopt_windows_roots")
    resync = _function("resync_windows_roots")

    # then neither reads or writes them itself: a second copy of the read-mktemp-chmod-seed
    # sequence is how the two came to disagree about what an unreadable Windows means
    for name, body in (("adopt_windows_roots", adopt), ("resync_windows_roots", resync)):
        assert "store_windows_roots" in body, f"{name} no longer goes through store_windows_roots"
        assert "windows_roots_pem" not in body, f"{name} reads Windows itself again"
        assert "seed_ca_volume" not in body, f"{name} writes the volume itself again"
        assert "mktemp" not in body, f"{name} builds the PEM itself again"


def test_windows_own_verdict_decides_what_is_exported() -> None:
    # given the PowerShell the installer runs on Windows
    script = _windows_roots_script()

    # then it asks Windows to build a chain, for TLS server authentication, rather than treating
    # membership of the Root store as trust
    assert "X509Chain" in script and ".Build(" in script
    assert "1.3.6.1.5.5.7.3.1" in script
    assert "ApplicationPolicy.Add" in script
    # and a root the machine distrusts is subtracted, from either store that can hold it
    assert "Cert:\\LocalMachine\\Disallowed" in script
    assert "Cert:\\CurrentUser\\Disallowed" in script
    assert "-not $distrusted.Contains(" in script
    # one certificate in both LocalMachine and CurrentUser is exported once
    assert "Sort-Object -Property Thumbprint -Unique" in script


# --- and the end-to-end check that runs on a real Windows ---------------------------------------
#
# Only a real Windows with WSL can say whether the PowerShell above survives interop and whether
# the chain engine answers the way the installer assumes. The job that runs it is therefore the
# only thing standing behind the whole export, which makes "it reported green without running"
# the one outcome that must not be possible there.


def _no_root_checks(tmp_path: Path, *, required: bool) -> subprocess.CompletedProcess[str]:
    """Run the e2e's own give-up path, with the switch on or off."""
    ps_err = tmp_path / "ps-err"
    ps_err.write_text("Access is denied.\n")
    harness = f"""
set -euo pipefail
ps_err={shlex.quote(str(ps_err))}
REQUIRE_ROOT_CHECKS={1 if required else 0}
{_function("no_root_checks", ROOTS_E2E)}
no_root_checks "Windows would not install a test root"
echo "THE CHECKS RAN"
"""
    return subprocess.run(
        [BASH, "-c", harness], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"},
        timeout=30,
    )


def test_a_runner_that_cannot_write_the_root_store_fails_the_job(tmp_path: Path) -> None:
    # given CI, where the runner is elevated, so a Root store it cannot write is a result
    done = _no_root_checks(tmp_path, required=True)

    # then the job fails. It used to print PASS and exit 0 in exactly the setup these checks are
    # for, which is a green build that tested nothing
    assert done.returncode == 1, done.stdout + done.stderr
    assert "FAIL" in done.stdout
    assert "THE CHECKS RAN" not in done.stdout


def test_running_it_by_hand_without_rights_says_what_did_not_run(tmp_path: Path) -> None:
    # given a developer's unprivileged Windows, where the read-and-load half is still worth having
    done = _no_root_checks(tmp_path, required=False)

    # then it stops without failing, and without claiming to have passed
    assert done.returncode == 0, done.stdout + done.stderr
    assert "The Root-store checks did NOT run" in done.stdout
    assert "PASS" not in done.stdout
    assert "Access is denied." in done.stdout, "what Windows said is not reported"
    assert "THE CHECKS RAN" not in done.stdout


def test_ci_requires_the_root_store_checks() -> None:
    # given the workflow step that runs the e2e
    document = yaml.safe_load(TESTS_WORKFLOW.read_text())
    steps = [
        step
        for job in document["jobs"].values()
        for step in job.get("steps") or []
        if "e2e_windows_roots.sh" in str(step.get("run", ""))
    ]
    assert len(steps) == 1, "tests.yml no longer runs scripts/e2e_windows_roots.sh exactly once"

    # then it turns the switch on, so a skipped Root-store check is a red build rather than a
    # green one nobody reads
    step = steps[0]
    env = step.get("env") or {}
    assert str(env.get("E2E_REQUIRE_ROOT_CHECKS")) == "1"

    # AND the switch actually reaches the script. This step runs under `wsl-bash`, so `env:` sets
    # a WINDOWS variable, and WSL passes a Windows variable through only when WSLENV names it.
    # Without that the script sees nothing, defaults the switch to 0, and a runner that cannot
    # place the roots exits 0: the green run proved nothing, because the checks happened to
    # succeed and the switch was never read. Asserting the YAML key alone could not see this.
    if "wsl" in str(step.get("shell", "")):
        forwarded = "E2E_REQUIRE_ROOT_CHECKS" in str(env.get("WSLENV", ""))
        on_the_command = "E2E_REQUIRE_ROOT_CHECKS=1" in str(step.get("run", ""))
        assert forwarded or on_the_command, (
            "the step runs under wsl-bash, so `env:` alone sets a Windows variable the script "
            "never sees: name it in WSLENV, or set it on the command itself"
        )


def test_the_e2e_defines_no_function_that_shadows_a_core_utility() -> None:
    # given the shell functions the script defines
    defined = set(re.findall(r"^([a-z_][a-z0-9_]*)\(\) \{", ROOTS_E2E.read_text(), re.M))
    assert defined, "the e2e defines no functions any more"

    # then none of them takes a name the script would otherwise run from PATH: `ps` here shadowed
    # /bin/ps for everything the script calls after it
    shadowed = {name for name in defined if shutil.which(name)}
    assert not shadowed, f"{sorted(shadowed)} shadow a program on PATH"
