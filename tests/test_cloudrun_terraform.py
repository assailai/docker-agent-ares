"""deploy/cloudrun, the Terraform module, against the README commands it stands in for.

Terraform is not run here. These hold the two ways of installing to the same thing, since whoever
changes one is looking at only that one.
"""

from __future__ import annotations

import re
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_MODULE = "\n".join(p.read_text() for p in sorted((_REPO / "deploy" / "cloudrun").glob("*.tf")))


def _option_e() -> str:
    readme = (_REPO / "README.md").read_text()
    start = readme.index("### Option E: Google Cloud Run")
    return readme[start : readme.index("\n### ", start + 10)]


def test_terraform_grants_what_the_commands_grant() -> None:
    # given the roles in each. The commands take legacyObjectReader away, and the module gives it
    # to nobody, so it is in both
    commands = set(re.findall(r"--role (roles/[A-Za-z.]+)", _option_e()))
    module = set(re.findall(r'"(roles/[A-Za-z.]+)"', _MODULE))

    assert module == commands
    assert re.search(r'role\s+= "roles/storage\.legacyObjectReader"\s+members = \[\]', _MODULE)


def test_terraform_deploys_what_the_commands_deploy() -> None:
    # given what the agent cannot work without
    commands = _option_e()
    uid, gid = re.search(r"mount-options=uid=(\d+);gid=(\d+)", commands).groups()
    names = set(re.findall(r"worker-pools deploy (\S+)", commands))

    # then the module has it too: who /data belongs to, one instance, and no way out but the VPC's
    assert f'mount_options = ["uid={uid}", "gid={gid}"]' in _MODULE
    assert re.findall(r"manual_instance_count = (\d+)", _MODULE) == ["1", "1"]
    assert re.findall(r'egress = "(\w+)"', _MODULE) == ["PRIVATE_RANGES_ONLY"]
    assert re.findall(r"read_only = (\w+)", _MODULE) == ["true"]  # the updater's side of the bucket
    assert set(re.findall(r'name\s+= "(ares-(?:agent|updater))"', _MODULE)) == names


def test_terraform_does_not_undo_what_the_updater_does() -> None:
    # given that the updater changes both pools' images behind Terraform's back
    pools = re.findall(
        r'resource "google_cloud_run_v2_worker_pool" .+?\n}\n', _MODULE, re.DOTALL
    )

    # then the next apply leaves them, unless the image was changed in the configuration
    assert len(pools) == 2
    for pool in pools:
        assert re.search(r"ignore_changes\s+= \[template\[0\]\.containers\[0\]\.image", pool)
        assert "replace_triggered_by = [terraform_data." in pool


def test_the_readme_sets_every_variable_that_has_no_default() -> None:
    blocks = re.findall(r'variable "(\w+)" {(.+?)\n}', _MODULE, re.DOTALL)
    required = {name for name, body in blocks if not re.search(r"^  default", body, re.MULTILINE)}
    example = _option_e()[_option_e().index('module "ares_agent"') :]
    example = example[: example.index("\n}")]
    used = set(re.findall(r"^  (\w+)\s+=", example, re.MULTILINE)) - {"source"}

    assert required <= used <= {name for name, _ in blocks}


def test_the_cloud_run_section_names_this_release() -> None:
    # given that nothing else fails when a release is cut and these are left behind
    source = (_REPO / "agent" / "__version__.py").read_text()
    version = re.search(r'__version__ = "(.+?)"', source)[1]
    section = _option_e()

    named = re.findall(r"docker-agent-ares/v([\d.]+)/|ARES_VERSION=([\d.]+)|\?ref=v([\d.]+)", section)
    assert {"".join(found) for found in named} == {version}
