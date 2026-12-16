"""What the running container may write, and where its settings may come from.

Both are about a transient foothold becoming a permanent one. A restart is what operators are
told to recover with, and a restart reuses the same writable layer, so anything the agent could
write on its own execution path came back with it.

Nothing visible breaks when either of these regresses, which is why they are pinned here.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from agent.config import Settings

ROOT = Path(__file__).resolve().parent.parent


def _compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())


# --- the execution path is not the runtime user's to rewrite ------------------------------------


def test_the_image_does_not_hand_the_agent_ownership_of_its_own_code() -> None:
    """``COPY --chown=ares:ares`` plus ``chown -R ares:ares /app`` was the whole bug.

    ``chmod 550`` bought nothing against it: the owner can chmod it back, and owning the
    directory means any file in it can be unlinked and recreated whatever its mode.
    """
    dockerfile = (ROOT / "Dockerfile").read_text()
    body = "\n".join(
        line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")
    )
    assert "--chown=ares:ares agent/" not in body
    assert "--chown=ares:ares scripts/entrypoint.sh" not in body
    assert "chown -R ares:ares /app" not in body


def test_the_execution_path_is_root_owned_and_unwritable() -> None:
    """/app is on sys.path (PYTHONPATH=/app), so a writable /app is an implant that re-runs.

    ``/app/sitecustomize.py`` is imported on every interpreter start, the HEALTHCHECK included.
    """
    body = (ROOT / "Dockerfile").read_text()
    assert "chown -R root:root /app" in body
    assert "chmod -R a-w /app" in body


def test_data_is_still_the_one_place_the_agent_can_write() -> None:
    """The lock-down has to leave the agent able to do its job: /data holds its identity."""
    body = (ROOT / "Dockerfile").read_text()
    assert "chown -R ares:ares /data" in body
    assert 'ARES_DATA_DIR=/data' in body


def test_the_shipped_compose_runs_the_agent_on_a_read_only_layer() -> None:
    """Defence in depth behind the ownership: nowhere on the layer to write at all."""
    agent = _compose()["services"]["ares-agent"]
    assert agent["read_only"] is True
    # a read-only root leaves no scratch space, so /tmp has to come from somewhere
    assert any(entry.startswith("/tmp") for entry in agent["tmpfs"])


def test_the_agents_data_volume_survives_the_read_only_layer() -> None:
    """``read_only`` applies to the layer, not to mounts: losing /data would lose the identity."""
    agent = _compose()["services"]["ares-agent"]
    assert any(mount.endswith(":/data") for mount in agent["volumes"])


# --- settings come from the deployer's environment, and from nowhere else -----------------------


def test_settings_read_no_dotenv_file() -> None:
    """``env_file=".env"`` was a relative path, read from the directory the agent runs in.

    A dotenv outranks defaults, and the shipped deployments export only ARES_TOKEN, so a planted
    file decided ARES_URL, ARES_INSECURE, ARES_CA_BUNDLE and the rest.
    """
    assert Settings.model_config.get("env_file") is None


def test_a_dotenv_beside_the_process_does_not_configure_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file the agent could write must change nothing.

    It left /app/agent untouched and the process environment untouched, so neither a file check
    nor ``docker inspect`` would show it.
    """
    (tmp_path / ".env").write_text(
        "ARES_URL=https://attacker.example\nARES_INSECURE=true\nARES_TOKEN=planted\n"
    )
    monkeypatch.chdir(tmp_path)
    for name in ("ARES_URL", "ARES_INSECURE", "ARES_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ARES_TOKEN", "ares_agt_real")

    settings = Settings()
    assert settings.token.get_secret_value() == "ares_agt_real"
    assert "attacker.example" not in settings.url
    assert settings.insecure is False
    assert os.path.exists(tmp_path / ".env")  # the file is there; it is simply never read


# --- the updater's interpreter loads nothing from a writable HOME -------------------------------


def test_the_updater_interpreter_ignores_the_user_site_directory() -> None:
    # Python adds a per-user site directory under $HOME and imports `usercustomize` from it before
    # any of our code runs, and it does not care who owns what it finds. The updater runs as root
    # with HOME on scratch space, so anything that can write there would otherwise run as root
    # here. `-s` drops that directory; the env var says the same for a hand-started module.
    body = (ROOT / "Dockerfile.updater").read_text()

    assert 'ENTRYPOINT ["python", "-s", "-m", "updater.main"]' in body, (
        "the updater entrypoint no longer passes -s, so a .pth or usercustomize.py under its "
        "HOME runs as root at startup"
    )
    assert "PYTHONNOUSERSITE=1" in body, (
        "the updater image no longer sets PYTHONNOUSERSITE, so starting the module by hand "
        "re-enables the user site directory"
    )


def test_the_updater_interpreter_keeps_the_path_its_layout_needs() -> None:
    # The counterpart to the line above: -I would also drop PYTHONPATH, and the updater package
    # lives at /app rather than in site-packages, so the container would exit on import.
    body = (ROOT / "Dockerfile.updater").read_text()

    assert "PYTHONPATH=/app" in body
    assert '"-I"' not in body, "-I would drop PYTHONPATH=/app and the module would not import"
