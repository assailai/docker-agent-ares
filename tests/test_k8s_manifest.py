"""The Kubernetes deployment's privilege boundary, and the e2e manifest that is supposed to prove it.

The agent container parses untrusted data from the networks it scans and dials hosts the server
names, and the manifest itself calls it the unprivileged half. The updater needs a ServiceAccount
that can patch this Deployment. Kubernetes automounts a pod's token into *every* container, so
putting `serviceAccountName` on the pod spec and stopping there hands the agent a credential that
can replace its own image with anything, no cosign involved - and, on a cluster without restricted
Pod Security admission, patch in a privileged hostPath pod and own the node.

Nothing fails when this regresses. The deployment keeps working perfectly.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
MANIFEST = _REPO / "deploy" / "k8s" / "ares-agent.yaml"
E2E = _REPO / "scripts" / "e2e_autoupdate_k8s.sh"
_SA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount"


def _docs(text: str) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(text) if doc]


def _shipped() -> list[dict]:
    return _docs(MANIFEST.read_text())


def _e2e() -> list[dict]:
    """The manifest the k8s e2e applies, lifted out of its heredoc."""
    body = E2E.read_text().split("<<'YAML'", 1)[1].split("\nYAML", 1)[0]
    return _docs(body.split("\n", 1)[1])


def _deployment(docs: list[dict]) -> dict:
    return next(doc for doc in docs if doc.get("kind") == "Deployment")


def _containers(docs: list[dict]) -> dict[str, dict]:
    pod = _deployment(docs)["spec"]["template"]["spec"]
    return {container["name"]: container for container in pod["containers"]}


_MANIFESTS = {"deploy/k8s/ares-agent.yaml": _shipped, "scripts/e2e_autoupdate_k8s.sh": _e2e}


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_the_pod_does_not_automount_the_service_account_token(name: str) -> None:
    # given the pod spec
    pod = _deployment(_MANIFESTS[name]())["spec"]["template"]["spec"]

    # then the automount is off. It defaults to ON, and the ServiceAccount here is the one with
    # patch rights on this very Deployment, so leaving it unset is what puts a credential in the
    # agent container.
    assert pod.get("serviceAccountName") == "ares-updater"
    assert pod.get("automountServiceAccountToken") is False, (
        f"{name}: the pod automounts its token, so every container gets one"
    )


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_only_the_updater_container_is_given_the_token(name: str) -> None:
    # given both containers' mounts
    containers = _containers(_MANIFESTS[name]())
    mounts = {
        container: [mount["mountPath"] for mount in spec.get("volumeMounts", [])]
        for container, spec in containers.items()
    }

    # then the agent has no path that could hold a Kubernetes credential, and the updater does:
    # the token is projected into the sidecar alone
    assert _SA_PATH not in mounts["ares-agent"], f"{name}: the agent is mounted a token"
    assert not [path for path in mounts["ares-agent"] if "serviceaccount" in path.lower()], (
        f"{name}: the agent mounts something serviceaccount-shaped: {mounts['ares-agent']}"
    )
    assert _SA_PATH in mounts["ares-updater"], f"{name}: the updater cannot reach the API"


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_the_token_is_projected_rather_than_taken_from_a_secret(name: str) -> None:
    # given the volume the updater mounts
    pod = _deployment(_MANIFESTS[name]())["spec"]["template"]["spec"]
    volume = next(v for v in pod["volumes"] if v["name"] == "kube-api-access")

    # then it is a projected serviceAccountToken, which is bound and expires, rather than a
    # long-lived Secret
    sources = volume["projected"]["sources"]
    token = next(s["serviceAccountToken"] for s in sources if "serviceAccountToken" in s)
    assert token["path"] == "token"
    assert token.get("expirationSeconds"), f"{name}: the projected token never expires"
    # the API server's CA has to come with it, or the updater cannot verify the endpoint it talks to
    assert any("configMap" in s and s["configMap"]["name"] == "kube-root-ca.crt" for s in sources)


def test_the_updater_role_can_only_patch_the_agent_deployment() -> None:
    # given the Role the ServiceAccount is bound to
    role = next(doc for doc in _shipped() if doc.get("kind") == "Role")

    # then it is one verb set, on one named Deployment. The token above is only as dangerous as
    # this, which is why the blast radius of the automount bug was "patch this Deployment" rather
    # than "anything in the namespace".
    (rule,) = role["rules"]
    assert rule["apiGroups"] == ["apps"]
    assert rule["resources"] == ["deployments"]
    assert rule["resourceNames"] == ["ares-agent"]
    assert sorted(rule["verbs"]) == ["get", "patch"]


def test_the_e2e_exercises_the_topology_we_ship() -> None:
    # the e2e is the only thing that runs this against a real API server, so a divergence here
    # means it proves a deployment nobody has.
    shipped = _deployment(_shipped())["spec"]["template"]["spec"]
    e2e = _deployment(_e2e())["spec"]["template"]["spec"]

    for key in ("serviceAccountName", "automountServiceAccountToken"):
        assert shipped.get(key) == e2e.get(key), f"{key} differs between the manifests"
    # strategy sits on the Deployment, not the pod spec: Recreate is what makes a failed rollout
    # destroy the working agent first, so the e2e has to run it too (ARES-2327).
    assert _deployment(_shipped())["spec"]["strategy"] == _deployment(_e2e())["spec"]["strategy"]


# --- the shipped manifest cannot start an unverified image --------------------------------------
#
# The compose path already cannot start without `scripts/verify-images.sh`: its services name
# no image of their own, so compose stops until .env holds verified digests. The Kubernetes path
# had the step documented and nothing enforcing it, so `kubectl apply` of the file as shipped
# started whatever the Docker Hub tag pointed at.

_PLACEHOLDER = "@sha256:" + "0" * 64


def test_the_shipped_manifest_names_no_image_by_bare_tag() -> None:
    for name, container in _containers(_shipped()).items():
        image = container["image"]
        assert "@sha256:" in image, (
            f"{name} is named by tag alone ({image}), so `kubectl apply` of this file starts "
            "whatever that tag points at today. Ship a digest, or the placeholder that cannot "
            "resolve until scripts/verify-images.sh has written a verified one."
        )


def test_the_shipped_digests_are_the_placeholder_rather_than_a_stale_real_one() -> None:
    # A real digest committed here would go stale at the next release and be pulled anyway. The
    # placeholder fails the pull instead, which is the direction that is safe to get wrong.
    for name, container in _containers(_shipped()).items():
        assert container["image"].endswith(_PLACEHOLDER), (
            f"{name} carries a digest that is not the placeholder. If that is deliberate, the "
            "release process has to keep it in step with agent/__version__.py."
        )


def test_the_verifier_treats_the_placeholder_as_unpinned() -> None:
    # pin_manifest verifies a reference AS WRITTEN, so without this it would ask the registry for
    # the all-zero digest, fail to pull it, and refuse to pin the manifest it ships with.
    body = (_REPO / "scripts" / "verify-images.sh").read_text()
    assert "PLACEHOLDER_DIGEST=" in body
    assert 'if [ "${ref##*@}" = "$PLACEHOLDER_DIGEST" ]; then' in body


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_both_containers_run_on_a_read_only_root_filesystem(name: str) -> None:
    # The image keeps /app root-owned; this takes the rest of the layer with it, so a foothold in
    # either container has nowhere on the execution path to write.
    for container, spec in _containers(_MANIFESTS[name]()).items():
        security = spec.get("securityContext") or {}
        assert security.get("readOnlyRootFilesystem") is True, (
            f"{container} in {name} can write its own root filesystem"
        )


def _writable_volumes(spec: dict) -> set[str]:
    """The volume names this container can write: every mount it does not take read-only."""
    return {m["name"] for m in spec.get("volumeMounts", []) if not m.get("readOnly")}


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_the_two_containers_share_no_writable_volume(name: str) -> None:
    # The updater's HOME is its /tmp, so cosign's Sigstore cache, its docker config, the merged CA
    # bundle and Python's user site directory all live there. One emptyDir for both containers let
    # the unprivileged agent write every one of them, and a .pth file under the user site runs as
    # root in the updater the next time it starts. The agent then holds the token it was kept away
    # from, which can patch this very Deployment.
    containers = _containers(_MANIFESTS[name]())
    shared = _writable_volumes(containers["ares-agent"]) & _writable_volumes(
        containers["ares-updater"]
    )

    assert not shared, f"{name}: the agent and the updater both write {sorted(shared)}"


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_the_only_agent_written_path_the_updater_reads_is_read_only(name: str) -> None:
    # /data is the handoff: the agent writes update-target.json and the updater reads it. That one
    # crossing is deliberate and is the reason the mount is read-only on the updater's side.
    updater = _containers(_MANIFESTS[name]())["ares-updater"]
    data = next(m for m in updater["volumeMounts"] if m["mountPath"] == "/data")

    assert data.get("readOnly") is True, f"{name}: the updater can write the agent's data volume"


@pytest.mark.parametrize("name", list(_MANIFESTS), ids=lambda n: n.split("/")[-1])
def test_the_updater_home_is_a_volume_of_its_own(name: str) -> None:
    # HOME is where the loading happens, so it is named explicitly rather than left to the
    # shared-volume check above to catch by implication.
    containers = _containers(_MANIFESTS[name]())
    home = next(
        (e["value"] for e in containers["ares-updater"].get("env", []) if e["name"] == "HOME"), None
    )
    assert home, f"{name}: the updater sets no HOME, so cosign's cache lands somewhere unasserted"
    at_home = {m["name"] for m in containers["ares-updater"]["volumeMounts"] if m["mountPath"] == home}
    assert at_home, f"{name}: nothing is mounted at the updater's HOME ({home})"
    assert not (at_home & _writable_volumes(containers["ares-agent"])), (
        f"{name}: the agent can write the updater's HOME ({home})"
    )
