# Ares Agent

[![Docker Image Version](https://img.shields.io/docker/v/assailai/ares-agent?sort=semver&label=Docker%20Hub)](https://hub.docker.com/r/assailai/ares-agent)
[![License](https://img.shields.io/badge/License-Proprietary-red.svg)](LICENSE)

Customer-deployable Docker agent that lets the [Ares](https://www.assailai.com) platform hunt
internal services that aren't exposed to the internet. Deploy it inside your network with one
command: it registers itself, shows up in your dashboard, scans the internal ranges you approve,
and gives Ares a way to reach the discovered hosts for assessment.

The agent is **outbound-only and headless**. There is no web UI, no inbound port to open, and no
host privileges to grant.

## How it works

```
  Your internal network                              Ares platform (cloud)
 ┌───────────────────────────┐                      ┌──────────────────────────┐
 │  ares-agent (container)    │   HTTPS (443)        │  control plane           │
 │   1. read ARES_TOKEN       │ ───────────────────▶ │   register / heartbeat   │
 │   2. auto-detect LAN CIDRs │                      │   poll tasks / report    │
 │   3. connect-scan locally  │   WebSocket (443)    │                          │
 │   4. proxy to internal     │ ◀═══════════════════▶ │  hunt assessment         │
 │      hosts during a hunt   │   (opened on demand) │                          │
 └───────────────────────────┘                      └──────────────────────────┘
```

1. **Register** - on start the agent reads its one-time registration token, auto-detects the
   internal networks it can see, and registers over HTTPS. It then appears in your dashboard.
2. **Heartbeat + poll** - it checks in on a fixed cadence and polls for scan tasks. No inbound
   connections are ever made to the agent.
3. **Scan** - when you launch an internal hunt, the agent runs a TCP-connect scan of the
   approved CIDRs and reports the live hosts it found.
4. **Reach-in** - while a hunt is running the agent opens an outbound WebSocket back to Ares and
   proxies TCP streams to the destination being assessed. The tunnel is closed when no hunt is
   active. Two kinds of destination are allowed, and the agent decides:
   - an **IP address** must be inside the networks you approved for this agent;
   - a **hostname** is resolved by *this host*, on your own DNS, which is how Ares assesses a URL
     that only exists inside your network. It is allowed when every address it resolves to is
     inside your approved networks, or when it is the target of an assessment you launched in
     Ares (Ares names that host on the heartbeat, and only while the run is live). The agent then
     connects to the address it checked, so a second lookup cannot redirect the connection.

   A federated login visits hosts nobody can list in advance, so while an interactive sign-in is
   waiting Ares may approve a whole *domain* (or briefly any name at all). Those broader approvals
   are limited to **public** addresses: a name approved by pattern rather than by name cannot
   resolve to loopback, link-local (so not cloud metadata), private, carrier-grade NAT, multicast
   or reserved space. A destination you approved by exact name or address may still be private,
   so an internal host you added by hand still works.

   Some addresses are never dialled, however a destination was approved: loopback, link-local
   (where cloud metadata services such as `169.254.169.254` live), the metadata addresses that sit
   elsewhere (`100.100.100.200`, `fd00:ec2::254` and a few more), unspecified, multicast and
   broadcast. The agent judges every address a name resolves to at the moment it dials, and then
   connects to the address it judged, so a name whose DNS answer changes after Ares approved it
   cannot become a route to this host or to its cloud credentials. Private addresses are not
   affected. The one exception is loopback written as an address inside this agent's own
   networks, which only `ARES_SCAN_SCOPE=host-all` or an explicit `ARES_NETWORKS` puts there, so
   a host-networked agent can still assess services bound to the host's localhost. Agents older
   than 3.14.3 dial an exactly approved name wherever it resolves.
5. **Pause** - pausing the agent in the dashboard stops it working until you resume it. The agent
   learns of it on its next heartbeat: it cancels the scan it is running and hands that task back,
   asks for no new tasks, and closes its tunnel. On Resume the handed-back work runs again. Agents
   older than 3.10.0 ignore the pause and first finish every scan task they already claimed (a
   poll takes up to ten); the control plane holds the rest.

## Getting started

**Get your install command from the Ares platform, not by hand.** In Ares, open
**Settings -> Agents -> Deploy an agent**. It generates a ready-to-run command with your one-time
registration token, the correct control-plane URL for your environment, and the agent name already
filled in. Copy that command and run it on the host you want to deploy on; that is the whole setup.
The token is single-use (one agent per token), and the dashboard pins the current release version
for you.

The options below just show the *shape* of what the dashboard hands you (each needs the
`ARES_TOKEN` it issues), in case you want to adapt it for Compose, Kubernetes, or your own tooling.

### Option A: Docker run

The dashboard's Deploy flow gives you exactly this command, filled in.

```bash
bash scripts/verify-images.sh        # cosign-verifies both images, writes their digests to .env
. ./.env                             # ARES_AGENT_DIGEST: the digest it just checked
docker run -d --name ares-agent \
  -e ARES_TOKEN=<your-registration-token> \
  -v ares-agent-data:/data \
  --restart unless-stopped \
  "$ARES_AGENT_DIGEST"
```

The first command is not optional, and the container is started on the **digest** it verified
rather than on the tag. A tag can be repointed by anyone who can write to the Docker Hub
repositories, and this container is handed your registration token and a position inside your
network, so starting one by tag means running whatever that tag names today. A digest cannot be
repointed at all. Point it at another release with `ARES_VERSION=X.Y.Z` before the first command.

It is fail-closed: a host that cannot reach ghcr.io (for cosign), Fulcio or Rekor stops here
rather than starting something it could not check. If it fails, the report quotes cosign, and
[When the installer cannot verify an image](#when-the-installer-cannot-verify-an-image) says what
each error means. [Option C](#option-c-bootstrap-script) does all of this in one command and is
the easier path if you have no checkout of this repository.

Watch it enroll and come online:

```bash
docker logs -f ares-agent
# ... Registered as agent <id> ("<name>")
# ... Agent online as "<name>" (agent <id>).
```

The name and id on that last line are the ones **Ares** holds for this agent, not the
`ARES_AGENT_NAME` you passed in, so it is the line to check when you want to be sure a host
enrolled as the agent you meant it to.

Images are published to Docker Hub: `assailai/ares-agent` and `assailai/ares-updater` (the companion updater), tagged per release.

### Option B: Docker Compose

```bash
bash scripts/verify-images.sh        # cosign-verifies both images, writes their digests to .env
ARES_TOKEN=<your-registration-token> docker compose up -d
docker compose logs -f
```

The first command is not optional. [docker-compose.yml](docker-compose.yml) names no image of its
own: both `image:` values read a variable with no default, so compose stops and tells you to run
the script rather than pulling something it has not checked. What it writes to `.env` is the
**digest** cosign verified, not the tag it verified it under — a tag can be repointed by anyone who
can write to the Docker Hub repositories, and the `ares-updater` service is handed the Docker
socket, so an image substituted there is root on the host. A digest cannot be repointed at all.

Re-run it after a version bump, or point it at another release with `ARES_VERSION=X.Y.Z`. It is
fail-closed, exactly like the bootstrap script below: a host that cannot reach ghcr.io (for
cosign), Fulcio or Rekor fails here rather than starting a container it could not verify. Point
`ARES_COSIGN_IMAGE` at an internal mirror if that is your situation. If it fails, the report quotes
cosign, and [When the installer cannot verify an image](#when-the-installer-cannot-verify-an-image)
says what each error means.

See [docker-compose.yml](docker-compose.yml) for the full configuration.

### Option C: Bootstrap script

The bootstrap script checks Docker is available, starts the container, and waits until the agent
reports online:

```bash
ARES_TOKEN=<your-registration-token> bash <(curl -fsSL https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.15.1/scripts/bootstrap.sh)
```

It also accepts the token as an argument or prompts for it interactively. Works on macOS, Linux,
and Windows (Git Bash / WSL).

Fetch it from the release tag, not from `main`, so that a command you issued last month still runs
the script that was reviewed for that release rather than whatever `main` holds today. The `v*`
tags on this repository are protected by a ruleset that refuses updates and deletions, so once
`v3.15.1` exists it names one commit permanently.

Be precise about what that does and does not cover, because the two halves are not the same.
A tag is also **creatable** by anyone with push access, and the ruleset does not stop that —
GitHub will not accept the Actions app as a bypass actor here, so a creation rule would also block
the release workflow from pushing the tag at all. What covers it instead is `auto-tag.yml`: before
3.15.1 it accepted a pre-existing `v<version>` by name and skipped the image build, ending green;
it now checks that the tag resolves to a commit in `main`'s history that cut that exact version,
and fails the release if it does not. So a forged tag stops the release rather than becoming one —
and because that release never completes, the version is never marked current, which is what the
README and the dashboard pin. The dashboard's install command pins the current release for you.

To read the script before running it, fetch it and compare it with the tag in git, which is the
same object the ruleset protects:

```bash
curl -fsSLO https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.15.1/scripts/bootstrap.sh
git -c advice.detachedHead=false clone --depth 1 --branch v3.15.1 \
    https://github.com/assailai/docker-agent-ares /tmp/ares-v3.15.1
diff bootstrap.sh /tmp/ares-v3.15.1/scripts/bootstrap.sh && echo "matches the tag"
```

Before it starts anything, the installer cosign-verifies both images against the Ares publisher
and then runs the verified **digest** rather than the tag. It fails closed: if it cannot verify,
nothing is started. That means a host which cannot reach ghcr.io (for cosign), Fulcio or Rekor
will fail the install rather than quietly proceed. Point `ARES_COSIGN_IMAGE` at an internal
mirror of `ghcr.io/sigstore/cosign/cosign` if that is your situation, and see
[When the installer cannot verify an image](#when-the-installer-cannot-verify-an-image) for
reading a failed check.

### Option D: Kubernetes

Apply the bundled manifest, [`deploy/k8s/ares-agent.yaml`](deploy/k8s/ares-agent.yaml). It is the
canonical, auto-updating deployment and bundles everything the agent needs on k8s:

- the agent plus the companion `ares-updater` **sidecar** (a ServiceAccount scoped to patch only
  this Deployment, so a dashboard "Update" triggers a native rolling update),
- a PVC for the agent's state, and
- `securityContext.fsGroup: 10001` so the non-root agent (uid/gid 10001) can write that volume.
  Without it the agent cannot persist its identity, the liveness check fails, and the pod
  crash-loops (a PVC mounts root-owned, unlike a Docker volume).

The `assailai/ares-agent` and `assailai/ares-updater` images are public on Docker Hub, so no
image pull secret is required.

```bash
curl -fsSLO https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.15.1/deploy/k8s/ares-agent.yaml
curl -fsSLO https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.15.1/scripts/verify-images.sh
# verify both images and rewrite the manifest to the digests cosign checked
bash verify-images.sh ares-agent.yaml
# set ARES_TOKEN in the Secret at the top of the file, then:
kubectl apply -f ares-agent.yaml
kubectl rollout status deploy/ares-agent
```

`verify-images.sh` reads the images the manifest names, checks the Ares publisher signed exactly
those bytes, and rewrites each reference to `repo:tag@sha256:...` so the kubelet pulls the artifact
that was verified rather than whatever the tag points at when a node happens to pull it. It leaves
the file untouched if anything fails to verify, and running it twice changes nothing.

**That step is not optional.** The manifest ships with a placeholder digest of all zeros, which
no image has, so applying the file as downloaded leaves the pod in `ImagePullBackOff` rather than
starting an image nobody checked. `kubectl` has no variable substitution and a release's digest
does not exist until that release is built, so a placeholder that cannot resolve is how the file
fails in the safe direction. If you see that pull error, run `verify-images.sh` against the
manifest and apply again.

It still binds only this manifest. For a cluster-wide rule that no unsigned image may run at all,
that is what an admission policy (Kyverno, Sigstore's policy-controller) is for.

To opt out of auto-update, delete the `ares-updater` container plus its ServiceAccount, Role, and
RoleBinding, and update the image through your own pipeline instead.

### Option E: Google Cloud Run

For a Google Cloud project with no GKE and no VMs. The agent runs as a Cloud Run **worker pool**,
which is Cloud Run's always-on container with no port. Cloud Build, Cloud Run functions, jobs and
services do not fit: they run and stop, or wait for requests, while the agent has to stay up to
heartbeat and hold its tunnel.

You need a VPC subnet of /26 or larger in the region, with a route to what the agent should reach.
If you use Terraform, go to [With Terraform](#with-terraform). Otherwise run this in
[Cloud Shell](https://shell.cloud.google.com), which has everything it uses. Fill in the first two
lines; the rest works as it is.

```bash
export PROJECT=<project-id> REGION=<region> NETWORK=<vpc-name> SUBNET=<subnet-name>
export ARES_TOKEN=<your-registration-token>

# verify both images, and write the digests cosign checked to .env
curl -fsSLO https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.21.0/scripts/verify-images.sh
ARES_VERSION=3.21.0 bash verify-images.sh && . ./.env

gcloud config set project "$PROJECT"
gcloud services enable run.googleapis.com compute.googleapis.com secretmanager.googleapis.com \
  storage.googleapis.com iam.googleapis.com artifactregistry.googleapis.com

# Cloud Run reaches Docker Hub through a shared mirror that often refuses all but popular images,
# so pull through a repository of your own; the digests stay the ones verified above
gcloud artifacts repositories create ares-docker-hub --location "$REGION" \
  --repository-format docker --mode remote-repository --remote-docker-repo DOCKER-HUB
HUB="$REGION-docker.pkg.dev/$PROJECT/ares-docker-hub"

# who the agent runs as, its token, and a private bucket for its identity
AGENT_SA="ares-agent@$PROJECT.iam.gserviceaccount.com" BUCKET="$PROJECT-ares-agent"
gcloud iam service-accounts create ares-agent
gcloud secrets create ares-agent-token
printf %s "$ARES_TOKEN" | gcloud secrets versions add ares-agent-token --data-file=-
gcloud secrets add-iam-policy-binding ares-agent-token \
  --member "serviceAccount:$AGENT_SA" --role roles/secretmanager.secretAccessor
gcloud storage buckets create "gs://$BUCKET" --location "$REGION" \
  --uniform-bucket-level-access --public-access-prevention --soft-delete-duration 0
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member "serviceAccount:$AGENT_SA" --role roles/storage.objectUser
# it holds the agent's own login, which everybody who can view the project could otherwise read
gcloud storage buckets remove-iam-policy-binding "gs://$BUCKET" \
  --member "projectViewer:$PROJECT" --role roles/storage.legacyObjectReader

gcloud run worker-pools deploy ares-agent --region "$REGION" \
  --image "$HUB/${ARES_AGENT_DIGEST#docker.io/}" --service-account "$AGENT_SA" \
  --instances 1 --cpu 1 --memory 512Mi \
  --network "$NETWORK" --subnet "$SUBNET" --vpc-egress private-ranges-only \
  --set-secrets ARES_TOKEN=ares-agent-token:latest \
  --add-volume "name=data,type=cloud-storage,bucket=$BUCKET,mount-options=uid=10001;gid=10001" \
  --add-volume-mount volume=data,mount-path=/data
```

Watch it come online with
`gcloud run worker-pools logs read ares-agent --region "$REGION"`.

If the bucket cannot be created because somebody else has that name, stop and choose another
`BUCKET`: the agent keeps its login there. Keep `--instances 1`: two instances would be two agents
sharing one identity. The `uid` and `gid` are the user the image runs as, and without them the agent
cannot write its identity.

**Auto-update** is a second worker pool. It has its own service account because containers that
share one share its rights, and the agent must not be able to replace its own image. Leave this
block out if images may only change through your own pipeline.

```bash
UPDATER_SA="ares-updater@$PROJECT.iam.gserviceaccount.com"
gcloud iam service-accounts create ares-updater
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member "serviceAccount:$UPDATER_SA" --role roles/storage.objectViewer

gcloud run worker-pools deploy ares-updater --region "$REGION" \
  --image "$HUB/${ARES_UPDATER_DIGEST#docker.io/}" --service-account "$UPDATER_SA" \
  --instances 1 --cpu 1 --memory 512Mi \
  --add-volume "name=data,type=cloud-storage,bucket=$BUCKET,readonly=true" \
  --add-volume-mount volume=data,mount-path=/data

# it may read the images and their signatures, update these two pools, and run them as these two
# service accounts; nothing else
gcloud artifacts repositories add-iam-policy-binding ares-docker-hub --location "$REGION" \
  --member "serviceAccount:$UPDATER_SA" --role roles/artifactregistry.reader
for NAME in ares-agent ares-updater; do
  gcloud run worker-pools add-iam-policy-binding "$NAME" --region "$REGION" \
    --member "serviceAccount:$UPDATER_SA" --role roles/run.developer
  gcloud iam service-accounts add-iam-policy-binding "$NAME@$PROJECT.iam.gserviceaccount.com" \
    --member "serviceAccount:$UPDATER_SA" --role roles/iam.serviceAccountUser
done
```

- **Updating by hand:** verify the new release and set `HUB` as above, then `gcloud run worker-pools
  update ares-agent --region "$REGION" --image "$HUB/${ARES_AGENT_DIGEST#docker.io/}"`. If you run
  `ares-updater`, move it first, the same way with `$ARES_UPDATER_DIGEST`: left on an older release, it
  takes the agent back to the last one it installed itself.
- **An updater that keeps crashing** after it has updated itself stays that way, because Cloud Run has
  already stopped the one before it. The agent is not affected. Find the previous revision with
  `gcloud run worker-pools revisions list --worker-pool ares-updater --region "$REGION"`, and give its
  image to `gcloud run worker-pools update ares-updater --region "$REGION" --image`.
- **One agent per project:** the names above are fixed, so installing again with another token replaces
  the agent that is there.
- **`toomanyrequests`** on a deploy is Docker Hub limiting anonymous downloads. Try again later, or
  give the `ares-docker-hub` repository a Docker Hub login.
- **What it finds:** the /16 its own subnet is in, and any other private network that answers its
  probe, which takes up to ten minutes. If a network you want tested is not found, name it: add
  `--set-env-vars '^;^ARES_NETWORKS=10.20.0.0/16,10.30.0.0/16'` to the agent's deploy. It then scans
  those and nothing else.
- **Firewall:** the agent's traffic comes from the subnet's range, so allow that range to the hosts
  you want tested. Only private ranges go through the VPC. Ares itself is reached over HTTPS
  directly; with `--vpc-egress all-traffic` the VPC needs Cloud NAT.
- **Shared VPC:** set `NETWORK` and `SUBNET` to their full names,
  `projects/HOST_PROJECT/global/networks/NAME` and
  `projects/HOST_PROJECT/regions/REGION/subnetworks/NAME`. The host project's administrator must
  first grant `roles/compute.networkUser` to your project's Cloud Run service agent,
  `service-PROJECT_NUMBER@serverless-robot-prod.iam.gserviceaccount.com`.
- **Cost:** each pool is billed for one vCPU and 512 MB all the time, about $31 a month at the
  us-central1 list price.
- **A `gcloud` of your own** may stop at `No module named 'grpc'`. Homebrew's does; Cloud Shell's
  does not.

To remove it all:

```bash
(
PROJECT=<project-id> REGION=<region>
export CLOUDSDK_CORE_PROJECT="$PROJECT" CLOUDSDK_CORE_DISABLE_PROMPTS=1
gcloud run worker-pools delete ares-updater --region "$REGION"
gcloud run worker-pools delete ares-agent --region "$REGION"
gcloud storage rm --recursive "gs://$PROJECT-ares-agent"
gcloud secrets delete ares-agent-token
gcloud artifacts repositories delete ares-docker-hub --location "$REGION"
gcloud iam service-accounts delete "ares-updater@$PROJECT.iam.gserviceaccount.com"
gcloud iam service-accounts delete "ares-agent@$PROJECT.iam.gserviceaccount.com"
)
```

#### With Terraform

`deploy/cloudrun` is a module that creates all of the above, for Terraform 1.4 or later (or OpenTofu)
with version 7.4 or later of the `google` provider. First check the images, wherever you have Docker or
Podman. This prints the two digests to use:

```bash
curl -fsSLO https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.21.0/scripts/verify-images.sh
ARES_VERSION=3.21.0 bash verify-images.sh && cat .env
```

Then add this to your configuration and apply it:

```hcl
variable "ares_token" {
  type      = string
  sensitive = true
}

module "ares_agent" {
  source = "github.com/assailai/docker-agent-ares//deploy/cloudrun?ref=v3.21.0"

  project       = "<project-id>"
  region        = "<region>"
  network       = "<vpc-name>"
  subnet        = "<subnet-name>"
  token         = var.ares_token # your registration token: TF_VAR_ares_token=...
  agent_image   = "<ARES_AGENT_DIGEST>"
  updater_image = "<ARES_UPDATER_DIGEST>" # leave out to change images only through Terraform
}
```

- **Updates.** With `updater_image` set, the agent and the updater keep themselves on the current
  release, and Terraform leaves the images they moved to alone. Without it, update by changing
  `agent_image`. Changing either one replaces that worker pool; the agent keeps its identity.
- **Settings** from [Configuration](#configuration) go in `settings`, such as
  `settings = { ARES_NETWORKS = "10.20.0.0/16,10.30.0.0/16" }`.
- **Keep the token** where it is after the install. It works once, so it is spent, but another one there
  enrolls a new agent in place of this one.
- **The notes above** on what the agent finds, firewalls, Shared VPC and cost apply here too.
  `terraform destroy` removes everything it created.

### Reading the cluster's API (optional)

Ares already names a pod after the Service and namespace in its DNS record, such as
`checkout (payments)`, with nothing to install or grant. Letting the agent read the cluster's API
adds two things DNS cannot give:

- **A name for a pod no Service fronts.** Kubernetes publishes no DNS record for one, so without
  the API it is known only by its address. With it, the pod is named after the workload that owns
  it.
- **Whether a workload is reachable from outside the cluster**: the Service's type and any Ingress
  hostname that routes to it. Neither is in DNS.

Nothing in Ares needs this, and nothing else changes if you leave it off. It is here for an operator
who wants those two things and is comfortable with the grant below.

```bash
kubectl apply -f deploy/k8s/ares-agent-cluster-read.yaml
kubectl patch deploy ares-agent --patch-file deploy/k8s/ares-agent-cluster-read.patch.yaml
```

This grants `list`, and only `list`, on services, endpointslices, ingresses and pods across the
cluster, through a ServiceAccount of its own that is separate from the updater's. `list` is the one
verb the agent uses. No write verb, no secrets, no configmaps.

Be aware of what `list pods` includes, because Kubernetes has no field-level authorisation: a Pod
object carries its full spec, and that means container environment variables, which in many
clusters hold inlined credentials. The agent keeps only names, owners and addresses, but the grant
is the grant. Drop the `pods` rule if that is not acceptable; everything a Service fronts is still
named and its exposure still read, and what you lose is the pods no Service fronts. To revoke it,
delete those objects and unset `ARES_IDENTIFY_KUBERNETES`; the agent goes back to naming hosts from
DNS alone.

The reader token does not expire. To rotate it, delete the `ares-agent-reader` Secret, re-apply
`deploy/k8s/ares-agent-cluster-read.yaml`, and restart the agent pod.

The cluster is read once per scan, alongside the sweep, so a slow cluster API never holds up the
sweep. The read is bounded by `ARES_KUBE_BUDGET_SECONDS` (two minutes by default) across every kind
and page, and naming waits for whatever is left of it no longer than naming's own share of the
scan's time budget, so turning this on cannot make a scan overrun the time it was given. A kind that
is not read in full, because it ran out of time, was refused, or has more than 20,000 objects, is
skipped rather than used in part: half a Service's endpoints would leave its other pods looking
like no Service fronts them.

## Configuration

The agent is configured entirely through environment variables (all prefixed `ARES_`).

| Variable | Default | Description |
|----------|---------|-------------|
| `ARES_TOKEN` | *(required)* | One-time registration token from the dashboard. The agent exits with a clear message if it is missing. |
| `ARES_URL` | `https://ares.assailai.com` | Base URL of the Ares control plane. Override when self-hosting. |
| `ARES_NETWORKS` | *(auto-detected)* | Comma-separated CIDRs to scan, e.g. `10.0.0.0/24,192.168.1.0/24`. Overrides auto-detection and switches network discovery off entirely: an explicit list is a decision, so nothing widens it — including a scan task, which the agent refuses if its target is not inside this list. It is also a ceiling on the data-plane tunnel: the agent will not dial a *private* address outside this list even if ares pushes it, so the pin keeps the agent off other internal segments. Approved public hosts (an interactive-login endpoint such as Okta or Entra, a CDN) stay reachable, since the pin is about internal segments, not the public internet. You can also edit the networks in the dashboard after enrollment. |
| `ARES_SCAN_SCOPE` | `reachable` | How broadly to scan when `ARES_NETWORKS` is unset. See [Network discovery](#network-discovery). `reachable` (default), `supernet16`, `attached`, `rfc1918`, `host-all`. |
| `ARES_REACH_PROBE` | `true` | Whether `reachable` runs its active probe of private space, as opposed to reading the machine's routing and neighbour tables only. |
| `ARES_REACH_BUDGET_SECONDS` | `600` | Wall clock the probe may spend. When it runs out the agent advertises what it found and logs the truncation. |
| `ARES_REACH_REFRESH_SECONDS` | `21600` | How often to look again, so a network that appears after the install is picked up. `0` runs discovery once, at startup. Only applies while **Rescan automatically** is on in the dashboard; see [Automatic rescans](#automatic-rescans). |
| `ARES_AGENT_NAME` | *(host name)* | Friendly name shown in the dashboard. |
| `ARES_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, or `ERROR`. |
| `ARES_INSECURE` | `false` | Skip TLS verification, and allow a plaintext `http://` URL at all. Only for the local and staging hosts the agent names in `_INSECURE_OK_HOSTS`; it refuses to start against any other, whether the URL is `http` or `https`. |
| `ARES_CA_BUNDLE` | *(none)* | Extra CA roots to trust, as a PEM file or a directory of them. Rarely needed: the agent already trusts this host's CA store (see [TLS inspection](#tls-inspection-corporate-proxy)). Set it only for a root that is in neither the host store nor `/certs`. |
| `ARES_HOST_ALIASES` | *(none)* | Static `name=address` pins, comma or space separated, e.g. `sso.acme.internal=10.1.2.3`. Rarely needed: the agent already reads this host's `/etc/hosts` (see [Name resolution](#name-resolution)). Set it only for a pin that is not in there. |
| `ARES_DNS` | *(none)* | Extra resolvers for the container, comma separated. Read by the install command, not the agent. Only needed when this host's own resolver cannot answer an internal name. |

### Network discovery

An agent is deployed to find what is on a customer's internal networks, and until 3.9 it only ever
looked at the network its own interface sat on, widened to the enclosing /16. An agent on
172.23.104.x therefore scanned 172.23.0.0/16 and nothing else, so an estate with services on
10.20.x.x was invisible, with nothing on screen to say so. What an interface is attached to says
where the agent **is**; it says nothing about where the agent can **go**.

The default scope, `reachable`, answers the second question from three sources:

1. **The attached subnets**, widened to /16 exactly as `supernet16` did. Nothing that used to be
   scanned stops being scanned; the other two sources only ever add.
2. **The machine's routing and neighbour tables.** Every private destination the kernel holds a
   route for, plus the /24 of every address it has exchanged a frame with. Free, and it is exactly
   the corporate case: a static route pointing 10.20.0.0/16 at the router. Its blind spot is the
   ordinary bridge-networked container, which has its own network namespace and so sees only its
   own bridge and a default route. Not used on Google Cloud Run, whose table sends all of private
   space to the VPC whatever the VPC holds.
3. **An active probe of private space** (10/8, 172.16/12, 192.168/16 and RFC 6598 100.64/10),
   which is what covers that blind spot: it tests reachability rather than inferring it, so it
   works the same in a bridge-networked container, under host networking, and in Kubernetes. It
   samples every /24 thinly, then goes back over the /16s that showed any life and samples those
   densely, so a sparse VLAN inside a populated range is still found. Nothing but a TCP connect and
   an immediate close is sent, and a refused connection counts as a hit (a host that refuses is
   still a host).

**Discovery never delays enrollment.** The agent registers on its attached subnets and comes online
in seconds, then discovery runs in the background and reports what it finds on the next heartbeat;
Ares widens the scan scope and starts a scan of anything new. It repeats on
`ARES_REACH_REFRESH_SECONDS`, because an agent registers exactly once and a self-updating one never
registers again, so a VLAN added six months later would otherwise never be seen. The dashboard can
turn that repetition off per agent; see [Automatic rescans](#automatic-rescans).

The dashboard shows the difference: an agent's panel lists the networks in its scope, and separately
anything it reported it can reach that is not in scope yet.

| Scope | What it scans |
|-------|---------------|
| `reachable` *(default)* | The attached subnets widened to /16, plus every private network the agent can demonstrably reach. |
| `supernet16` | Each attached subnet widened to its enclosing /16. The pre-3.9 default. |
| `attached` | The interface prefixes exactly as configured, unwidened. |
| `rfc1918` | All private ranges, blindly, each capped at `ARES_SCAN_MAX_HOSTS` and logged. Slow and coarse; `reachable` supersedes it. |
| `host-all` | `supernet16` plus the docker bridge subnets and the host loopback. For a container run with host networking. |

Set `ARES_REACH_PROBE=false` to keep the routing-table half and skip the packets, or set
`ARES_NETWORKS` to skip discovery altogether.

#### Automatic rescans

Each agent has a **Rescan automatically** setting in the dashboard, chosen when it is deployed and
changeable from its panel afterwards. It is on by default, which is the behaviour described above.
Turn it off when the estate should not see a probe of its private space every
`ARES_REACH_REFRESH_SECONDS`:

- The agent probes nothing, **not even at install**. It reports the networks it is attached to and
  has routes for, which it reads from the kernel without sending a packet. A new agent waits for its
  first answered heartbeat before it looks at all, so the setting is known before any probe.
- Networks an earlier probe found are kept. They are stored with the agent's identity in `/data`,
  so a restart or an update keeps reporting them and dialling them through the tunnel.
- Ares starts no scan on its own, the one at install included. **Rescan** in the dashboard scans
  everything in the agent's scope whenever you press it.
- Turning the setting on is followed within one heartbeat: an agent that has never probed, or whose
  last probe is older than `ARES_REACH_REFRESH_SECONDS`, looks straight away.

The agent reads the setting on every heartbeat, and keeps the last value it was told if the control
plane does not send one. Agents from 3.11 to 3.17 follow it after one probe at install. Agents older
than 3.11 do not know the setting and go on probing on their own cadence; Ares says so next to the setting. For one of those, `ARES_REACH_REFRESH_SECONDS=0` on
the container limits it to one probe each time it starts.

### Hosts added by hand

Discovery is thorough, but an operator knows the estate better than any scan. A campaign agent's
panel in the dashboard takes an address or an internal hostname, with an optional name and a note.
An entry added there is marked **Manual** and, unlike anything a scan finds, is never removed by a
later rescan: every scan from then on includes it, and the agent is authorized to dial it through
the tunnel even when it falls outside the networks the agent detected for itself. Adding an IP
address also queues a scan of it immediately, so its services fill in without waiting for the next
full rescan.

### Host identification

After the port sweep, the agent asks each live host what it is called, so the dashboard can show
`esxi-01.corp.local` (VMware ESXi host) instead of `10.1.0.5:443`. It reads the name from this
host's resolver, this host's `/etc/hosts`, the TLS certificate the device serves, its web page
title and `Server` header, and its NetBIOS name, and sends those observations to Ares, which
decides the name and the device type.

Unlike the port sweep, this sends application-layer bytes to your devices, so every source can be
turned off independently. The HTTP probe is a single unauthenticated `GET /` that never follows a
redirect and never sends a credential, so it cannot trip an account lockout.

| Variable | Default | Description |
|----------|---------|-------------|
| `ARES_IDENTIFY` | `true` | Master switch for host identification. `false` turns off everything below and restores the previous behaviour exactly. |
| `ARES_IDENTIFY_REVERSE_DNS` | `true` | Ask this host's resolver for a PTR record per discovered host. |
| `ARES_IDENTIFY_TLS` | `true` | Read the certificate served on TLS ports. Handshake only; nothing is sent afterwards. |
| `ARES_IDENTIFY_HTTP` | `true` | One unauthenticated `GET /` on web ports, for the page title and `Server` header. |
| `ARES_IDENTIFY_NETBIOS` | `true` | A NetBIOS node-status query (UDP 137), which names Windows machines that have no PTR record. |
| `ARES_IDENTIFY_DNS_TIMEOUT` | `2.0` | Seconds to wait for a PTR answer. |
| `ARES_IDENTIFY_TLS_TIMEOUT` | `3.0` | Seconds to wait for a TLS handshake. |
| `ARES_IDENTIFY_HTTP_TIMEOUT` | `3.0` | Seconds to wait for an HTTP response. |
| `ARES_IDENTIFY_NETBIOS_TIMEOUT` | `1.0` | Seconds to wait for a NetBIOS reply. |
| `ARES_IDENTIFY_KUBERNETES` | `false` | Read a Kubernetes cluster's API for the real Service and workload names behind pod addresses. Needs cluster read credentials, so it is off until you apply `deploy/k8s/ares-agent-cluster-read.yaml` and turn it on. |
| `ARES_KUBE_CLUSTER_NAME` | _(empty)_ | What to call the cluster being read. Shown beside the names it produces, which is what tells two clusters apart when one agent watches both. |
| `ARES_KUBE_API_URL` | _(empty)_ | API server for the cluster to read. Set this even in-cluster: the standard install keeps the ServiceAccount token out of the scanning container on purpose, so there is nothing to fall back on. The patch file sets it to `https://kubernetes.default.svc`. |
| `ARES_KUBE_TOKEN_FILE` | _(empty)_ | Bearer token file for `ARES_KUBE_API_URL`. Required when that is set. |
| `ARES_KUBE_CA_FILE` | _(empty)_ | CA bundle verifying `ARES_KUBE_API_URL`. Set this unless the endpoint has a publicly issued certificate. |
| `ARES_KUBE_TIMEOUT` | `15.0` | Seconds one request to the cluster API may take. |
| `ARES_KUBE_BUDGET_SECONDS` | `120` | Total seconds the cluster read may take, every kind and page included (at most `600`). It runs alongside the sweep, and naming waits for what is left of it no longer than naming's share of the scan's time budget. |

Identification runs once per *live* host (never per open port), under its own concurrency limit,
and inside a fixed share of the scan's overall time budget. If that share runs out, the remaining
hosts are reported with their ports and without a name; the port results are never affected.

### Network Assessment

A Network Assessment is an internal network pentest launched in Ares, with every packet leaving
from this agent. Before it starts, Ares sends the agent one **survey** task, which runs within the
time budget the run sets (30 minutes for a balanced run, 60 for a thorough one) and reports raw
results in up to five parts:

1. **A TCP connect sweep** of the ranges you assessed. For every address that answered, the agent
   reports the ports that accepted a connection, the ports that refused one, and a count of the
   ports that stayed silent. An address that answered nothing is not reported.
2. **Domain controllers**, when you gave the run a domain: the `_ldap._tcp.dc._msdcs.<domain>` and
   `_kerberos._tcp.<domain>` SRV records and their addresses, asked of this host's own resolver.
   Nothing is sent to the controllers themselves.
3. **Names** for the hosts that answered: a PTR lookup on this host's resolver, and a NetBIOS
   node-status query to hosts with port 137, 139 or 445 open. Both follow the `ARES_IDENTIFY_*`
   switches in [Host identification](#host-identification).
4. **Must-not-reach tests**: for each range and port you said this segment must NOT reach, one
   connection attempt per address and port, never retried. With no hosts named, the agent tries
   an even spread of addresses across the range; with hosts named, it tries those plus three
   addresses you did not name, so a firewall that answers for every address shows up as one.
5. **UDP service checks**, when the run asks for them: one short exchange per check with every
   host that answered the sweep, hosts with an open port first. They run last, and the final
   tenth of the time budget is held back for them.

   | Check | Port | What the agent sends | What it reports |
   |---|---|---|---|
   | NTP | 123 | An NTP control query (mode 6 READVAR) and a monitor list request (mode 7 MON_GETLIST, the query behind NTP amplification) | The server's version and system, and how many monitor list entries it returned |
   | IPMI | 623 | An IPMI 1.5 Get Channel Authentication Capabilities request over RMCP. It never opens a session, so no user name or password is sent | IPMI 2.0 or 1.5 only, whether anonymous login and null user names are on, and the authentication types offered |
   | SSDP | 1900 | One M-SEARCH sent straight to the host, never to the multicast group | The `SERVER` header of the reply |
   | SNMP | 161 | One SNMPv2c GET of `sysDescr.0` with the community `public` | The system description |

   SNMP tries a default credential, so the agent runs it only when the run is marked intrusive and
   refuses the request otherwise. Each check reports `open` (the host answered), `closed` (the
   host said the port is unreachable) or `no_response`. A UPnP device often answers SSDP from a
   different port, so SSDP listens for a reply from any port of that host and is never reported
   `closed`.

**The agent reports what each socket said, and nothing more. Whether a must-not-reach pair was
reached, blocked or could not be told is decided by Ares, not by the agent**, so the rules can
improve without an agent release and the report always agrees with the run.

Which ranges it will and will not touch:

- **Assessed ranges** follow the same rule as every scan task: inside `ARES_NETWORKS` when that is
  set, otherwise inside the networks the agent detected for itself. A range outside it is not
  swept; the survey says why for that range and carries on with the rest.
- **Must-not-reach ranges** usually lie outside this agent's own segment, since that is what they
  test, so the detected networks do not bound them. They must be private IPv4 space instead
  (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `100.64.0.0/10`), and inside `ARES_NETWORKS`
  when that is set. Anything else is not tested, and the survey says why.
- **Never touched**: public addresses, IPv6 ranges (refused with a reason, the survey is IPv4
  only), the addresses you excluded when you launched the run, and the addresses the agent never
  dials anywhere (loopback, link-local, cloud metadata such as `100.100.100.200`, multicast,
  broadcast).

While the assessment runs, Ares names its ranges on the heartbeat so the tunnel can reach IP
addresses inside them, held to the same rule as the must-not-reach ranges. The list is replaced on
every heartbeat and closes when the run ends; it never widens what a hostname may resolve to. When
the tunnel cannot open a connection it now tells Ares why (refused, timed out, no route, refused by
this agent's own rules, or a failed lookup), so a scan through it can tell a closed port from a
filtered one.

**Probes during the run.** While an assessment runs, Ares can ask the agent for a small, targeted
**probe**: up to 16 hosts, up to 32 TCP ports and any of the UDP checks above, finished within at
most 120 seconds. Each probe carries the assessed ranges and must-not-reach rules it may act
within, and the agent sorts every host by them:

- **A host inside an assessed range** (held to the assessed-range rule above) gets every TCP port
  and UDP check the probe asks for.
- **A host inside a must-not-reach range** (held to the must-not-reach rule above) gets one TCP
  connection attempt on each port that rule names, and no UDP checks.
- **Any other host is not touched**, nor is any address the agent never dials.

The agent reports what each TCP attempt said and how long it took, what each UDP check got back,
and every host, port or check it did not try, with the reason (including anything the time budget
did not reach).

Probes run in a lane of their own, one at a time, so a probe is answered while a survey or a scan
is still running. While other work runs, the agent asks Ares for probes alone, and only when Ares
says on the heartbeat that it can hand them out; against a control plane that does not say so, the
agent polls exactly as before. Pausing the agent hands a probe back like any other task.

The survey and probes send TCP connects, DNS queries to this host's resolver, NetBIOS node-status
queries and the UDP checks above, and nothing else: no client name, no user agent, nothing that
identifies the product, and a fresh random id in every request whose protocol allows one. If the
time budget runs out, the survey reports what it finished and says it was cut short.

Agents older than 3.20.0 cannot run a survey, and Ares will not launch a Network Assessment on
one. From 3.20.0 an agent also refuses any task type it does not recognise, rather than treating
it as a scan. UDP checks and probes need 3.21.0: an older agent runs the survey without the UDP
checks, and Ares answers a probe for one with "update the agent".

### Volume

| Path | Description |
|------|-------------|
| `/data` | Persistent state. Holds `agent-state.json` (the agent id and its auth token) so the agent keeps its identity across restarts. |
| `/host-ca` | *(optional, read-only)* This host's CA directory, mounted by the install command. Lets the agent trust whatever the host trusts **for TLS server authentication**. See [TLS inspection](#tls-inspection-corporate-proxy). |
| `/certs` | *(optional, read-only)* Drop-in for extra CA roots the host store does not have, e.g. a Kubernetes ConfigMap. Every `.crt`, `.pem`, or `.cer` inside is trusted, except bundles the host extracted for a non-TLS purpose (`email-ca-bundle.*`, `objsign-ca-bundle.*`). On WSL behind a TLS-inspecting proxy, the installer mounts the `ares-agent-ca` volume here; see [TLS inspection](#tls-inspection-corporate-proxy). |

## Network requirements

The agent only makes **outbound** connections, all to your Ares URL:

| Direction | Port | Protocol | Purpose |
|-----------|------|----------|---------|
| Outbound | 443 | HTTPS | Registration, heartbeat, task polling, result reporting |
| Outbound | 443 | WebSocket (WSS) | Data-plane tunnel, opened only while a hunt is running |

**No inbound firewall rules are required.** Locally, the agent connects to the internal hosts on
whatever ports your hunt targets (commonly 80, 443, 8080, 8443).

### TLS inspection (corporate proxy)

**This works out of the box; there is nothing to configure.** If your network terminates and
re-signs outbound TLS, the install command mounts this host's CA directory into the agent
read-only at `/host-ca`, and the agent trusts those roots alongside the public ones. Your
inspection root is already trusted on the host (it has to be, or nothing on the machine could
browse), so that is all it takes.

Confirm it from the logs. The agent reports its trust before it connects to anything, then
rehearses both planes at startup so you find out at enrollment rather than mid-assessment:

```
INFO ares.agent TLS trust: image store, certifi, /host-ca (1 file)
INFO ares.agent Preflight: control plane OK (https://ares.assailai.com)
INFO ares.agent Preflight: data-plane tunnel OK (wss://ares.assailai.com/api/v1/agent/tunnel)
```

Both lines matter. Hunts that reach into your network run over the tunnel, and a proxy that
allows our HTTPS while refusing WebSocket upgrades leaves an agent that looks perfectly healthy
until the first assessment. If the second line reads `FAILED`, it names the likely cause; a
blocked upgrade usually means the proxy needs WebSocket allowed explicitly for this host. The
agent stays up either way.

If it says only `image store, certifi`, the mount did not happen. Add it by hand:

```bash
# Debian, Ubuntu, Alpine, SUSE. On RHEL / Fedora / Amazon Linux use
# /etc/pki/ca-trust/extracted/pem instead.
-v /etc/ssl/certs:/host-ca:ro
```

That RHEL directory holds one bundle per purpose: `tls-ca-bundle.pem` beside `email-ca-bundle.pem`
and `objsign-ca-bundle.pem`. The agent loads only the TLS one, so a root the host trusts just for
S/MIME or code signing can never issue a certificate the agent accepts for the control plane. You
will see the other two named on the trust line:

```
INFO ares.agent TLS trust: image store, certifi, /host-ca (1 file); skipped as not TLS server-auth: /host-ca/email-ca-bundle.pem, /host-ca/objsign-ca-bundle.pem
```

That is normal, not an error: it is why a three-file mount reports one file. An inspection root
installed the ordinary way (`update-ca-trust`) is written into all three bundles, so it is in the
TLS one and still trusted. To trust a root the host deliberately keeps out of TLS, point
`ARES_CA_BUNDLE` at that **file**: a named file is taken as given, while a named directory is
looked through and filtered like any other mount.

Both halves of the agent are covered: the control plane and the `wss://` data-plane tunnel that
live missions run over. `bash scripts/e2e_tls_inspection.sh` proves it against a real mitmproxy,
driving a stream through the inspected tunnel to an internal host and asserting it comes back
byte for byte.

**On Windows (WSL), the installer reads the roots Windows trusts.** Docker Desktop runs the
containers in its own VM, so there is no host directory to hand over, and the containers trust
only the public roots while Windows trusts your inspection root. From 3.17.1, when the signature
check fails on a certificate signed by an unknown authority, the installer reads the roots Windows
trusts for TLS server authentication (one line of PowerShell, through WSL), stores them in the
`ares-agent-ca` volume, and checks again. The agent and the updater then mount that volume at
`/certs`, so they reach Ares and verify later updates through the same proxy. Nothing changes on
a host where the first check passes, and nothing needs configuring. The agent's trust line reads
`/certs (1 file)`.

It takes Windows' own verdict on each root, not the fact that the root is in the store. Every
certificate in `LocalMachine\Root` and `CurrentUser\Root` is handed back to Windows to build a
chain for TLS server authentication, and only the ones Windows itself accepts are exported.
Anything in `LocalMachine\Disallowed` or `CurrentUser\Disallowed`, or marked for purposes that
do not include server authentication, is left behind, so putting a certificate in the Root store
is not on its own enough to make the agent trust it.

**How a revoked root stops being trusted.** The volume is a copy of the Windows stores taken at
install time, and nothing re-reads it on its own. Re-running the install command is what
propagates a change:

```bash
curl -fsSL https://ares.assailai.com/install.sh | bash -s -- --token ares_agt_...
```

Every install re-reads the stores and rewrites the volume before it verifies anything, whether or
not the previous install needed extra roots. So distrusting a root in Windows, then re-running
the installer, is a bounded, repeatable way to take it away from the agent and the updater. If
Windows reports nothing at all for TLS server authentication, the installer empties the stored
copy rather than keeping the old one, and says so. The containers only pick the change up when
they are recreated, which the install command does; `docker restart ares-agent ares-updater` is
enough when the file changed but the mount did not. Until you do one of those, both containers
are still verifying against the copy they started with.

Two cases need more than the host store:

- **Kubernetes**, where there is no host directory to mount. Put the root in a ConfigMap and
  mount it at `/certs` (see `deploy/k8s/ares-agent.yaml`).
- **A root that was never installed on the host.** Mount the directory holding it at `/certs`, or
  point `ARES_CA_BUNDLE` at the file.

Mount the same thing into `ares-updater`. It runs `cosign` to verify image signatures through the
same proxy and fails closed, so without the CAs the agent stays online but silently stops
auto-updating.

**When your inspection root rotates**, restart the agent so it picks the new one up:

```bash
docker restart ares-agent ares-updater
```

The agent reads the CA store once, at startup. The mount is of the *directory*, so the container
already sees the rotated file, but the running process is still verifying against what it read
when it started and will fail until it is restarted. No need to recreate the container or re-run
the install command: the mount and the token are unchanged, only the process needs to re-read.

**On an agent older than 3.4.0**, which verified against a bundle inside the Python package and
ignored the OS trust store entirely, the equivalent is two flags:

```bash
-v /etc/ssl/certs:/host-ca:ro -e SSL_CERT_FILE=/host-ca/ca-certificates.crt
```

## Name resolution

A hunt that reaches an internal host resolves that host's name **on this machine**, deliberately:
an internal name often only exists on your DNS, and split-horizon DNS would give Ares the wrong
answer. So the agent is only as good as this host's resolver.

**The agent reads this host's `/etc/hosts`.** The install command mounts it read-only at
`/host-hosts`, and the agent prefers a pin found there over DNS. This is worth stating plainly
because the obvious thing does *not* work on its own: a container gets Docker's own `/etc/hosts`
even under `--network host` (host networking shares the network namespace, not the mount
namespace), so before 3.5.0, editing `/etc/hosts` on the machine had no effect on the agent at
all. The file is re-read when it changes, so adding a pin later needs no restart:

```bash
echo "10.1.2.3  sso.acme.internal" | sudo tee -a /etc/hosts
```

For a pin you do not want in the host file, `ARES_HOST_ALIASES=sso.acme.internal=10.1.2.3` does
the same thing. Either way a pin only supplies the *address* DNS would have; the destination is
still checked against this agent's registered networks and what Ares approved, so pinning a name
can never widen what the agent will reach. A pinned address is also held to the addresses the
agent never dials (see [How it works](#how-it-works)), so a name pinned to loopback is refused,
including the `127.0.1.1` line many distributions add for the machine's own name.

**A slow resolver is not a broken one.** glibc walks the nameservers in `/etc/resolv.conf` in
order at roughly five seconds each, so a name the first server will not answer only resolves once
it falls through to the second. The agent allows 15s for a lookup for exactly this reason. If you
see `did not resolve on this agent within 15s`, the resolver genuinely never answered: pin the
name, or point the container at a resolver that can answer it with `ARES_DNS`.

**One limit worth knowing.** All of the above covers *transparent* inspection, where the proxy is
in the network path and the agent dials Ares directly. An **explicit** proxy (one you point at
with `HTTPS_PROXY`) is not supported end to end: httpx honours the variable for the control
plane, but the tunnel's `websockets` client does not, so hunts would fail while the agent looked
online. If your network requires an explicit proxy rather than inspecting in-path, tell us before
you deploy.

## Security

- **Non-root, no privileges** - the container runs as an unprivileged user (uid 10001). It needs
  no `NET_ADMIN`, no `/dev/net/tun`, and no host `sysctl` changes.
- **Outbound-only** - the agent initiates every connection. Nothing listens for inbound traffic.
- **Scoped reach-in** - the data-plane tunnel only proxies to the networks you approved for the
  agent, or to the hostname of a target you explicitly approved and launched in Ares, enforced on
  the agent side. It exists only while a hunt is running. Names are resolved here, never in the
  cloud, and every refusal is logged with its reason. A broader, pattern-based approval (a login
  domain, or the wildcard used while an interactive sign-in is parked) reaches public addresses
  only, so it can never become a route into private, loopback or link-local space. Whatever
  approved a destination, the agent never dials loopback, link-local, cloud metadata,
  unspecified, multicast or broadcast addresses, and it checks the address a name resolves to at
  the moment it dials, so a changed DNS answer cannot redirect an approved name there.
- **Scan scope is enforced twice** - a scan task names the network to scan, and the agent checks
  that network against its own scope before it starts. With `ARES_NETWORKS` set explicitly, that
  list is a ceiling the agent will not scan outside of, even if it is asked to.
- **Minimal image** - multi-stage Alpine build with runtime dependencies only; no secrets baked
  into the image.
- **Token at rest** - the agent's auth token lives in the `/data` volume (mode 0700), supplied at
  runtime and never in the image.

## Upgrading

Pin the agent to a specific version (the current release is shown in the Ares dashboard under
Settings -> Agents) rather than a moving tag, so deploys are reproducible. The `/data` volume
holds the agent's identity, so an upgrade is a pull and re-create on the new tag:

```bash
ARES_VERSION=<new-version> bash scripts/verify-images.sh   # verify the release you are moving to
. ./.env
docker rm -f ares-agent
# re-run the docker run command from Getting started with "$ARES_AGENT_DIGEST" (the volume is reused)
```

Verify before you remove the running agent, not after: if the new release cannot be verified you
still have the old one. The upgrade starts the digest cosign checked, for the same reason the
install does, so a repointed release tag cannot turn an upgrade into a substitution.

Or with Compose: re-run `ARES_VERSION=<new-version> bash scripts/verify-images.sh` to verify that
release and rewrite `.env`, then `docker compose pull && docker compose up -d`.

### Re-installing over an existing agent

Reusing the volume keeps the identity, which is what makes an upgrade an upgrade rather than a
second agent. The agent decides from the `ARES_TOKEN` it is handed:

- **The same token it enrolled with** (an upgrade, or the auto-update companion recreating the
  container) - it keeps its identity and makes no registration call at all.
- **A registration token for a different agent** - it enrols under that one and logs
  `Re-enrolled as a new agent <id>`. The previous identity stops heartbeating and goes offline
  in the dashboard.
- **A token that is already spent** - it cannot become a new agent, so it keeps the identity it
  has and says so (`Keeping the existing agent identity`) rather than quietly carrying on as the
  wrong agent. Generate a fresh token, or discard the identity with `ARES_RESET=1`.

### Auto-update (the companion updater)

The deployment bundles a small `ares-updater` companion that keeps the agent, and itself, on the
version you mark current in the dashboard. The **agent stays unprivileged**; only the updater holds
the platform access, verifies the target image's signature, and applies it:

- **Docker Compose** (`docker-compose.yml`): the `ares-updater` service holds the Docker socket
  and recreates the agent container on the new version, verify-then-swap (the replacement is
  confirmed up before the old container is removed, so a bad version never takes the agent down).
- **Kubernetes** (`deploy/k8s/ares-agent.yaml`): the updater runs as a sidecar with a
  ServiceAccount scoped to patch only the agent Deployment, triggering a native rolling update.
- **Google Cloud Run** ([Option E](#option-e-google-cloud-run)): the updater is a worker pool of its
  own, allowed to update only the agent's pool and its own. Cloud Run calls a pool ready even when
  its container keeps crashing, so the updater waits until the new agent has reached Ares, and puts
  the previous image back if it has not within seven minutes. The agent is offline for that long.
- **Podman** (RHEL, Fedora): there is no `/var/run/docker.sock`. The updater talks to Podman's own
  API socket instead, which `scripts/bootstrap.sh` enables for you (`podman.socket`, system-wide
  as root or per-user when rootless). Running by hand or with Compose, enable it yourself and mount
  `/run/podman/podman.sock` (rootful) or `$XDG_RUNTIME_DIR/podman/podman.sock` (rootless) in place
  of the Docker socket. Without it the updater cannot start, and the agent stays on the version it
  was installed at. Rootful Podman also needs `podman-restart.service` enabled for the agent to
  come back after a reboot, which the installer does as well.
- **Image names are fully qualified** (`docker.io/assailai/...`). RHEL's Podman enforces short-name
  resolution: a bare `assailai/ares-agent` stops at an interactive "which registry?" prompt, and
  with no terminal to answer it (Ansible, cloud-init, a command over ssh) the install fails.
  Pulling from an internal registry instead? Set `ARES_IMAGE` and `ARES_UPDATER_IMAGE` to its full
  references; a `docker load`ed offline bundle needs nothing, since it is tagged `docker.io/...`.

Notes:

- The agent moves to the exact version the dashboard marks current (a pinned tag), so rollouts
  are deterministic and promotable across environments.
- **Updates only go forward.** The version handoff is the untrusted half of the chain: it comes
  from the control plane, and the agent container is what writes it. A signature proves the
  artifact, not that the version is the current one, so without this an old but genuinely signed
  release would reintroduce every vulnerability fixed since. The updater refuses a target below its
  rollback floor, which is the higher of its own baked release and the release the agent is recorded
  as being on, so turning self-update off no longer freezes the floor while the agent moves past it.
  It also refuses a target that is no release at all (`latest`, a `sha-...` build, a
  branch tag; CI signs those too). For a deliberate rollback, set
  `ARES_UPDATE_ALLOW_DOWNGRADE=true` on the updater, or reinstall at the version you want
  (`ARES_VERSION=3.14.3 bash scripts/bootstrap.sh`). It never lets the updater move *itself* back:
  one taken below 3.14.0 could never update itself again.
- Verification is **fail-closed** (`ARES_UPDATE_REQUIRE_SIGNATURE=true`): the updater refuses an
  image it cannot cosign-verify. Set it `false` only for local/dev, before image signing is wired.
  To reproduce the updater's check by hand (cosign ships inside the updater image, so you do not
  need it installed locally):

  ```bash
  docker run --rm --entrypoint cosign docker.io/assailai/ares-updater:3.15.1 \
    verify docker.io/assailai/ares-agent:3.15.1 \
    --certificate-identity-regexp '^https://github\.com/assailai/docker-agent-ares/\.github/workflows/docker-build\.yml@refs/heads/main$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  The identity names `refs/heads/main` and nothing else. `main` is the protected branch, so a
  release signed under it was reviewed. Tag refs are not — anyone with push access can create one,
  and no ruleset can prevent that without also stopping the release workflow — so from 3.15.0 they
  are no longer trusted and no workflow builds release images from a tag push.

  If this fails while the image is genuinely published, the expected signer identity has drifted from
  what CI signs with — the updater logs both sides of the comparison on failure.
- **The updater updates itself too, after the agent** (from 3.14.0). Once the agent is on the
  release you marked current, the updater moves to the same release, verified against the same
  signer. On Kubernetes one patch sets both images when both are behind, so the pod rolls once.
  On Docker and Podman the updater cannot replace its own container directly. It starts a
  successor (`ares-updater-next`) with its own settings and socket, and once that stays up, steps
  aside (`ares-updater-old`), hands the successor its name, and removes itself. If the successor
  never comes up, the updater removes it, keeps running, and tries again 30 minutes later.
  - **Installs older than 3.14.0 need one reinstall** to get an updater that can do this: re-run
    `scripts/bootstrap.sh`, `docker compose pull && docker compose up -d`, or re-apply the k8s
    manifest. After that it is automatic.
  - It never moves itself backwards: marking an older release current moves the agent back and
    leaves the updater on its own release, so it can never be taken below one that updates itself.
  - To keep the updater where it is (GitOps, change control), set `ARES_UPDATE_SELF_UPDATE=false`;
    the agent still updates.
  - It moves only a container it can prove is its own: the one named `ares-updater` (or
    `ARES_UPDATE_SELF_CONTAINER_NAME`) whose id matches its hostname, which the engine sets to the
    container id. Under another name (a Compose project without `container_name`), with an operator-
    set hostname, or with host networking, it cannot, so it updates only the agent and says so in
    its log once.
- Only the updater touches the runtime (the Docker socket, or the scoped k8s RBAC); the agent has
  neither. To disable auto-update, remove the updater service/sidecar and update the image
  yourself (`docker compose pull && docker compose up -d`, or your GitOps pipeline).

## Troubleshooting

Start with the logs: `docker logs ares-agent`. The agent narrates each step.

| Symptom in the logs | Cause and fix |
|---------------------|---------------|
| `ARES_TOKEN is required` | No token was passed. Add `-e ARES_TOKEN=...`. |
| `Registration token rejected` | The token expired or was already used. Generate a fresh one in Settings -> Agents. |
| `Cannot reach Ares at ...` | The host can't reach your Ares URL on 443. Check egress / proxy rules. The agent keeps retrying. |
| `CERTIFICATE_VERIFY_FAILED ... self-signed certificate in certificate chain` | Your network is inspecting TLS and the agent does not trust the root doing it. See [TLS inspection](#tls-inspection-corporate-proxy). Check the `TLS trust:` line at startup to see what the agent did load. Installing the root *inside* the container with `update-ca-certificates` is not enough on agents older than 3.4.0, and does not survive an update on any version. |
| `Preflight: data-plane tunnel FAILED` | The agent can reach Ares but not open the tunnel that hunts run over, so it is online but cannot assess your internal network. The message names the likely cause. An HTTP status where a `101` belongs means something refused the upgrade rather than blocking the connection: allow WebSocket upgrades to your Ares host. The agent keeps running and retries when a hunt starts. |
| `No internal LAN auto-detected` | Auto-detection found nothing scannable. Set `ARES_NETWORKS=10.0.0.0/24,...` or edit the networks in the dashboard. |
| `Reachability probe budget of Ns is spent` | The probe ran out of wall clock and advertised what it had found so far. Raise `ARES_REACH_BUDGET_SECONDS`, or set `ARES_NETWORKS` to skip discovery. |
| `Heartbeat unauthorized` | The stored agent credentials were rejected (a decommissioned agent, or stale credentials from a kept `/data` volume). After a few consecutive rejections the agent tries to re-enroll with `ARES_TOKEN`: if the token is still unused it adopts a fresh identity and recovers; if the token is spent it keeps the current credentials and retries (it does not exit or wipe anything), so a decommissioned agent idles quietly. To give such an agent a new identity, redeploy with a fresh token. |
| `Keeping the existing agent identity` | You re-installed on a host that is already enrolled, with a registration token that is already spent, so this host stayed the agent it already was. Nothing was lost: it keeps serving under the identity it has. Generate a fresh token in Settings -> Agents, or re-run the installer with `ARES_RESET=1` to discard the stored identity first. See [Re-installing over an existing agent](#re-installing-over-an-existing-agent). |
| `Ares knows this agent as "..." which differs from ARES_AGENT_NAME` | Harmless when the name came from the deploy wizard (which overrides `ARES_AGENT_NAME` at enrollment) or was changed in the dashboard. If you meant to install a *new* agent on this host, it means the container is serving on an earlier enrollment - re-run the installer with a fresh token, or with `ARES_RESET=1`. |

**Health check.** The container is healthy once it has registered, which is when
`/data/agent-state.json` exists:

```bash
docker exec ares-agent test -f /data/agent-state.json && echo "registered"
```

**Complete reset** (you'll need a new registration token). The updater has to go too: it mounts
the same volume, and the engine will not remove a volume any container still references.

```bash
docker rm -f ares-agent ares-updater
docker volume rm ares-agent-data
```

Or let the installer do it, which is the same thing plus a clean re-enrollment:

```bash
ARES_RESET=1 ARES_TOKEN=<fresh-token> bash <(curl -fsSL https://raw.githubusercontent.com/assailai/docker-agent-ares/v3.15.1/scripts/bootstrap.sh)
```

### When the installer cannot verify an image

`bootstrap.sh` and `verify-images.sh` start nothing they could not verify. Since 3.17.1 the report
names the step that failed and quotes the engine's or cosign's own error, then says what it most
likely means and prints the exact `cosign verify` command that ran (the verified digest and the
`-a` annotations included), so you can re-run it by hand. Earlier releases discarded cosign's
output and printed three possible causes.

| The report says | Cause and fix |
|-----------------|---------------|
| `Could not pull cosign (...)` | The host cannot fetch cosign from ghcr.io. Allow it, or mirror `ghcr.io/sigstore/cosign/cosign` internally and point `ARES_COSIGN_IMAGE` at the mirror by digest. |
| `cosign: ... x509: certificate signed by unknown authority` | A proxy is inspecting TLS and cosign does not trust its root. The installer hands cosign the CAs a Linux host trusts, and on WSL the ones Windows trusts (it says so and checks again), so seeing this on WSL means Windows could not be read or does not trust that root either. Exempt the registry, `tuf-repo-cdn.sigstore.dev`, `rekor.sigstore.dev` and the Ares server from inspection, or install from a Linux host that trusts the root. From Git Bash on Windows, running the installer from WSL instead is enough when Windows trusts the root. |
| `cosign: ... dial tcp`, `no such host`, `i/o timeout`, `network is unreachable` | No route out to something cosign needs. Allow outbound HTTPS to the registry (`registry-1.docker.io` for Docker Hub), `tuf-repo-cdn.sigstore.dev` and `rekor.sigstore.dev`. If the host reaches the internet only through a proxy, containers need it too (Docker: `proxies` in `~/.docker/config.json`). |
| `cosign: ... certificate has expired or is not yet valid` | Usually the host's clock. Correct it and re-run; on WSL, `wsl --shutdown` from Windows resyncs it. |
| `cosign: ... TOOMANYREQUESTS` | Docker Hub is rate-limiting this network's anonymous requests. Wait, then re-run. |
| `cosign: ... no matching signatures` or `no signatures found` | cosign reached everything and the image does not carry the Ares publisher's signature for this release. Do not run it; report it to security@assailai.com. |

## Versioning

We use [Semantic Versioning](https://semver.org/). For available versions, see the
[tags on Docker Hub](https://hub.docker.com/r/assailai/ares-agent/tags).

### Cutting a release

Dependencies first, if you changed any: `requirements.txt` and `requirements-updater.txt` hold
the direct pins, and the `*-lock.txt` beside each is generated from it. Regenerate with the
command in the lock's own header, or the build fails on a hash it was not given.

`agent/__version__.py` is the trigger. Bump it, move the pins that name the old version
(`scripts/bootstrap.sh`, `scripts/verify-images.sh`, `docker-compose.yml`,
`deploy/k8s/ares-agent.yaml`, and Option E of this README), and merge to `main`. `auto-tag.yml` then creates the `v<version>`
tag and the GitHub release, and builds, pushes and cosign-signs both images
(`assailai/ares-agent` and `assailai/ares-updater`) as `<version>`, `<major>.<minor>` and
`<major>`. The tests fail if any of those pins disagrees with `agent/__version__.py`, which is what catches a half-moved release before it ships.

Worth knowing:

- **Don't push the `v<version>` tag by hand.** Nothing stops you — the ruleset on `v*` refuses
  updates and deletions, not creation — but `auto-tag.yml` now judges the commit such a tag names,
  and the consequences of getting it wrong are not symmetric. On a tag outside `main`'s history,
  or on a commit that did not cut that version, the run fails; and since the ruleset refuses
  deletion, clearing that tag needs someone with ruleset admin to lift the rule, delete it and put
  the rule back. Releases of that version stay blocked until they do.
- **A release tagged but never published can be repaired by re-running `auto-tag.yml`, but only
  until `main` moves on.** The build it skips when the tag already exists is the thing that used
  to leave you a tag and a release with no images; it now runs when the tag names the commit being
  released. That test is against `main`'s current HEAD, so one unrelated merge after a release that
  died post-tag and the repair is gone — publish those images by hand. Widening it would let an
  ordinary re-run republish a release that already has images, under a semver tag whose whole
  promise is one set of bytes, which is the worse of the two.
- **CI does not run anything on Google Cloud Run.** If `updater/cloudrun.py` changed, or how the
  agent starts, keeps its state or finds its networks, run `scripts/e2e_cloudrun.sh` against a
  scratch project first (`ONLY=agent` for the agent's half, which runs the agent you have checked
  out). Nothing else in a release needs it.
- **A release that changes `updater/` rolls out with the agent** on installs at 3.14.0 or later,
  since the updater updates itself. Installs older than that have to recreate it once: see
  [Auto-update](#auto-update-the-companion-updater).

## Support

- **Documentation**: [https://www.assailai.com](https://www.assailai.com)
- **Email**: support@assailai.com
- **Issues**: [GitHub Issues](https://github.com/assailai/ares-agent/issues)

If you discover a security vulnerability, please email security@assailai.com instead of opening a
public issue.

## License

This software is proprietary and provided under the [Assail, Inc. Terms of Service](https://www.assailai.com/terms).
Use of this agent requires an active Ares subscription. See [LICENSE](LICENSE) for details.

---

Copyright 2025 Assail, Inc. All rights reserved.
