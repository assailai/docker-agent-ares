#!/usr/bin/env bash
# =============================================================================
# End-to-end check for the Cloud Run install and its updater, on real Google Cloud.
# It holds what no fake can: that a worker pool restarts a container that exits, that
# the agent's identity survives on a bucket mount, that private addresses and names are
# reachable through the VPC, that a signature verifies from there, and that a bad release
# is put back.
#
# Run it by hand when updater/cloudrun.py or the agent's startup, state or network code
# changes. CI does not run it: it needs a project with billing, and takes about 25 minutes,
# most of it waiting for a deliberately silent agent to be given up on.
#
# Usage:  PROJECT=<scratch project> bash scripts/e2e_cloudrun.sh
#   REGION   where to run                               (default us-central1)
#   FROM/TO  two published agent releases to move between (default 3.17.0 / 3.18.0)
#   ONLY     "agent" runs only the agent's half, with this checkout's agent and a target in
#            another network, which it has to find by itself (about 20 minutes)
#   KEEP=1   leave everything running, and print how to delete it
#
# Use a project with nothing else in it. This enables APIs there and creates everything
# under one random ares-e2e-xxxxxx name; at the end it deletes those names and no others.
# Needs gcloud (logged in), docker with buildx, curl and python3.
# =============================================================================
set -euo pipefail

: "${PROJECT:?set PROJECT to a scratch project with billing on}"
REGION="${REGION:-us-central1}" FROM="${FROM:-3.17.0}" TO="${TO:-3.18.0}" ONLY="${ONLY:-}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
N="${E2E_NAME:-ares-e2e-$(openssl rand -hex 3)}"
AGENT="$N-agent" UPDATER="$N-updater" ARES="$N-ares" BUCKET="$PROJECT-$N"
AGENT_SA="$AGENT@$PROJECT.iam.gserviceaccount.com"
UPDATER_SA="$UPDATER@$PROJECT.iam.gserviceaccount.com"
ARES_SA="$ARES@$PROJECT.iam.gserviceaccount.com"
HUB="$REGION-docker.pkg.dev/$PROJECT/$N-hub"        # Docker Hub, as the README has people pull it
REGISTRY="$REGION-docker.pkg.dev/$PROJECT/$N"       # what this run builds, none of it signed
AGENT_RANGE=10.77.0.0/26 TARGET_RANGE=10.77.8.0/28 TARGET_IP=10.77.8.5
# outside the /16 the agent assumes from its own address, on the first one Google hands out
[ "$ONLY" != agent ] || { TARGET_RANGE=10.99.8.0/28 TARGET_IP=10.99.8.2; }
KEY="$(openssl rand -hex 24)"
T="$(mktemp -d)"
PASS=0 FAIL=0

g() { gcloud --quiet --project "$PROJECT" "$@"; }
step() { echo; echo "==> $1"; }
ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

# run each argument as a command, at the same time; fail if any did, showing what it said
together() {
  local pids="" i=0 pid failed=0
  for command in "$@"; do
    i=$((i + 1)); ( eval "$command" ) >"$T/job.$i" 2>&1 & pids="$pids $!"
  done
  i=0
  for pid in $pids; do
    i=$((i + 1)); wait "$pid" || { failed=1; echo "  failed: ${!i}"; sed 's/^/    /' "$T/job.$i"; }
  done
  return "$failed"
}

remove_everything() {
  # each by its own name, and each allowed to be missing: a run can stop anywhere
  together \
    "g run worker-pools delete $AGENT --region $REGION || true" \
    "g run worker-pools delete $UPDATER --region $REGION || true" \
    "g run services delete $ARES --region $REGION || true" \
    "[ -z \"\${ZONE:-}\" ] || g compute instances delete $N --zone \"\${ZONE:-}\" || true" \
    "g dns record-sets delete target.$N.internal. --zone $N --type A || true; g dns managed-zones delete $N || true" \
    "g compute firewall-rules delete $N || true" \
    "g artifacts repositories delete $N --location $REGION || true" \
    "g artifacts repositories delete $N-hub --location $REGION || true"
  together \
    "g storage rm --recursive gs://$BUCKET || true" \
    "g secrets delete $N-token || true" \
    "g secrets delete $ARES || true" \
    "g iam service-accounts delete $AGENT_SA || true" \
    "g iam service-accounts delete $UPDATER_SA || true" \
    "g iam service-accounts delete $ARES_SA || true" \
    "g compute networks subnets delete $N-target --region $REGION || true"
  # Cloud Run holds the addresses it used in a subnet for an hour or two after the pool is gone
  g compute networks subnets delete "$N" --region "$REGION" >/dev/null 2>&1 || true
  if ! g compute networks delete "$N" >/dev/null 2>&1; then
    echo "  The network is still held by Cloud Run (it costs nothing). In two hours, run:"
    echo "    gcloud compute networks subnets delete $N --region $REGION --project $PROJECT"
    echo "    gcloud compute networks delete $N --project $PROJECT"
  fi
}

finish() {
  local rc=$?
  if [ -n "${KEEP:-}" ]; then
    echo; echo "Kept. The stand-in is ${URL:-not up}; everything is named $N in $PROJECT."
  else
    step "Deleting everything named $N"; remove_everything
  fi
  rm -rf "$T"
  exit "$rc"
}

ares() { curl -fsS -m 10 -H "X-E2E-Key: $KEY" "$@" "$URL/e2e"; }
tell() { ares -X POST -d "$1" >/dev/null; }

# eventually <seconds> <what> <python over s, the stand-in's record>
eventually() {
  local until=$((SECONDS + $1)) from=$SECONDS state=""
  while [ $SECONDS -lt "$until" ]; do
    if state="$(ares 2>/dev/null)" &&
       python3 -c "import json,sys; s=json.loads(sys.argv[1]); sys.exit(0 if ($3) else 1)" "$state" 2>/dev/null
    then ok "$2 ($((SECONDS - from))s)"; return 0; fi
    sleep 3
  done
  bad "$2, not within $1s: $state"; return 1
}

# pool_shows <seconds> <pool> <what> <python over image and notes, the pool's own annotations>
pool_shows() {
  local until=$((SECONDS + $1)) from=$SECONDS now=""
  while [ $SECONDS -lt "$until" ]; do
    if now="$(g run worker-pools describe "$2" --region "$REGION" --format json 2>/dev/null)" &&
       python3 -c '
import json, sys
p = json.loads(sys.argv[1])
image = p["spec"]["template"]["spec"]["containers"][0]["image"]
notes = {k.split("/")[1]: v for k, v in p["metadata"]["annotations"].items() if k.startswith("ares.")}
sys.exit(0 if eval(sys.argv[2]) else 1)' "$now" "$4" 2>/dev/null
    then ok "$3 ($((SECONDS - from))s)"; return 0; fi
    sleep 4
  done
  bad "$3, not within $1s"; logs "$UPDATER"; return 1
}

# what the program said, without each HTTP request and the bucket mount's own start-up lines
logs() {
  g logging read "resource.labels.worker_pool_name=$1 AND textPayload:\"ares.\" AND NOT textPayload:httpx" \
    --limit "${2:-20}" --freshness 1h --order desc --format 'value(textPayload)' 2>&1 |
    sed '1!G;h;$!d' | cut -c1-400 | sed 's/^/    /' || true   # newest last
}

deploy_agent() {
  local image="$HUB/${ARES_AGENT_DIGEST#docker.io/}"
  [ "$ONLY" != agent ] || image="$REGISTRY/ares-agent:checkout"
  g run worker-pools deploy "$AGENT" --region "$REGION" --image "$image" \
    --instances 1 --cpu 1 --memory 512Mi --service-account "$AGENT_SA" \
    --network "$N" --subnet "$N" --vpc-egress private-ranges-only \
    --set-secrets "ARES_TOKEN=$N-token:latest" \
    --set-env-vars "ARES_URL=$URL,ARES_MAX_OFFLINE_SECONDS=60" \
    --add-volume "name=data,type=cloud-storage,bucket=$BUCKET,mount-options=uid=10001;gid=10001" \
    --add-volume-mount volume=data,mount-path=/data
}

deploy_updater() {
  g run worker-pools deploy "$UPDATER" --region "$REGION" --image "$REGISTRY/ares-updater:$FROM" \
    --instances 1 --cpu 1 --memory 512Mi --service-account "$UPDATER_SA" \
    --set-env-vars "ARES_UPDATE_CONTAINER=$AGENT,ARES_UPDATE_SELF_CONTAINER_NAME=$UPDATER,ARES_UPDATE_SELF_UPDATE=false" \
    --add-volume "name=data,type=cloud-storage,bucket=$BUCKET,readonly=true" \
    --add-volume-mount volume=data,mount-path=/data
}

create_target() {
  g compute instances create "$N" --zone "$ZONE" --machine-type e2-micro \
    --subnet "$N-target" --private-network-ip "$TARGET_IP" --no-address \
    --no-service-account --no-scopes --image-family debian-12 --image-project debian-cloud \
    --metadata "startup-script=mkdir -p /srv/e2e; echo reached-the-target > /srv/e2e/index.html; cd /srv/e2e; python3 -m http.server 8080"
}

# public, as Ares is, and holding nothing: the agent has no Google identity to call it with.
# --no-invoker-iam-check rather than --allow-unauthenticated, which an organization that shares
# only with its own domain refuses.
create_ares() {
  g run deploy "$ARES" --region "$REGION" --image docker.io/library/python:3.12-slim \
    --command sh --args=-c,"pip install -q aiohttp && exec python /e2e/ares.py" \
    --set-secrets "/e2e/ares.py=$ARES:latest" --set-env-vars "E2E_KEY=$KEY" \
    --service-account "$ARES_SA" --min-instances 1 --max-instances 1 --no-cpu-throttling \
    --timeout 3600 --no-invoker-iam-check
}

# a throwaway docker config, so the registry login never reaches the operator's own.
log_in_to_registry() {
  DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"; export DOCKER_HOST
  mkdir -p "$T/docker"
  [ ! -d "$HOME/.docker/cli-plugins" ] || ln -s "$HOME/.docker/cli-plugins" "$T/docker/cli-plugins"
  export DOCKER_CONFIG="$T/docker"
  g auth print-access-token | docker login -u oauth2accesstoken --password-stdin "https://${REGISTRY%%/*}"
}

push_agent() {
  log_in_to_registry
  docker buildx build --platform linux/amd64 --push -t "$REGISTRY/ares-agent:checkout" "$REPO_DIR"
}

# this checkout's updater, a copy of the newer agent, and two bad releases beside it: one that
# exits as soon as it starts, and one that starts and never says anything.
push_images() {
  log_in_to_registry
  mkdir -p "$T/bad"
  docker buildx imagetools create -t "$REGISTRY/ares-agent:$TO" "docker.io/assailai/ares-agent:$TO"
  printf 'FROM alpine:3.19\nENTRYPOINT ["false"]\n' |
    docker buildx build --platform linux/amd64 --push -t "$REGISTRY/ares-agent:9.9.1" -f - "$T/bad"
  printf 'FROM alpine:3.19\nENTRYPOINT ["sleep", "infinity"]\n' |
    docker buildx build --platform linux/amd64 --push -t "$REGISTRY/ares-agent:9.9.2" -f - "$T/bad"
  docker buildx build --platform linux/amd64 --push -f "$REPO_DIR/Dockerfile.updater" \
    -t "$REGISTRY/ares-updater:checkout" "$REPO_DIR"
  # each copy says it is the release it is tagged as: an updater moves nothing to one older than its
  # own, and this checkout's may be newer than $TO
  for release in "$FROM" "$TO"; do
    printf 'FROM %s\nRUN echo %s > /app/updater/RELEASE\n' "$REGISTRY/ares-updater:checkout" "$release" |
      docker buildx build --platform linux/amd64 --push -t "$REGISTRY/ares-updater:$release" -f - "$T/bad"
  done
}

# -----------------------------------------------------------------------------
g projects describe "$PROJECT" --format 'value(projectId)' >/dev/null ||
  { echo "gcloud cannot read project $PROJECT; run: gcloud auth login" >&2; exit 1; }
trap finish EXIT

step "Setting up $N in $PROJECT ($REGION)"
g services enable run.googleapis.com compute.googleapis.com dns.googleapis.com iam.googleapis.com \
  secretmanager.googleapis.com storage.googleapis.com artifactregistry.googleapis.com
ZONE="$(g compute zones list --filter "region:$REGION AND status:UP" --limit 1 --format 'value(name)')"
together \
  "g compute networks create $N --subnet-mode custom" \
  "g iam service-accounts create $AGENT" \
  "g iam service-accounts create $UPDATER" \
  "g iam service-accounts create $ARES" \
  "g storage buckets create gs://$BUCKET --location $REGION --uniform-bucket-level-access --public-access-prevention --soft-delete-duration 0" \
  "printf %s e2e-token | g secrets create $N-token --data-file=-" \
  "g secrets create $ARES --data-file='$REPO_DIR/scripts/e2e_cloudrun_ares.py'" \
  "g artifacts repositories create $N --location $REGION --repository-format docker" \
  "g artifacts repositories create $N-hub --location $REGION --repository-format docker --mode remote-repository --remote-docker-repo DOCKER-HUB" \
  "cd '$T' && ARES_VERSION=$FROM bash '$REPO_DIR/scripts/verify-images.sh'"
# shellcheck source=/dev/null
. "$T/.env"
together \
  "g compute networks subnets create $N --network $N --region $REGION --range $AGENT_RANGE" \
  "g compute networks subnets create $N-target --network $N --region $REGION --range $TARGET_RANGE" \
  "g compute firewall-rules create $N --network $N --allow tcp:22,tcp:8080 --source-ranges $AGENT_RANGE" \
  "g dns managed-zones create $N --dns-name $N.internal. --visibility private --networks $N --description e2e && g dns record-sets create target.$N.internal. --zone $N --type A --ttl 60 --rrdatas $TARGET_IP" \
  "g storage buckets add-iam-policy-binding gs://$BUCKET --member serviceAccount:$AGENT_SA --role roles/storage.objectUser && g storage buckets add-iam-policy-binding gs://$BUCKET --member serviceAccount:$UPDATER_SA --role roles/storage.objectViewer && g storage buckets remove-iam-policy-binding gs://$BUCKET --member projectViewer:$PROJECT --role roles/storage.legacyObjectReader" \
  "g secrets add-iam-policy-binding $N-token --member serviceAccount:$AGENT_SA --role roles/secretmanager.secretAccessor" \
  "g secrets add-iam-policy-binding $ARES --member serviceAccount:$ARES_SA --role roles/secretmanager.secretAccessor"
if [ "$ONLY" = agent ]; then together create_target create_ares push_agent
else together create_target create_ares push_images; fi
URL="$(g run services describe "$ARES" --region "$REGION" --format 'value(status.url)')"
ares >/dev/null

step "The agent installs and comes online"
deploy_agent
eventually 240 "online, registered once" 's["last_beat"] and s["registrations"] == 1' || { logs "$AGENT" 60; exit 1; }
ares | python3 -c 'import json,sys; print("  networks it found by itself:", json.load(sys.stdin)["registered_networks"])'

if [ "$ONLY" = agent ]; then
  step "It finds the target's network, and does not take Cloud Run's routes for a map of the VPC"
  eventually 720 "$TARGET_RANGE is known, and not all of private space" \
    "'10.99.8.0/24' in s['last_beat']['networks'] and not any(n.endswith(('/8', '/10', '/12')) for n in s['last_beat']['networks'])" || logs "$AGENT"
fi

step "It reaches what is in the VPC"
tell "{\"scan\": \"$TARGET_RANGE\", \"reach\": {\"host\": \"target.$N.internal\", \"port\": 8080}}"
eventually 120 "a scan finds the target by address" "any(h['ip'] == '$TARGET_IP' and h['port'] == 8080 for h in s['hosts'] or [])" || true
eventually 60 "the tunnel reaches it by private DNS name" '"reached-the-target" in (s["reached"] or "")' || logs "$AGENT"

step "It comes back as itself"
tell '{"restart": true}'
eventually 180 "after Restart in the dashboard (exit 0)" 'len(s["starts"]) == 2 and s["registrations"] == 1' || logs "$AGENT"
starts="$(ares | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["starts"]))')"
tell '{"down": true}'; sleep 110; tell '{"down": false}'
eventually 240 "after the watchdog gives up on an outage (exit 1)" "len(s['starts']) > $starts and s['registrations'] == 1" || logs "$AGENT"

if [ "$ONLY" != agent ]; then
  step "A signed release moves the agent, with only the rights the README gives the updater"
  deploy_updater
  together \
    "g iam service-accounts add-iam-policy-binding $AGENT_SA --member serviceAccount:$UPDATER_SA --role roles/iam.serviceAccountUser" \
    "g iam service-accounts add-iam-policy-binding $UPDATER_SA --member serviceAccount:$UPDATER_SA --role roles/iam.serviceAccountUser" \
    "g run worker-pools add-iam-policy-binding $AGENT --region $REGION --member serviceAccount:$UPDATER_SA --role roles/run.developer" \
    "g run worker-pools add-iam-policy-binding $UPDATER --region $REGION --member serviceAccount:$UPDATER_SA --role roles/run.developer" \
    "g artifacts repositories add-iam-policy-binding $N-hub --location $REGION --member serviceAccount:$UPDATER_SA --role roles/artifactregistry.reader" \
    "g artifacts repositories add-iam-policy-binding $N --location $REGION --member serviceAccount:$UPDATER_SA --role roles/artifactregistry.reader"
  tell "{\"target\": \"$TO\"}"
  pool_shows 420 "$AGENT" "its signature verified, it is on $TO by digest, and that is recorded" \
    "image.startswith('$HUB/assailai/ares-agent@sha256:') and notes == {'agent-release': '$TO'}" || true
  eventually 60 "the agent is on $TO, as itself" "s['last_beat']['version'] == '$TO' and s['registrations'] == 1" || true

  # from here on nothing is signed: this checkout's updater is not a release yet, and the bad
  # releases never will be. The updater that undoes them below is the one that arrives here.
  step "The updater moves itself"
  together \
    "g run worker-pools update $AGENT --region $REGION --image $REGISTRY/ares-agent:$TO" \
    "g run worker-pools update $UPDATER --region $REGION --update-env-vars ARES_UPDATE_REQUIRE_SIGNATURE=false,ARES_UPDATE_SELF_UPDATE=true"
  pool_shows 300 "$UPDATER" "the updater is on $TO" "image == '$REGISTRY/ares-updater:$TO'" || true

  for broken in "9.9.1 exits at once" "9.9.2 starts and never reaches Ares"; do
    version="${broken%% *}"
    step "A release that ${broken#* } is put back"
    tell "{\"target\": \"$version\"}"
    if pool_shows 300 "$AGENT" "the updater tries $version" "image == '$REGISTRY/ares-agent:$version'"; then
      since="$(date +%s)"
      if [ "$version" = 9.9.2 ]; then
        echo "  replacing the updater while it waits, as Google does for maintenance"
        sleep 45; g run worker-pools update "$UPDATER" --region "$REGION" --update-env-vars E2E_REPLACED=1 >/dev/null 2>&1
      fi
      pool_shows 720 "$AGENT" "$TO is back, with nothing left recorded about $version" \
        "image == '$REGISTRY/ares-agent:$TO' and notes == {'agent-release': '$TO'}" || true
      eventually 120 "the agent is heartbeating again, as itself" "s['last_beat']['at'] > $since + 60 and s['last_beat']['version'] == '$TO' and s['registrations'] == 1" || true
    fi
  done
  account="$(logs "$UPDATER" 40)"; echo "  the updater's own account:"; echo "$account"
  if grep -q "taking up the unfinished move" <<<"$account"; then ok "the last one by the updater that replaced the one waiting"
  else bad "the replacement updater did not take up the move"; fi
fi

echo; echo "e2e_cloudrun: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
