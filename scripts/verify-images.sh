#!/usr/bin/env bash
# =============================================================================
# Ares Docker Agent - verify the published images before you start them
# =============================================================================
# The project's defence against a repointed registry tag is cosign verification plus digest
# pinning: the updater applies the digest cosign verified, never the tag it was asked about. That
# defence only exists once an updater is already running, so the FIRST image has to establish it.
# scripts/bootstrap.sh does (it verifies both images and runs the verified digest). The compose and
# Kubernetes paths did not: they named docker.io/assailai/ares-updater:<version> by tag, and handed
# that container the Docker socket (compose) or a ServiceAccount that can patch its own Deployment
# (Kubernetes), with nothing checking a signature or a digest. Anyone who could write to the Docker
# Hub repositories - the CI's long-lived token, say - could repoint the release tag, and every new
# install, reinstall or fresh node pull would run the substituted updater, which then decides all
# later verification. ARES_UPDATE_REQUIRE_SIGNATURE governs later updates, not the first image.
# ARES-2351.
#
# This script closes that for both paths. It pulls each image, resolves the digest the engine
# actually got, checks the Ares publisher signed exactly those bytes, and then pins it:
#
#   bash scripts/verify-images.sh                     # writes .env for docker-compose.yml
#   bash scripts/verify-images.sh ares-agent.yaml     # rewrites a k8s manifest to the digests
#
# With no argument it verifies this release's two images and writes ARES_AGENT_DIGEST and
# ARES_UPDATER_DIGEST into ./.env, which is where docker-compose.yml reads them from - and that file
# names no image of its own, so `docker compose up` stops here rather than pulling something
# unverified. With a file it verifies every Ares image the file names and rewrites each to
# <ref>@sha256:..., leaving the file untouched if anything fails. Running it twice is a no-op.
#
# Fail-closed, with no proceed-anyway flag: a host that cannot reach ghcr.io (for cosign), Fulcio
# or Rekor fails here rather than starting a container it could not check. Point ARES_COSIGN_IMAGE
# at an internal mirror if that is your situation.
#
# Everything from `detect_platform` down to `verify_image` is a verbatim copy of scripts/
# bootstrap.sh, including the COSIGN_* constants. bootstrap.sh is fetched standalone through
# `bash <(curl ...)` and so can source nothing, and neither can this; the copy is pinned by
# tests/test_bootstrap.py, which fails if the two drift.
# =============================================================================

set -euo pipefail

# Defaults to the current pinned release; override with ARES_VERSION=X.Y.Z or ARES_IMAGE=<full ref>.
IMAGE="${ARES_IMAGE:-docker.io/assailai/ares-agent:${ARES_VERSION:-3.19.0}}"
UPDATER_IMAGE="${ARES_UPDATER_IMAGE:-docker.io/assailai/ares-updater:${ARES_VERSION:-3.19.0}}"
# cosign, to check both images before either one runs. By DIGEST, and from Sigstore rather than
# from our own updater image: a substituted ares-updater must not be the thing that vouches for
# itself. This is Sigstore's own v3.1.4 image, not the build in Dockerfile.updater; the same digest
# is served from gcr.io/projectsigstore/cosign. ARES_COSIGN_IMAGE points this at an internal
# mirror - it changes WHICH cosign runs, never WHETHER one does.
COSIGN_IMAGE="${ARES_COSIGN_IMAGE:-ghcr.io/sigstore/cosign/cosign@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d}"
# Must stay identical to UpdaterSettings.cosign_identity / cosign_issuer; tests/test_bootstrap.py
# fails if they drift. refs/heads/main only: a tag ref is not protected (ARES-2327).
COSIGN_IDENTITY='^https://github\.com/assailai/docker-agent-ares/\.github/workflows/docker-build\.yml@refs/heads/main$'
COSIGN_ISSUER="https://token.actions.githubusercontent.com"
# The SAN alone says only WHICH workflow signed, and this one is callable by any repository, so
# the SAN is the same for a run that belongs to somebody else. These two claims say WHOSE run it
# was and on which ref, which the caller cannot choose, so a signature minted outside this
# repository's main fails here even when it carries the right identity and annotations.
COSIGN_SOURCE_REPO="assailai/docker-agent-ares"
COSIGN_SOURCE_REF="refs/heads/main"

# where extra roots are mounted: the drop-in directory the agent and the updater both read
# (EXTRA_CA_DIR in agent/tlsconf.py and updater/tlsconf.py), and cosign through SSL_CERT_DIR.
EXTRA_CA_MOUNT="/certs"
# always empty here: only the installer adopts the roots Windows trusts (adopt_windows_roots).
EXTRA_CA_VOLUME=""
# Every Ares image reference this script will touch in a file, tag or digest form alike.
ARES_IMAGE_PATTERN='docker\.io/assailai/ares-(agent|updater):[A-Za-z0-9_][A-Za-z0-9._-]*(@sha256:[0-9a-f]{64})?'
# The placeholder digest deploy/k8s/ares-agent.yaml ships with (64 zeros). No image has it, so a
# manifest applied before this script has run cannot pull. Treated as "not pinned yet", not as a
# digest to verify. Written out as a literal so it is readable and greppable.
PLACEHOLDER_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"

if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'
else
    RED='' GREEN='' BLUE='' BOLD='' NC=''
fi

info()  { printf "${GREEN}[INFO]${NC}  %s\n" "$1"; }
error() { printf "${RED}[ERROR]${NC} %s\n" "$1"; }
step()  { printf "\n${BLUE}${BOLD}==> %s${NC}\n" "$1"; }

detect_platform() {
    case "$(uname -s)" in
        Darwin) PLATFORM="macos" ;;
        Linux)  grep -qiE "microsoft|wsl" /proc/version 2>/dev/null && PLATFORM="wsl" || PLATFORM="linux" ;;
        MINGW*|MSYS*|CYGWIN*) PLATFORM="windows" ;;
        *) PLATFORM="unknown" ;;
    esac
}

# IS_PODMAN and ENGINE_SOCK are set but unused here: this is bootstrap.sh's function verbatim, and
# the two must pick the same runtime and fail on the same host for the same reason. The directive
# sits outside the body so the copy stays byte-identical to the one the parity test compares.
# shellcheck disable=SC2034
check_runtime() {
    step "Checking container runtime"
    # Prefer docker if present (on many hosts it is a wrapper around Podman), else fall back to podman.
    if command -v docker >/dev/null 2>&1; then
        RUNTIME="docker"
    elif command -v podman >/dev/null 2>&1; then
        RUNTIME="podman"
    else
        error "Neither Docker nor Podman is installed. Install Docker (https://docs.docker.com/get-docker/) or Podman (https://podman.io/docs/installation)."
        exit 1
    fi
    if ! "$RUNTIME" info >/dev/null 2>&1; then
        case "$PLATFORM" in
            linux) error "The container engine is not available. For Docker: sudo systemctl start docker. For rootless Podman: systemctl --user start podman.socket" ;;
            *)     error "The container engine is not running. Start Docker Desktop (or run 'podman machine start') and try again." ;;
        esac
        exit 1
    fi
    # detect whether `docker` is really Podman: rootless Podman needs extra setup to survive logout
    # (see setup_persistence), and its engine socket lives at a different path than Docker's.
    IS_PODMAN=false
    if "$RUNTIME" --version 2>/dev/null | grep -qi podman; then
        IS_PODMAN=true
    fi
    ENGINE_SOCK="/var/run/docker.sock"
    info "Using $("$RUNTIME" --version 2>/dev/null || echo "$RUNTIME")."
}

# Echo the *directory* the bundle resolves to, not the file: `update-ca-certificates` rewrites the
# bundle to a fresh inode, which a file mount would not follow. `readlink -f` is what covers the
# distros, landing on /etc/ssl/certs (Debian, Ubuntu, Alpine, SUSE) or
# /etc/pki/ca-trust/extracted/pem (RHEL, Fedora, Amazon Linux).
#
# Linux only. On Docker Desktop the container runs in a VM whose /etc/ssl has nothing to do with
# the Mac or Windows trust store, and mounting a system path there needs file-sharing permission
# we should not demand of a dev machine. Keep this list identical to the one the dashboard's
# install command uses (apps/web/src/lib/agent-install.ts in ares-v2), so the two install paths
# cannot diagnose the same host differently.
host_ca_dir() {
    [ "$PLATFORM" = "linux" ] || return 0
    local bundle resolved
    for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
        [ -r "$bundle" ] || continue
        resolved="$(readlink -f "$bundle" 2>/dev/null)" || continue
        [ -n "$resolved" ] || continue
        dirname "$resolved"
        return 0
    done
}

# The repository half of an image reference, i.e. everything but the :tag or @digest. A tag only
# counts as one when what follows the last colon has no slash in it, or a registry:port would eat
# the hostname. Both can be present at once - "repo:tag@sha256:..." is legal, and is what
# verify-images.sh writes into a Kubernetes manifest - so take the digest off first and the tag
# second. Stopping at the digest, as this did until ARES-2351, left the tag glued to the
# repository and verify_image then looked for a RepoDigest that can never exist.
repo_of() {
    local ref="${1%%@*}"
    case "$ref" in
        *:*) ;;
        *)   printf '%s' "$ref"; return ;;
    esac
    # a trailing :tag has no slash in it; "localhost:5000/foo/bar" does, and is all repository.
    case "${ref##*:}" in
        */*) printf '%s' "$ref" ;;
        *)   printf '%s' "${ref%:*}" ;;
    esac
}

# cosign has to reach the registry, Fulcio and Rekor, and on a TLS-inspecting network that means
# the host's CAs. Go reads SSL_CERT_FILE and SSL_CERT_DIR; naming the file alone would REPLACE the
# image's public roots and break the Sigstore endpoints, so always keep /etc/ssl/certs alongside.
# Only the TLS extract on a RHEL layout, matching what the agent and updater load (ARES-2327). A
# volume of extra roots (the installer's copy of the ones Windows trusts, on WSL) is added to the
# directories, never put in place of /etc/ssl/certs.
cosign_ca_args() {
    local ca_dir="$1" extra_volume="$2" dirs="/etc/ssl/certs"
    if [ -n "$extra_volume" ]; then
        printf '%s\n' "-v" "$extra_volume:$EXTRA_CA_MOUNT:ro"
        dirs="$EXTRA_CA_MOUNT:$dirs"
    fi
    if [ -z "$ca_dir" ]; then
        [ -z "$extra_volume" ] || printf '%s\n' "-e" "SSL_CERT_DIR=$dirs"
        return 0
    fi
    printf '%s\n' "-v" "$ca_dir:/host-ca:ro"
    if [ -r "$ca_dir/tls-ca-bundle.pem" ]; then
        printf '%s\n' "-e" "SSL_CERT_FILE=/host-ca/tls-ca-bundle.pem" "-e" "SSL_CERT_DIR=$dirs"
    else
        printf '%s\n' "-e" "SSL_CERT_DIR=/host-ca:$dirs"
    fi
}

# The first release whose images carry the cosign annotations (ares.image / ares.release). Anything
# older was signed before this scheme, so it has only the bare signature to check. In step with
# updater/verify.py's _ANNOTATED_SINCE and the sign step in .github/workflows/docker-build.yml.
ANNOTATED_SINCE="3.17.0"

# true when $1 is a lower x.y.z release than $2 (semantic-version order via sort -V).
version_lt() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]
}

# bootstrap.sh's own, verbatim: verify_image reports the engine's and cosign's errors through it.
first_error_line() {
    # The line of an engine's output that says what went wrong. Not the last line: a failed
    # `docker run` ends with "Run 'docker run --help' for more information", and the podman-docker
    # shim prefixes its own banner. Not the first error-looking line either: Podman logs each pull
    # retry as a warning before its final "Error: ...", which is the conclusive one. `|| true`
    # because a grep that matches nothing fails the pipeline under pipefail, which would abort the
    # install over a diagnostic.
    local line
    line="$(printf '%s\n' "$1" | grep -E '^(Error|[a-z]+: Error)' | tail -n 1 || true)"
    if [ -z "$line" ]; then
        line="$(printf '%s\n' "$1" | grep -iE 'error|denied|refused|no such|not found|unauthorized|timed out|timeout|too many requests' | grep -v -e '--help' -e 'Emulate Docker CLI' | head -n 1 || true)"
    fi
    if [ -z "$line" ]; then
        line="$(printf '%s\n' "$1" | grep -v -e '--help' -e 'Emulate Docker CLI' -e '^[[:space:]]*$' | head -n 1 || true)"
    fi
    printf '%s' "${line:-no further detail from the engine}"
}

# what cosign's conclusive error line most likely means on this host, in one line an operator can
# act on. The patterns are the pinned build's own wording, captured against a real engine:
#   wrong annotation or signer   "no matching signatures: missing or incorrect annotation"
#   unsigned image               "no signatures found"
#   no route out                 "dial tcp: lookup tuf-repo-cdn.sigstore.dev ... network is unreachable"
#   an inspecting proxy          "x509: certificate signed by unknown authority"
# Order matters. A signature verdict outranks anything else on the line, and an expired
# certificate is an x509 error that a proxy is not the cause of.
cosign_advice() {
    case "$1" in
        *"no matching signatures"*|*"no signatures found"*)
            printf '%s' "cosign reached everything it needed, and this image does not carry the Ares publisher's signature for this release. Do not run it; report it to security@assailai.com." ;;
        *"expired"*|*"not yet valid"*)
            printf '%s' "A certificate or Sigstore record reads as expired or not yet valid, which usually means this host's clock is wrong. Correct it and re-run (on WSL, 'wsl --shutdown' from Windows resyncs it)." ;;
        *"x509:"*)
            printf '%s' "Something on this network re-signs TLS (an inspecting proxy), and cosign does not trust its root. Exempt the image registry, tuf-repo-cdn.sigstore.dev, rekor.sigstore.dev and the Ares server from inspection. On Linux, adding the proxy's root to this host's certificate store also works: cosign is given what the host trusts." ;;
        *"TOOMANYREQUESTS"*|*"toomanyrequests"*|*"429 Too Many Requests"*)
            printf '%s' "Docker Hub is rate-limiting this network's anonymous requests. The limit is per address, so a shared office address reaches it sooner. Wait, then re-run." ;;
        *"no such host"*|*"i/o timeout"*|*"connection refused"*|*"connection reset"*|*"network is unreachable"*|*"deadline exceeded"*|*"dial tcp"*)
            printf '%s' "This host cannot reach a service cosign needs. Allow outbound HTTPS to the image registry (registry-1.docker.io for Docker Hub), tuf-repo-cdn.sigstore.dev and rekor.sigstore.dev. If it gets out only through a proxy, containers need that proxy too (Docker: \"proxies\" in ~/.docker/config.json)." ;;
        *)
            printf '%s' "If that does not say why: either this host cannot reach the registry or Sigstore (a proxy, or air-gapped), or the image is not the one Assail published (report it: security@assailai.com)." ;;
    esac
}

# quote each argument for the shell where it needs it, so a printed command pastes back as the one
# that ran: the digest, the CA mounts and the -a annotations, not a tidied-up version of them.
shell_words() {
    local arg out=""
    for arg in "$@"; do
        case "$arg" in
            *\'*) arg="$(printf '%q' "$arg")" ;;
            ""|*[!A-Za-z0-9_./:=@,+-]*) arg="'$arg'" ;;
        esac
        out="${out:+$out }$arg"
    done
    printf '%s' "$out"
}

# pull cosign if this host does not have it yet. It is a separate step so that a host which cannot
# fetch cosign is told so, not handed a report about the image's signature. A copy already here
# is the same bytes, since it is pinned by digest.
ensure_cosign() {
    "$RUNTIME" image inspect "$COSIGN_IMAGE" >/dev/null 2>&1 && return 0
    local out
    out="$("$RUNTIME" pull "$COSIGN_IMAGE" 2>&1)" && return 0
    error "Could not pull cosign ($COSIGN_IMAGE): $(first_error_line "$out")"
    error "This host has to reach ghcr.io for it. Mirroring cosign internally? Point ARES_COSIGN_IMAGE at the mirror (by digest)."
    return 1
}

# Pull an image, check the publisher signed the exact bytes we got, and print the digest reference
# to run instead of the tag. Returns non-zero when anything about that fails, having printed (to
# stdout, which the caller captures and re-prints) what failed and what the engine or cosign said.
#
# Why this exists: the installer used to hand the updater the engine socket on the strength of a
# mutable registry tag. Whoever could write to the Docker Hub repositories - the CI's long-lived
# token, say - could repoint it and be root on the next host that installs or reinstalls, and the
# substituted updater then decides every later verification. It cannot forge a cosign signature,
# so this is the check it could not pass.
verify_image() {
    local ref="$1" repo digest ca_dir role wanted
    repo="$(repo_of "$ref")"
    # Which image and which release this reference is meant to be, taken from the reference
    # itself. cosign then has to find a signature carrying both, so a genuine signature over the
    # wrong bytes (an older digest, or the other image's) no longer satisfies the check.
    case "$repo" in
        */ares-agent)   role="agent" ;;
        */ares-updater) role="updater" ;;
        *) error "$ref is not an Ares image"; return 1 ;;
    esac
    # the requested release, when the reference names one. A digest-only reference names none,
    # and a branch or sha tag is not a release; the role annotation is still required in both.
    wanted="${ref%%@*}"; wanted="${wanted##*:}"
    case "$wanted" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) wanted="" ;;
    esac
    local out=""
    if ! out="$("$RUNTIME" pull "$ref" 2>&1)"; then
        error "Could not pull $ref: $(first_error_line "$out")"
        return 1
    fi
    # The digest the engine actually has, so the signature is checked against the bytes that will
    # run rather than against whatever the tag points at by the time we ask again. Docker strips
    # docker.io/ from RepoDigests while Podman keeps it, so match on the repository path and
    # rebuild the reference from $repo: the fully qualified form is what Podman's short-name
    # policy needs (ARES-1725).
    local short="${repo#docker.io/}" sha
    sha="$("$RUNTIME" image inspect "$ref" --format '{{range .RepoDigests}}{{println .}}{{end}}' 2>/dev/null \
        | grep -E "^(${repo}|${short})@sha256:" | head -1)"
    sha="${sha##*@}"
    if [ -z "$sha" ]; then
        error "Could not resolve a digest for $ref"
        return 1
    fi
    digest="${repo}@${sha}"
    ca_dir="$(host_ca_dir)"
    local cosign_args=(run --rm) arg
    while IFS= read -r arg; do cosign_args+=("$arg"); done < <(cosign_ca_args "$ca_dir" "$EXTRA_CA_VOLUME")
    cosign_args+=("$COSIGN_IMAGE" verify "$digest"
        --certificate-identity-regexp "$COSIGN_IDENTITY"
        --certificate-oidc-issuer "$COSIGN_ISSUER"
        --certificate-github-workflow-repository "$COSIGN_SOURCE_REPO"
        --certificate-github-workflow-ref "$COSIGN_SOURCE_REF")
    # A pre-3.17.0 release predates the annotation scheme, so a deliberate rollback to one (the
    # documented `ARES_VERSION=3.14.3 bash scripts/bootstrap.sh`) has only the bare signature to
    # verify: requiring an annotation it cannot carry would refuse a genuinely signed image. 3.17.0
    # and later, and every non-release build, carry ares.image; releases also carry ares.release.
    if [ -n "$wanted" ] && version_lt "$wanted" "$ANNOTATED_SINCE"; then
        :  # pre-annotation release: verify the signature alone
    else
        cosign_args+=(-a "ares.image=$role")
        if [ -n "$wanted" ]; then
            cosign_args+=(-a "ares.release=$wanted")
        fi
    fi
    ensure_cosign || return 1
    # keep cosign's output: its error line is the only thing that tells a proxy from a blocked
    # route from a bad signature.
    if ! out="$("$RUNTIME" "${cosign_args[@]}" 2>&1)"; then
        local said
        said="$(first_error_line "$out")"
        error "cosign: $said"
        error "$(cosign_advice "$said")"
        error "Reproduce it with: $RUNTIME $(shell_words "${cosign_args[@]}")"
        return 1
    fi
    printf '%s' "$digest"
}

# ---- everything below is this script's own -----------------------------------------------------

# the same report the installer gives, because the causes are the same ones. $2 is what
# verify_image said before giving up: which step failed, and the engine's or cosign's own error.
# Its `error` lines go to stdout, which the command substitution that calls it captures, so
# without this they would be lost.
cannot_verify() {
    local ref="$1" said="${2:-}"
    error "Could not verify $ref against the Ares publisher. Nothing has been pinned."
    [ -z "$said" ] || printf '%s\n' "$said"
    exit 1
}

# Replace the ARES_*_DIGEST lines in .env, and this function's own header, leaving every other
# line alone - an operator's ARES_TOKEN lives in that same file. Dropping the header too is what
# keeps a third run from leaving a third copy of it. Written to a temporary file and moved into
# place, so an interrupted run cannot leave a half-written .env that compose would read.
#
# _DIGEST rather than _IMAGE because ARES_IMAGE / ARES_UPDATER_IMAGE are this script's own INPUTS,
# and compose prefers the shell environment over .env: one name for both jobs let an exported
# override outrank the digest just verified (ARES-2351, review).
write_env() {
    local env_file="$1" agent="$2" updater="$3" tmp
    tmp="$(mktemp "${env_file}.XXXXXX")"
    if [ -f "$env_file" ]; then
        grep -vE '^[[:space:]]*(ARES_AGENT_DIGEST|ARES_UPDATER_DIGEST)=|^# Written by scripts/verify-images\.sh|^# release\. Re-run that script' "$env_file" > "$tmp" || true
    fi
    {
        printf '# Written by scripts/verify-images.sh - the digests cosign verified for this\n'
        printf '# release. Re-run that script after a version bump; do not edit these by hand.\n'
        printf 'ARES_AGENT_DIGEST=%s\n' "$agent"
        printf 'ARES_UPDATER_DIGEST=%s\n' "$updater"
    } >> "$tmp"
    mv "$tmp" "$env_file"
}

# docker-compose.yml names no image of its own, so this is what lets it start at all.
pin_compose_env() {
    step "Verifying the published images"
    local agent updater
    if ! agent="$(verify_image "$IMAGE")"; then
        cannot_verify "$IMAGE" "$agent"
    fi
    info "Verified $IMAGE"
    if ! updater="$(verify_image "$UPDATER_IMAGE")"; then
        cannot_verify "$UPDATER_IMAGE" "$updater"
    fi
    info "Verified $UPDATER_IMAGE"

    write_env ".env" "$agent" "$updater"
    step "Pinned in .env"
    info "ARES_AGENT_DIGEST=$agent"
    info "ARES_UPDATER_DIGEST=$updater"
    printf '\nNow start it with your registration token:\n\n'
    printf '    ARES_TOKEN=<your-registration-token> docker compose up -d\n\n'
}

# kubectl has no variable substitution, so a manifest is pinned by rewriting it.
pin_manifest() {
    local file="$1"
    [ -r "$file" ] || { error "Cannot read $file"; exit 1; }
    step "Verifying the images $file names"

    # `|| true` because grep exits 1 on no match and pipefail would make that kill the script,
    # taking the explanation below with it.
    local refs
    refs="$(grep -oE "$ARES_IMAGE_PATTERN" "$file" | sort -u || true)"
    if [ -z "$refs" ]; then
        error "$file names no docker.io/assailai/ares-agent or ares-updater image."
        error "Point this at the manifest you are about to apply, or run it with no argument"
        error "to pin docker-compose.yml's .env instead."
        exit 1
    fi
    # A compose file names its images through ${ARES_*_DIGEST:?...}, and the message inside each
    # substitution quotes the very reference this scan looks for. So every reference-bearing line
    # carrying a `${` means the references are all decoration: rewriting them pins nothing an
    # engine reads and then sends the operator off to `kubectl apply` a compose file.
    if ! grep -E "$ARES_IMAGE_PATTERN" "$file" | grep -qv '\${'; then
        error "Every Ares image $file names sits inside a \${...} substitution."
        error "That is the shape of docker-compose.yml, whose images come from .env. Run this with"
        error "no argument to verify and write that .env instead of rewriting the file."
        exit 1
    fi

    # Rewrite a copy and move it over the original only once every image has verified, so a
    # failure half way through cannot leave a manifest that is pinned in part.
    local tmp
    tmp="$(mktemp "${file}.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    cat "$file" > "$tmp"
    local ref verified
    while IFS= read -r ref; do
        [ -n "$ref" ] || continue
        # Verify the reference AS WRITTEN: if it already carries a digest, that digest is what
        # kubelet will pull, so that is what has to be signed - not whatever the tag says today.
        # The shipped placeholder names no image at all, so strip it and verify the tag, which
        # is what the operator is asking to be pinned.
        local asked="$ref"
        if [ "${ref##*@}" = "$PLACEHOLDER_DIGEST" ]; then
            asked="${ref%@*}"
        fi
        if ! verified="$(verify_image "$asked")"; then
            cannot_verify "$asked" "$verified"
        fi
        # verify_image answers in canonical repo@sha256:... form, so compare the DIGEST rather
        # than the whole reference: "repo:tag@sha256:x" and "repo@sha256:x" are the same bytes.
        if [ "${ref##*@}" = "${verified##*@}" ]; then
            info "Verified $ref (already pinned)"
            continue
        fi
        # repo:tag@sha256:... - kubelet pulls the digest, and the tag stays readable for a human.
        local pinned="${ref%@*}@${verified##*@}"
        # The reference goes into a sed pattern, where its dots would each match any character.
        # ARES_IMAGE_PATTERN admits no other metacharacter, and | is the delimiter, so escaping
        # the dots is the whole job.
        local escaped="${ref//./\\.}"
        # Consume a digest already on the reference, and refuse to match inside a longer tag.
        # Neither is hypothetical in a hand-edited manifest: without the first, ":3.15.1" written
        # over ":3.15.1@sha256:old" stacks two digests on one reference; without the second,
        # ":3.15.1" matches the front of ":3.15.10". sort -u hands the bare form over first, which
        # is exactly the order that hurts. Two expressions because the boundary is "end of line,
        # or a character no reference contains", which one portable expression cannot say.
        LC_ALL=C sed -i.pinned -E \
            -e "s|${escaped}(@sha256:[0-9a-f]{64})?$|${pinned}|" \
            -e "s|${escaped}(@sha256:[0-9a-f]{64})?([^A-Za-z0-9._@-])|${pinned}\2|g" \
            "$tmp" && rm -f "${tmp}.pinned"
        info "Verified $asked"
        info "  pinned to ${pinned##*@}"
    done <<< "$refs"

    # Copy the contents back rather than `mv` the temporary over the top: mktemp creates 0600,
    # and a manifest that silently became owner-only read after being pinned would be a nasty
    # surprise. This keeps the file's own inode, mode and ownership.
    cat "$tmp" > "$file"
    rm -f "$tmp"
    trap - EXIT
    step "Pinned $file"
    printf '\nApply it:\n\n    kubectl apply -f %s\n\n' "$file"
}

main() {
    if [ "$#" -gt 1 ]; then
        error "Usage: $0 [manifest.yaml]"
        exit 1
    fi
    detect_platform
    check_runtime
    if [ "$#" -eq 1 ]; then
        pin_manifest "$1"
    else
        pin_compose_env
    fi
}

main "$@"
