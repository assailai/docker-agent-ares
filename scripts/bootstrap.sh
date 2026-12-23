#!/usr/bin/env bash
# =============================================================================
# Ares Docker Agent - Bootstrap Script
# =============================================================================
# Zero-touch installer: picks the container runtime (Docker or Podman), starts the agent and its
# auto-update companion, and waits until the agent reports online. Cross-platform (macOS, Linux,
# Windows Git Bash / WSL). Podman has no daemon: on rootless Podman it also enables linger + the
# user podman services so the agent survives the operator logging out, and on rootful Podman the
# system podman-restart + podman.socket units, for reboots and for the updater's engine socket.
# Set ARES_DISABLE_AUTOUPDATE to install the agent alone (no self-update).
#
# Exit status: 0 installed; 1 the agent did not install; 3 the agent is installed and running but
# its auto-update companion cannot update it (the reason and the fix are printed last).
#
# Usage:
#   ARES_TOKEN=<token> bash scripts/bootstrap.sh
#   bash scripts/bootstrap.sh <token>
#   bash <(curl -fsSL https://raw.githubusercontent.com/assailai/ares-agent/main/scripts/bootstrap.sh)
#
# Optional env (passed through to the container when set): ARES_URL,
# ARES_NETWORKS, ARES_AGENT_NAME, ARES_INSECURE, ARES_SCAN_SCOPE.
#
# Re-installing over an existing agent replaces the containers but keeps the data volume, which
# holds the agent's identity. Handed a registration token for a *different* agent, the agent
# re-enrolls under it by itself; set ARES_RESET=1 to discard the stored identity up front instead,
# for the case it cannot fix (the token is already spent).
# =============================================================================

set -euo pipefail

# Defaults to the current pinned release; override with ARES_VERSION=X.Y.Z or ARES_IMAGE=<full ref>.
# Fully qualified (docker.io/...): RHEL's Podman enforces short-name resolution, so a bare
# assailai/ares-agent stops at an interactive "which registry?" prompt, and with no terminal to
# answer it (Ansible, cloud-init, ssh with a command) the install simply fails. ARES-1725.
IMAGE="${ARES_IMAGE:-docker.io/assailai/ares-agent:${ARES_VERSION:-3.18.0}}"
# The companion updater keeps the agent on the release the dashboard marks current; it is the only
# component that touches the Docker socket (the agent stays unprivileged). Set ARES_DISABLE_AUTOUPDATE
# to opt out (change-control-sensitive hosts). Override the image with ARES_UPDATER_IMAGE=<full ref>.
UPDATER_IMAGE="${ARES_UPDATER_IMAGE:-docker.io/assailai/ares-updater:${ARES_VERSION:-3.18.0}}"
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
# the volume holding them, set by adopt_windows_roots once a check has needed them; empty otherwise.
EXTRA_CA_VOLUME=""
# what the last store_windows_roots did: stored | none | unreadable | refused.
WINDOWS_ROOTS_STATUS=""
CA_VOLUME_NAME="ares-agent-ca"
CA_FILE_NAME="windows-roots.pem"
# Windows PowerShell, for a WSL distro that does not put Windows' directories on its PATH.
WINDOWS_POWERSHELL="/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
# reading the store takes a second or two; past this, something is wrong and the install says so.
WINDOWS_ROOTS_TIMEOUT=60
# Every root Windows trusts for TLS server authentication, as PEM. It runs as a single line, and
# holds no double quote, because WSL hands each argument to Windows as one quoted string.
#
# BEING IN A Root STORE IS NOT THE SAME AS BEING TRUSTED: a root the machine distrusts, or one
# whose purposes an administrator disabled, used to come out with the rest and become an
# unconditional anchor. Each root now goes through Windows' own chain engine with server
# authentication as the application policy, which is the verdict Windows gives a browser and so
# cannot drift from it. Subtracting the Disallowed stores first is belt and braces: the chain
# engine answers ExplicitDistrust for those on its own.
WINDOWS_ROOTS_PS="$(cat <<'PS'
$serverAuth = '1.3.6.1.5.5.7.3.1';
$distrusted = New-Object 'System.Collections.Generic.HashSet[string]';
foreach ($store in 'Cert:\LocalMachine\Disallowed', 'Cert:\CurrentUser\Disallowed') {
  if (Test-Path $store) {
    foreach ($bad in Get-ChildItem -Path $store) { $null = $distrusted.Add($bad.Thumbprint) }
  }
};
Get-ChildItem -Path Cert:\LocalMachine\Root, Cert:\CurrentUser\Root |
  Sort-Object -Property Thumbprint -Unique |
  Where-Object { -not $distrusted.Contains($_.Thumbprint) } |
  Where-Object {
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain;
    $chain.ChainPolicy.RevocationMode = 'NoCheck';
    $null = $chain.ChainPolicy.ApplicationPolicy.Add((New-Object System.Security.Cryptography.Oid $serverAuth));
    $trusted = $chain.Build($_);
    $chain.Dispose();
    $trusted
  } |
  ForEach-Object {
    $b64 = [Convert]::ToBase64String($_.RawData);
    '-----BEGIN CERTIFICATE-----';
    for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) };
    '-----END CERTIFICATE-----';
  }
PS
)"
CONTAINER_NAME="ares-agent"
UPDATER_CONTAINER_NAME="ares-updater"
VOLUME_NAME="ares-agent-data"
ONLINE_TIMEOUT=120
ONLINE_INTERVAL=3
# how long a freshly started updater must stay up before it counts as started (see start_updater).
UPDATER_SETTLE_SECONDS=5
# set by start_updater when the updater cannot update the agent; reported after the summary.
AUTOUPDATE_FAILED=false
AUTOUPDATE_REASON=""
AUTOUPDATE_ADVICE=""
# The exit status of an install whose agent is running but whose updater cannot update it. Not 1,
# which means the agent itself did not install, so automation can tell the two apart.
EXIT_NO_AUTOUPDATE=3
# Asks the engine for /_ping through the socket exactly as the updater will use it. python and
# httpx are what the updater image runs on, in every version, so this needs nothing added to it.
ENGINE_PING='import sys, httpx
try:
    httpx.Client(transport=httpx.HTTPTransport(uds="/var/run/docker.sock"), base_url="http://engine", timeout=5).get("/_ping").raise_for_status()
except Exception as exc:
    print(f"{type(exc).__name__}: {exc}")
    sys.exit(1)'
# rootful Podman's API socket, socket-activated by the system podman.socket unit.
PODMAN_ROOTFUL_SOCK="/run/podman/podman.sock"

if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' BOLD='' NC=''
fi

info()  { printf "${GREEN}[INFO]${NC}  %s\n" "$1"; }
warn()  { printf "${YELLOW}[WARN]${NC}  %s\n" "$1"; }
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

setup_persistence() {
    # Rootless Podman has no daemon, so a --restart policy is not enough on its own: without linger
    # the container is killed when the operator's login session ends, and the user podman-restart /
    # podman.socket services are what bring it back after a reboot and expose the engine socket to
    # the updater. Docker persists via its daemon; rootful Podman is setup_rootful_podman's.
    { [ "$IS_PODMAN" = true ] && [ "$(id -u)" -ne 0 ]; } || return 0
    step "Enabling rootless Podman persistence"
    if sudo loginctl enable-linger "$(id -un)"; then
        info "Enabled linger so the agent keeps running after you log out."
    else
        warn "Could not enable linger (needs sudo); the agent may stop when you log out."
    fi
    systemctl --user enable --now podman.socket podman-restart.service 2>/dev/null || true
    ENGINE_SOCK="${XDG_RUNTIME_DIR}/podman/podman.sock"
}

setup_rootful_podman() {
    # Rootful Podman is not Docker with another name: it has no daemon and no Docker socket, and
    # both used to be assumed here (ARES-1725).
    { [ "$IS_PODMAN" = true ] && [ "$(id -u)" -eq 0 ]; } || return 0
    step "Setting up rootful Podman"
    local out
    # With no daemon, --restart=always does not survive a reboot on its own; podman-restart starts
    # those containers at boot. Without it the agent goes offline at the host's first restart.
    if out="$(systemctl enable podman-restart.service 2>&1)"; then
        info "Enabled podman-restart.service so the agent comes back after a reboot."
    else
        warn "Could not enable podman-restart.service, so the agent will not restart after a reboot: $(first_error_line "$out")"
    fi
    [ -z "${ARES_DISABLE_AUTOUPDATE:-}" ] || return 0
    # /var/run/docker.sock exists only when podman-docker is installed AND the system podman.socket
    # is active, and a stock RHEL host has neither, so the updater used to be handed a path that
    # was not there: Podman refused the mount ("statfs /var/run/docker.sock: no such file or
    # directory"), the agent came up without its updater, and it never moved off the version it
    # was installed at. Podman's own API socket is activated by podman.socket, at every boot too.
    ENGINE_SOCK="$PODMAN_ROOTFUL_SOCK"
    # Enabled even when the socket file is already there: systemd leaves the file behind when the
    # unit is stopped or disabled, and a file nobody listens on is no socket at all. Idempotent.
    if out="$(systemctl enable --now podman.socket 2>&1)" && [ -S "$ENGINE_SOCK" ]; then
        info "Enabled podman.socket ($ENGINE_SOCK) for the auto-update companion."
    elif [ -S "$ENGINE_SOCK" ]; then
        warn "Could not enable podman.socket ($(first_error_line "$out")); using the socket already at $ENGINE_SOCK, which may not come back after a reboot."
    else
        warn "Could not enable podman.socket, which the auto-update companion needs: $(first_error_line "$out")"
    fi
}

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

socket_advice() {
    if [ "$IS_PODMAN" = true ] && [ "$(id -u)" -eq 0 ]; then
        printf '%s' "Enable Podman's API socket with 'systemctl enable --now podman.socket', then re-run this installer."
    elif [ "$IS_PODMAN" = true ]; then
        printf '%s' "Enable Podman's API socket with 'systemctl --user enable --now podman.socket', then re-run this installer."
    else
        printf '%s' "Check that $ENGINE_SOCK is the running engine's socket, then re-run this installer."
    fi
}

autoupdate_failed() {
    # A flag of its own rather than "the reason is non-empty": an engine that fails with no output
    # must still be reported as a failure.
    AUTOUPDATE_FAILED=true
    AUTOUPDATE_REASON="$1"
    AUTOUPDATE_ADVICE="$2"
}

resolve_token() {
    # Precedence: positional argument, then ARES_TOKEN env, then interactive prompt.
    TOKEN="${1:-${ARES_TOKEN:-}}"
    if [ -z "$TOKEN" ] && [ -t 0 ]; then
        printf "Paste your registration token (from the dashboard, Settings -> Agents): "
        read -r TOKEN
    fi
    if [ -z "$TOKEN" ]; then
        error "No registration token provided. Pass it as ARES_TOKEN=... or as the first argument."
        exit 1
    fi
}

replace_existing() {
    local name="$1"
    "$RUNTIME" ps -a --format '{{.Names}}' | grep -q "^${name}$" || return 0
    warn "A container named '${name}' already exists; replacing it (the data volume is kept)."
    "$RUNTIME" rm -f "$name" >/dev/null 2>&1 || true
}

reset_state() {
    # Opt-in hard reset: throw away the agent's stored identity so the next start enrolls from
    # scratch. Deliberately not the default. Keeping the volume across a re-install is what lets
    # an agent survive being recreated, and the agent now re-enrolls on its own when it is handed
    # a registration token it was not minted from. This is the escape hatch for the one case it
    # cannot fix by itself: the supplied token is already spent, and the operator wants this host
    # to become a new agent regardless.
    [ -n "${ARES_RESET:-}" ] || return 0
    step "Discarding the stored agent identity (ARES_RESET)"
    # Both containers first: the updater mounts the same volume read-only, and the engine refuses
    # to remove a volume any container still references, however stopped it is.
    # ...and the updater's half-made replacement, if a failed swap left one: it mounts the volume too.
    # so do the two an interrupted updater handoff can leave (its successor, and itself stepped aside).
    "$RUNTIME" rm -f "$CONTAINER_NAME" "$UPDATER_CONTAINER_NAME" "${CONTAINER_NAME}-next" \
        "${UPDATER_CONTAINER_NAME}-next" "${UPDATER_CONTAINER_NAME}-old" >/dev/null 2>&1 || true
    if ! "$RUNTIME" volume inspect "$VOLUME_NAME" >/dev/null 2>&1; then
        info "There was no '${VOLUME_NAME}' volume; this host enrolls from scratch anyway."
        return 0
    fi
    # Fail loudly rather than carry on: continuing here would start the agent on the very
    # identity the operator just asked to be rid of, which is the failure this flag exists for.
    if ! "$RUNTIME" volume rm "$VOLUME_NAME" >/dev/null 2>&1; then
        error "Could not remove the data volume '${VOLUME_NAME}'; something else still uses it."
        error "Find it with: $RUNTIME ps -a --filter volume=${VOLUME_NAME}"
        exit 1
    fi
    warn "Discarded '${VOLUME_NAME}'. The agent enrolls as a new agent and loses its old identity."
}

# Echo this host's CA directory, or nothing when there is none to hand over.
#
# A network that inspects TLS terminates every outbound connection and re-signs it with its own
# root, which a container has no reason to trust. The host does, though: the customer's IT had to
# make it trusted there or nothing on the machine could browse. So we hand the container the
# host's own store and the whole problem disappears with nothing for the operator to configure.
#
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

# print every root Windows trusts for TLS server authentication, as PEM, through WSL's interop.
windows_roots_pem() {
    local shell
    shell="$(command -v powershell.exe || command -v "$WINDOWS_POWERSHELL" || true)"
    [ -n "$shell" ] || return 1
    timeout "$WINDOWS_ROOTS_TIMEOUT" "$shell" -NoProfile -NonInteractive \
        -Command "${WINDOWS_ROOTS_PS//$'\n'/ }" 2>/dev/null | tr -d '\r'
}

# On WSL, cosign and the agent reach the network through Docker Desktop's VM and trust only the
# public roots, so an inspecting proxy fails every check even though Windows trusts its root (it
# has to, or nothing on the machine could browse). This hands them the roots Windows trusts, which
# is what host_ca_dir does for a Linux host, and needs nothing from the operator. It only runs
# after a check failed on an untrusted certificate, so an install that works today runs unchanged.
#
# The roots go in a volume rather than a bind mount: a volume lives with the engine, so it is
# there whenever the engine restarts the agent, while a file in the distro is only there while
# the distro runs.
adopt_windows_roots() {
    local report="$1"
    [ "$PLATFORM" = "wsl" ] || return 1
    [ -z "$EXTRA_CA_VOLUME" ] || return 1
    case "$report" in
        *"signed by unknown authority"*) ;;
        *) return 1 ;;
    esac
    if ! store_windows_roots; then
        case "$WINDOWS_ROOTS_STATUS" in
            unreadable) warn "This network inspects TLS, and the root certificates Windows trusts could not be read." ;;
            none) warn "This network inspects TLS, and Windows trusts no root for TLS server authentication." ;;
            *) warn "This network inspects TLS, and the engine would not store the roots Windows trusts in the $CA_VOLUME_NAME volume." ;;
        esac
        return 1
    fi
    EXTRA_CA_VOLUME="$CA_VOLUME_NAME"
    info "This network inspects TLS. Checking again with the root certificates Windows trusts."
}

# A SNAPSHOT IS ONLY RIGHT ON THE DAY IT WAS TAKEN. The stored copy used to be rewritten only when
# a later install again failed a check on an untrusted certificate, so a root the customer revoked
# stayed an anchor for as long as the deployment ran. Every install now rewrites it first, which
# makes re-running the installer the bounded operator action that propagates a revocation. Each
# outcome gets its own line, because "Windows trusts nothing" and "Windows could not be asked"
# send an operator to very different places.
resync_windows_roots() {
    [ "$PLATFORM" = "wsl" ] || return 0
    "$RUNTIME" volume inspect "$CA_VOLUME_NAME" >/dev/null 2>&1 || return 0
    step "Re-reading the root certificates Windows trusts"
    store_windows_roots || true
    case "$WINDOWS_ROOTS_STATUS" in
        stored) info "Replaced the stored copy with the roots Windows trusts today." ;;
        none) warn "Windows reports no roots for TLS server authentication, so the stored copy now holds none." ;;
        unreadable) warn "Windows could not be asked which roots it trusts, so the stored copy is still the one an earlier install took." ;;
        *) warn "The engine would not rewrite the $CA_VOLUME_NAME volume, so it still holds the roots an earlier install stored." ;;
    esac
}

# Read the roots Windows trusts and put them in the volume, replacing whatever is there. Both
# callers above want the same five steps and differ only in what they say afterwards, so the steps
# live here and WINDOWS_ROOTS_STATUS says which of four things happened:
#
#   stored       the volume now holds the roots Windows trusts
#   none         Windows answered, and trusts none for TLS server authentication
#   unreadable   Windows could not be asked at all: no interop, or the read timed out
#   refused      the engine would not write the volume
#
# Returns 0 only for `stored`. An empty answer still REPLACES the stored copy, because keeping it
# is keeping exactly the trust this exists to drop; a read that never reached Windows leaves it
# alone, because a slow PowerShell is not a revocation.
store_windows_roots() {
    local roots pem rc=0
    WINDOWS_ROOTS_STATUS=""
    if ! roots="$(windows_roots_pem)"; then
        WINDOWS_ROOTS_STATUS="unreadable"
        return 1
    fi
    pem="$(mktemp)"
    printf '%s\n' "$roots" > "$pem"
    # the agent runs unprivileged, and these are public certificates
    chmod 644 "$pem"
    if ! seed_ca_volume "$pem"; then
        WINDOWS_ROOTS_STATUS="refused"
        rc=1
    elif grep -q -e '-----BEGIN CERTIFICATE-----' "$pem"; then
        WINDOWS_ROOTS_STATUS="stored"
    else
        WINDOWS_ROOTS_STATUS="none"
        rc=1
    fi
    rm -f "$pem"
    return "$rc"
}

# copy a PEM file into the roots volume, replacing what an earlier install left there. It goes in
# through a container that is created and never started, from the pinned cosign image, because
# nothing else is trusted yet at this point.
seed_ca_volume() {
    local pem="$1" seed copied=0
    "$RUNTIME" volume create "$CA_VOLUME_NAME" >/dev/null || return 1
    seed="$("$RUNTIME" create -v "$CA_VOLUME_NAME:$EXTRA_CA_MOUNT" "$COSIGN_IMAGE")" || return 1
    "$RUNTIME" cp "$pem" "$seed:$EXTRA_CA_MOUNT/$CA_FILE_NAME" >/dev/null || copied=$?
    "$RUNTIME" rm -f "$seed" >/dev/null 2>&1 || true
    return "$copied"
}

# Both images, before either one is started. Fail-closed: an unverified updater would be root on
# this host with the engine socket, so there is no proceed-anyway flag.
verify_images() {
    step "Verifying the published images"
    local which
    for which in IMAGE UPDATER_IMAGE; do
        local ref="${!which}" verified
        if [ "$which" = "UPDATER_IMAGE" ] && [ -n "${ARES_DISABLE_AUTOUPDATE:-}" ]; then
            continue
        fi
        # verify_image reports on its stdout, which this captures: print what it said, or the
        # operator never sees why. A failure on WSL behind an inspecting proxy gets one more try,
        # with the roots Windows trusts; the report is then the second attempt's.
        if ! verified="$(verify_image "$ref")" \
            && ! { adopt_windows_roots "$verified" && verified="$(verify_image "$ref")"; }; then
            error "Could not verify $ref against the Ares publisher. Nothing has been started."
            [ -z "$verified" ] || printf '%s\n' "$verified"
            exit 1
        fi
        # run the digest, not the tag: repointing it after this check cannot change what starts.
        printf -v "$which" '%s' "$verified"
        info "Verified ${ref}"
    done
}

start_container() {
    step "Starting the agent"
    replace_existing "$CONTAINER_NAME"
    # A replacement an older updater created and could not start (Podman on cgroup v2) carries
    # restart=always, so podman-restart would try it at boot beside the agent. Never wanted here.
    "$RUNTIME" rm -f "${CONTAINER_NAME}-next" >/dev/null 2>&1 || true

    local run_args=(-d --name "$CONTAINER_NAME" -e "ARES_TOKEN=$TOKEN")

    # On native Linux run on the host network so the agent sees the real interfaces and auto-scopes
    # the LAN with no extra config. Docker Desktop (macOS/Windows/WSL) runs Linux containers in a VM
    # where host networking would bind to that VM, not the machine, so we stay on bridge there: the
    # agent still enrolls and comes online (the LAN is scanned from a Linux host).
    if [ "$PLATFORM" = "linux" ]; then
        run_args+=(--network host)
    fi

    local var
    for var in ARES_URL ARES_NETWORKS ARES_AGENT_NAME ARES_INSECURE ARES_SCAN_SCOPE ARES_CA_BUNDLE \
               ARES_HOST_ALIASES; do
        [ -n "${!var:-}" ] && run_args+=(-e "$var=${!var}")
    done
    # Trust whatever this host trusts, so a TLS-inspecting network needs no configuration.
    local ca_dir
    ca_dir="$(host_ca_dir)"
    if [ -n "$ca_dir" ]; then
        run_args+=(-v "$ca_dir:/host-ca:ro")
    fi
    # the roots Windows trusts, when verification needed them: the agent reaches Ares through the
    # same inspecting proxy. The updater keeps this mount when it re-creates the agent.
    if [ -n "$EXTRA_CA_VOLUME" ]; then
        run_args+=(-v "$EXTRA_CA_VOLUME:$EXTRA_CA_MOUNT:ro")
    fi
    # Resolve whatever this host resolves, for the same reason we trust what it trusts. A container
    # gets docker's own /etc/hosts even under --network host (host networking shares the network
    # namespace, not the mount namespace), so a name someone pinned on the machine is invisible to
    # the agent -- and "I added it to /etc/hosts and nothing changed" is a genuinely hard afternoon
    # to debug. Mounted read-only and re-read on change, so a later edit needs no recreate.
    #
    # Linux only, exactly like host_ca_dir: on Docker Desktop the container runs in a VM whose
    # /etc/hosts is not the Mac's or Windows', and bind-mounting a host system path there needs
    # file-sharing permission we should not demand of a dev machine (it would fail the run).
    if [ "$PLATFORM" = "linux" ] && [ -r /etc/hosts ]; then
        run_args+=(-v "/etc/hosts:/host-hosts:ro")
    fi
    # Extra resolvers, for a host whose own resolver cannot answer an internal name.
    if [ -n "${ARES_DNS:-}" ]; then
        local dns
        for dns in ${ARES_DNS//,/ }; do
            run_args+=(--dns "$dns")
        done
    fi
    # --restart=always pairs with the persistence set up for each engine (the daemon on Docker,
    # linger + podman-restart on rootless Podman, podman-restart on rootful Podman), so the agent
    # comes back after logout and reboot.
    run_args+=(-v "${VOLUME_NAME}:/data" --restart=always)

    # $IMAGE is the verified digest by now (verify_images rewrote it), so what starts here is the
    # exact artifact the publisher signed.
    if ! "$RUNTIME" run "${run_args[@]}" "$IMAGE" >/dev/null; then
        error "Failed to start the container. Try: $RUNTIME pull $IMAGE"
        exit 1
    fi
    info "Container started."
}

start_updater() {
    if [ -n "${ARES_DISABLE_AUTOUPDATE:-}" ]; then
        info "Auto-update disabled (ARES_DISABLE_AUTOUPDATE set); the agent will not self-update."
        return 0
    fi
    step "Starting the auto-update companion"
    replace_existing "$UPDATER_CONTAINER_NAME"
    # an updater moving itself runs a successor beside it for a few seconds (ares-updater-next, then
    # the old one as ares-updater-old). An install that lands in that window must not leave either
    # behind next to the updater it starts.
    "$RUNTIME" rm -f "${UPDATER_CONTAINER_NAME}-next" "${UPDATER_CONTAINER_NAME}-old" >/dev/null 2>&1 || true
    # Only the updater touches the engine socket; it recreates the agent on a new, cosign-verified
    # image when the dashboard marks a release current (the signer identity is baked into the image).
    # ENGINE_SOCK is the Docker socket, or the Podman one (rootless: setup_persistence, rootful:
    # setup_rootful_podman).
    # The updater needs the host CAs too: cosign has to reach the registry and the Sigstore log
    # through the same inspecting proxy, and it fails closed when it cannot verify a signature.
    local updater_args=(-d --name "$UPDATER_CONTAINER_NAME")
    updater_args+=(-e "ARES_UPDATE_CONTAINER=$CONTAINER_NAME")
    updater_args+=(-v "${VOLUME_NAME}:/data:ro")
    updater_args+=(-v "${ENGINE_SOCK}:/var/run/docker.sock")
    # Under SELinux (enforcing by default on RHEL and Fedora) a container may not connect to the
    # engine socket, so the updater would start and then fail every check with "Permission
    # denied". Lifting the label confines nothing that matters here: whoever holds the engine
    # socket already holds the host. Docker and Podman both accept it where SELinux is off.
    updater_args+=(--security-opt label=disable)
    local ca_dir
    ca_dir="$(host_ca_dir)"
    if [ -n "$ca_dir" ]; then
        updater_args+=(-v "$ca_dir:/host-ca:ro")
    fi
    if [ -n "$EXTRA_CA_VOLUME" ]; then
        updater_args+=(-v "$EXTRA_CA_VOLUME:$EXTRA_CA_MOUNT:ro")
    fi
    # A deliberate, operator-driven rollback. The updater otherwise refuses to move the agent to
    # a release older than its own, because a signed-but-old image is still a downgrade attack.
    if [ -n "${ARES_UPDATE_ALLOW_DOWNGRADE:-}" ]; then
        updater_args+=(-e "ARES_UPDATE_ALLOW_DOWNGRADE=$ARES_UPDATE_ALLOW_DOWNGRADE")
    fi
    updater_args+=(--restart=always)

    # The agent runs either way, so this does not stop the install, but it is reported as a failure
    # in the summary and the exit status. It used to be one warning in the middle of the output,
    # followed by "Done", and a missing updater is invisible from the dashboard until the next
    # release, where it only reads as an agent that never arrived.
    local out rc=0
    out="$("$RUNTIME" run "${updater_args[@]}" "$UPDATER_IMAGE" 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
        case "$out" in
            *"$ENGINE_SOCK"* | *docker.sock* | *statfs*)
                autoupdate_failed "$(first_error_line "$out")" "$(socket_advice)" ;;
            *)
                autoupdate_failed "$(first_error_line "$out")" \
                    "If the image could not be pulled, try '$RUNTIME pull $UPDATER_IMAGE', then re-run this installer." ;;
        esac
        return 0
    fi
    # A crash on startup (a bad CA bundle, the wrong architecture) shows as a container that is not
    # running or has already been restarted.
    sleep "$UPDATER_SETTLE_SECONDS"
    if [ "$("$RUNTIME" inspect -f '{{.State.Running}} {{.RestartCount}}' "$UPDATER_CONTAINER_NAME" 2>/dev/null)" != "true 0" ]; then
        out="$("$RUNTIME" logs --tail 20 "$UPDATER_CONTAINER_NAME" 2>&1 || true)"
        autoupdate_failed "$(first_error_line "$out")" "Its log says more: $RUNTIME logs $UPDATER_CONTAINER_NAME"
        return 0
    fi
    # Running is not the same as able to update. The updater only uses the socket once an update is
    # queued, and logs an error rather than exiting when it cannot, so a socket it may not use
    # (SELinux, a file nobody listens on, the empty directory Docker makes for a missing source)
    # would sit there looking healthy. Ask the engine for /_ping through that socket, from inside.
    if ! out="$("$RUNTIME" exec "$UPDATER_CONTAINER_NAME" python -c "$ENGINE_PING" 2>&1)"; then
        autoupdate_failed "it cannot use the container engine through $ENGINE_SOCK: $(first_error_line "$out")" \
            "$(socket_advice)"
        return 0
    fi
    info "Auto-update companion started."
}

report_autoupdate_failure() {
    [ "$AUTOUPDATE_FAILED" = true ] || return 0
    printf "\n"
    error "Auto-update is NOT working on this host: the ares-updater companion cannot update the agent."
    error "  ${AUTOUPDATE_REASON:-no further detail from the engine}"
    error "The agent itself is installed, but it will stay on this version until this is fixed."
    error "$AUTOUPDATE_ADVICE"
    error "Re-running keeps this agent's identity. To install without auto-update, set ARES_DISABLE_AUTOUPDATE=1."
    exit "$EXIT_NO_AUTOUPDATE"
}

wait_until_online() {
    step "Waiting for the agent to come online"
    local elapsed=0 logs
    while [ "$elapsed" -lt "$ONLINE_TIMEOUT" ]; do
        if [ "$("$RUNTIME" inspect -f '{{.State.Status}}' "$CONTAINER_NAME" 2>/dev/null)" = "exited" ]; then
            error "The agent exited unexpectedly. Recent logs:"
            "$RUNTIME" logs --tail 20 "$CONTAINER_NAME" 2>&1
            exit 1
        fi
        logs="$("$RUNTIME" logs "$CONTAINER_NAME" 2>&1 || true)"
        case "$logs" in
            # Checked ahead of "Agent online", which is also in the log by now: the agent IS
            # online, just as the agent it already was. Reporting that as a success is exactly how
            # a re-install used to look like it had worked while the new agent sat at "Offline".
            *"Keeping the existing agent identity"*)
                printf "\n"
                error "This host stayed enrolled as the agent it already was: the token you supplied is already spent, so it could not enrol as a new one."
                error "Generate a fresh token in the dashboard (Settings -> Agents), or re-run this installer with ARES_RESET=1 to discard the stored identity first."
                warn  "Nothing was taken down - the existing agent is still running and healthy."
                exit 1 ;;
            *"Agent online"*)
                printf "\n"
                case "$logs" in
                    *"Re-enrolled as a new agent"*)
                        info "This host was already enrolled; it has re-enrolled as the new agent, and the previous one goes offline." ;;
                esac
                case "$logs" in
                    *"differs from ARES_AGENT_NAME"*)
                        warn "Ares knows this agent by a different name than ARES_AGENT_NAME asked for. If you meant to install a new agent here, see: $RUNTIME logs $CONTAINER_NAME" ;;
                esac
                info "The agent is online."; return 0 ;;
            *"Registration token rejected"*)
                printf "\n"; error "The registration token was rejected (expired or already used). Generate a fresh one in the dashboard."; exit 1 ;;
            *"Refusing to start"*)
                printf "\n"; error "The agent refused to start. Recent logs:"; "$RUNTIME" logs --tail 20 "$CONTAINER_NAME" 2>&1; exit 1 ;;
        esac
        printf "  waiting... %ds/%ds   \r" "$elapsed" "$ONLINE_TIMEOUT"
        sleep "$ONLINE_INTERVAL"
        elapsed=$((elapsed + ONLINE_INTERVAL))
    done
    printf "\n"
    warn "The agent did not report online within ${ONLINE_TIMEOUT}s. It may still be retrying."
    warn "Follow its progress with: docker logs -f $CONTAINER_NAME"
}

print_summary() {
    printf "\n"
    info "Done. The agent now appears in your Ares dashboard under Settings -> Agents."
    printf "\n"
    info "Useful commands:"
    info "  $RUNTIME logs -f ares-agent     follow the agent's logs"
    info "  $RUNTIME restart ares-agent     restart the agent"
    info "  $RUNTIME rm -f ares-agent       stop and remove it (the data volume is kept)"
    if [ -z "${ARES_DISABLE_AUTOUPDATE:-}" ]; then
        info "  $RUNTIME logs -f ares-updater   follow the auto-update companion"
    fi
    printf "\n"
    info "Re-running this installer keeps the agent's identity. To make this host a *new* agent,"
    info "re-run it with a fresh token, or with ARES_RESET=1 to discard the stored identity."
}

main() {
    printf "\n${BOLD}Ares Docker Agent - Bootstrap${NC}\n================================\n"
    detect_platform
    check_runtime
    resolve_token "$@"
    setup_persistence
    setup_rootful_podman
    # before reset_state, which destroys this host's agent identity, and well before start_updater
    # hands anything the engine socket. Verification can now fail on a host that cannot reach
    # ghcr.io, Fulcio or Rekor, and failing *after* ARES_RESET=1 had already deleted the volume
    # would leave the host with no agent and no identity to go back to.
    # before verify_images, so the check that follows is made against the roots Windows trusts NOW
    # rather than against a copy an earlier install took
    resync_windows_roots
    verify_images
    reset_state
    start_container
    start_updater
    wait_until_online
    print_summary
    report_autoupdate_failure
}

main "$@"
