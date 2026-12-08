#!/usr/bin/env bash
# =============================================================================
# Read the roots Windows trusts the way the installer does on WSL, and check what comes back.
#
# bootstrap.sh's adopt_windows_roots hands cosign, the agent and the updater the roots Windows
# trusts when a network inspects TLS. They are read by one line of PowerShell started through
# WSL's interop (windows_roots_pem), and only a real Windows with WSL can say whether that line
# survives WSL's argument passing and prints certificates. A mistake there fails closed, on exactly
# the hosts the feature is for, so CI's windows-roots job runs this.
#
# Usage, inside a WSL distro:  bash scripts/e2e_windows_roots.sh
# =============================================================================
set -euo pipefail

BOOTSTRAP="$(cd "$(dirname "$0")" && pwd)/bootstrap.sh"

# the installer's own values and function, not copies of them
eval "$(grep -E '^(WINDOWS_POWERSHELL|WINDOWS_ROOTS_TIMEOUT)=' "$BOOTSTRAP")"
eval "$(sed -n '/^WINDOWS_ROOTS_PS=/,/^)"$/p' "$BOOTSTRAP")"
eval "$(sed -n '/^windows_roots_pem() {/,/^}/p' "$BOOTSTRAP")"

roots="$(mktemp)"
trap 'rm -f "$roots"' EXIT
windows_roots_pem > "$roots"

blocks="$(grep -c -e '-----BEGIN CERTIFICATE-----' "$roots" || true)"
echo "PowerShell printed $blocks certificate(s)"
if [ "$blocks" -eq 0 ]; then
    echo "FAIL: no certificates came back"
    exit 1
fi
if grep -q $'\r' "$roots"; then
    echo "FAIL: Windows line endings survived"
    exit 1
fi

# every block has to load, through the same OpenSSL reader the agent and the updater use
python3 - "$roots" "$blocks" <<'PY'
import ssl
import sys

path, blocks = sys.argv[1], int(sys.argv[2])
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=path)
# every certificate, not get_ca_certs(): a Windows root store also holds self-signed certificates
# that are not marked as CAs, and Windows trusts those as much as the rest
stats = context.cert_store_stats()
loaded = stats["x509"]
print(f"OpenSSL loaded {loaded} of {blocks} ({stats['x509_ca']} marked as CAs)")
if loaded != blocks:
    sys.exit("FAIL: not every certificate PowerShell printed loads")
PY
echo "PASS"
