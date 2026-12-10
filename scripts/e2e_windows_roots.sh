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

# =============================================================================
# AND BEING IN A Root STORE IS NOT THE SAME AS BEING TRUSTED.
#
# The export used to take membership of a Root store plus an empty or server-auth usage list as
# proof of trust, so a root Windows had been told to distrust came out and became an unconditional
# anchor for the agent's TLS. The reader now subtracts the Disallowed stores and puts every
# surviving root through Windows' own chain engine with server authentication as the application
# policy, which is the same verdict Windows gives a browser.
#
# Three throwaway roots in the CURRENT USER's stores, which needs no elevation:
#   ordinary     server-auth root, in Root            -> must come out
#   distrusted   in Root and in Disallowed            -> must not
#   wrong-purpose  code-signing EKU only, in Root     -> must not
#
# The third stands in for the all-purposes-disabled case as well: an administrator disabling every
# purpose writes an empty usage property, and the chain engine answers NotValidForUsage for that
# exactly as it does here. That is the reason the implementation asks the chain engine rather than
# reading the usage list itself, so one case proves the other.
# =============================================================================
SUBJECT_PREFIX='CN=ares-e2e-root-'
ps() {  # <one-line PowerShell, no double quote> -> its stdout
    timeout "$WINDOWS_ROOTS_TIMEOUT" "$PS_SHELL" -NoProfile -NonInteractive -Command "$1" 2>/dev/null | tr -d '\r'
}
PS_SHELL="$(command -v powershell.exe || command -v "$WINDOWS_POWERSHELL" || true)"
[ -n "$PS_SHELL" ] || { echo 'FAIL: no PowerShell to reach Windows with'; exit 1; }

cleanup_roots() {
    ps "foreach (\$s in 'Cert:\\CurrentUser\\Root', 'Cert:\\CurrentUser\\Disallowed', 'Cert:\\CurrentUser\\My') { if (Test-Path \$s) { Get-ChildItem -Path \$s | Where-Object { \$_.Subject -like '*ares-e2e-root-*' } | Remove-Item -Force -ErrorAction SilentlyContinue } }" >/dev/null || true
}
trap 'rm -f "$roots"; cleanup_roots' EXIT
cleanup_roots

mint() {  # <suffix> <extra New-SelfSignedCertificate arguments> -> the thumbprint
    ps "(New-SelfSignedCertificate -Subject '${SUBJECT_PREFIX}$1' -CertStoreLocation 'Cert:\\CurrentUser\\My' -KeyUsage CertSign,DigitalSignature -KeyExportPolicy NonExportable $2).Thumbprint"
}
place() {  # <thumbprint> <store leaf, e.g. Root>
    ps "Copy-Item -Path 'Cert:\\CurrentUser\\My\\$1' -Destination 'Cert:\\CurrentUser\\$2'" >/dev/null
}

echo '==> Minting three throwaway roots in the current user stores'
ORDINARY="$(mint ordinary "-TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.1'")"
DISTRUSTED="$(mint distrusted "-TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.1'")"
WRONG_PURPOSE="$(mint wrongpurpose "-TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.3'")"
for thumb in "$ORDINARY" "$DISTRUSTED" "$WRONG_PURPOSE"; do
    case "$thumb" in
        [0-9A-Fa-f]*) ;;
        *) echo "FAIL: could not mint a test root (got '$thumb')"; exit 1 ;;
    esac
    place "$thumb" Root
done
place "$DISTRUSTED" Disallowed
echo "    ordinary=$ORDINARY distrusted=$DISTRUSTED wrong-purpose=$WRONG_PURPOSE"

echo '==> Reading the stores again, the way the installer does'
again="$(mktemp)"
trap 'rm -f "$roots" "$again"; cleanup_roots' EXIT
windows_roots_pem > "$again"

python3 - "$again" "$ORDINARY" "$DISTRUSTED" "$WRONG_PURPOSE" <<'PY'
import hashlib
import ssl
import sys

path, ordinary, distrusted, wrong_purpose = sys.argv[1:5]
blocks = []
current = []
for line in open(path, encoding='ascii', errors='replace'):
    if line.startswith('-----BEGIN CERTIFICATE-----'):
        current = []
    elif line.startswith('-----END CERTIFICATE-----'):
        blocks.append('-----BEGIN CERTIFICATE-----\n' + ''.join(current) + '-----END CERTIFICATE-----\n')
    elif current is not None:
        current.append(line)

# a Windows thumbprint is the SHA-1 of the DER, upper case and unseparated
emitted = {hashlib.sha1(ssl.PEM_cert_to_DER_cert(block)).hexdigest().upper() for block in blocks}
print(f'the reader emitted {len(emitted)} certificate(s)')

failures = []
if ordinary.upper() not in emitted:
    failures.append('an ordinary server-auth root in Root was NOT emitted')
if distrusted.upper() in emitted:
    failures.append('a root that is also in Disallowed WAS emitted')
if wrong_purpose.upper() in emitted:
    failures.append('a root Windows does not accept for server authentication WAS emitted')
for failure in failures:
    print('FAIL: ' + failure)
sys.exit(1 if failures else 0)
PY
echo "PASS"
