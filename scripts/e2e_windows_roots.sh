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
# anchor for the agent's TLS. The reader now subtracts both Disallowed stores and puts every
# surviving root through Windows' own chain engine with server authentication as the application
# policy, which is the same verdict Windows gives a browser.
#
# Three throwaway roots, minted here and installed in LocalMachine\Root:
#   ordinary       server-auth EKU            -> must come out
#   distrusted     also in Disallowed         -> must not
#   wrongpurpose   code-signing EKU only      -> must not
#
# LocalMachine rather than CurrentUser because adding to a CurrentUser Root store raises a consent
# dialog, and a dialog cannot be answered from -NonInteractive. The LocalMachine store takes an
# administrator's write silently, which is what a CI runner has; where it does not, see
# no_root_checks below for what happens then.
#
# The third root stands in for the all-purposes-disabled case too: disabling every purpose writes
# an empty usage property, and the chain engine answers NotValidForUsage for that exactly as it
# does for the wrong EKU. Asking the chain engine rather than reading the usage list is what makes
# one case prove the other.
# =============================================================================
PS_SHELL="$(command -v powershell.exe || command -v "$WINDOWS_POWERSHELL" || true)"
[ -n "$PS_SHELL" ] || { echo 'FAIL: no PowerShell to reach Windows with'; exit 1; }
ps_err="$(mktemp)"
again="$(mktemp)"
SUBJECT_MARK='ares-e2e-root'

cleanup_roots() {
    "$PS_SHELL" -NoProfile -NonInteractive -Command "foreach (\$n in 'My','Root','Disallowed') { \$s = New-Object System.Security.Cryptography.X509Certificates.X509Store \$n,'LocalMachine'; try { \$s.Open('ReadWrite'); foreach (\$c in @(\$s.Certificates | Where-Object { \$_.Subject -like '*$SUBJECT_MARK*' })) { \$s.Remove(\$c) } } catch { } finally { \$s.Close() } }" >/dev/null 2>&1 || true
}
trap 'rm -f "$roots" "$ps_err" "$again"; cleanup_roots' EXIT

run_ps() {  # <one-line PowerShell, no double quote> -> its stdout; stderr lands in $ps_err
    local out rc
    set +e
    out="$(timeout "$WINDOWS_ROOTS_TIMEOUT" "$PS_SHELL" -NoProfile -NonInteractive -Command "$1" 2>"$ps_err")"
    rc=$?
    set -e
    printf '%s' "$out" | tr -d '\r'
    return "$rc"
}

# Writing LocalMachine\Root needs an administrator, which CI's runner is and a developer's shell
# may not be. Where the roots cannot be minted or placed, say so and stop - but in CI say it
# loudly: a runner that cannot write the store is exactly the setup these checks are for, and a
# green run that silently skipped them is what let the old export survive review in the first
# place. .github/workflows/tests.yml sets E2E_REQUIRE_ROOT_CHECKS=1 for that reason.
REQUIRE_ROOT_CHECKS="${E2E_REQUIRE_ROOT_CHECKS:-0}"

# <why> -> stop, having said the Root-store checks did not run
no_root_checks() {
    echo "The Root-store checks did NOT run: $1."
    echo "      PowerShell said:"
    sed 's/^/        /' "$ps_err" | head -20
    if [ "$REQUIRE_ROOT_CHECKS" = 1 ]; then
        echo "FAIL: E2E_REQUIRE_ROOT_CHECKS is set, so these checks are not optional here."
        exit 1
    fi
    echo "Done: the read-and-load checks ran, the Root-store checks did not."
    exit 0
}

cleanup_roots
echo '==> Minting three throwaway roots and installing them in LocalMachine\Root'
# -TextExtension sets the EKU; CA=true makes each a root rather than a leaf. The certificate goes
# into My first because New-SelfSignedCertificate writes the private key there, then into Root.
mint() {  # <suffix> <EKU oid> -> the thumbprint
    run_ps "(New-SelfSignedCertificate -Subject 'CN=${SUBJECT_MARK}-$1' -CertStoreLocation 'Cert:\\LocalMachine\\My' -KeyUsage CertSign,CRLSign,DigitalSignature -TextExtension @('2.5.29.19={text}CA=true','2.5.29.37={text}$2')).Thumbprint"
}
place() {  # <thumbprint> <store leaf>
    run_ps "\$c = Get-Item 'Cert:\\LocalMachine\\My\\$1'; \$s = New-Object System.Security.Cryptography.X509Certificates.X509Store '$2','LocalMachine'; \$s.Open('ReadWrite'); \$s.Add(\$c); \$s.Close(); 'placed'"
}

SERVER_AUTH='1.3.6.1.5.5.7.3.1'
CODE_SIGNING='1.3.6.1.5.5.7.3.3'
ORDINARY="$(mint ordinary "$SERVER_AUTH")" || no_root_checks "Windows would not mint a test certificate"
DISTRUSTED="$(mint distrusted "$SERVER_AUTH")" || no_root_checks "Windows would not mint a test certificate"
WRONGPURPOSE="$(mint wrongpurpose "$CODE_SIGNING")" || no_root_checks "Windows would not mint a test certificate"
for thumb in "$ORDINARY" "$DISTRUSTED" "$WRONGPURPOSE"; do
    case "$thumb" in
        [0-9A-Fa-f][0-9A-Fa-f]*) ;;
        *) no_root_checks "minting a test certificate produced no thumbprint ('$thumb')" ;;
    esac
    [ "$(place "$thumb" Root)" = placed ] || no_root_checks "Windows would not install a test root"
done
[ "$(place "$DISTRUSTED" Disallowed)" = placed ] || no_root_checks "Windows would not distrust a test root"
echo "    ordinary=$ORDINARY distrusted=$DISTRUSTED wrongpurpose=$WRONGPURPOSE"

echo '==> Reading the stores again, the way the installer does'
windows_roots_pem > "$again"

python3 - "$again" "$ORDINARY" "$DISTRUSTED" "$WRONGPURPOSE" <<'PY'
import hashlib
import ssl
import sys

path, ordinary, distrusted, wrongpurpose = (a.upper() for a in sys.argv[1:5])
blocks, current = [], []
for line in open(sys.argv[1], encoding='ascii', errors='replace'):
    if line.startswith('-----BEGIN CERTIFICATE-----'):
        current = []
    elif line.startswith('-----END CERTIFICATE-----'):
        blocks.append('-----BEGIN CERTIFICATE-----\n' + ''.join(current) + '-----END CERTIFICATE-----\n')
    else:
        current.append(line)

# a Windows thumbprint is the SHA-1 of the DER, upper case and unseparated
emitted = {hashlib.sha1(ssl.PEM_cert_to_DER_cert(b)).hexdigest().upper() for b in blocks}
print(f'the reader emitted {len(emitted)} certificate(s)')

failures = []
if ordinary not in emitted:
    failures.append('an ordinary server-auth root in Root was NOT emitted')
if distrusted in emitted:
    failures.append('a root that is also in Disallowed WAS emitted')
if wrongpurpose in emitted:
    failures.append('a root Windows does not accept for server authentication WAS emitted')
for failure in failures:
    print('FAIL: ' + failure)
sys.exit(1 if failures else 0)
PY
echo "PASS"
