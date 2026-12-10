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
# What is proven here is the half only a real Windows can answer: take a root the reader just
# emitted, tell Windows to distrust it, read again, and it must be gone. That is the regression
# itself, and it needs ONE store write, into Disallowed, which is not the write Windows puts a
# consent dialog in front of. Adding to a Root store is, and a dialog cannot be answered from
# -NonInteractive, which is why nothing here mints a certificate and installs it as a root.
#
# The chain-engine half (a root held for a purpose that is not server authentication, and the
# all-purposes-disabled case it stands in for) is pinned in tests/test_wsl_roots.py against the
# PowerShell the installer actually runs, since it needs no Windows to read.
# =============================================================================
PS_SHELL="$(command -v powershell.exe || command -v "$WINDOWS_POWERSHELL" || true)"
[ -n "$PS_SHELL" ] || { echo 'FAIL: no PowerShell to reach Windows with'; exit 1; }
ps_err="$(mktemp)"
trap 'rm -f "$roots" "$ps_err"' EXIT

ps() {  # <one-line PowerShell, no double quote> -> its stdout; stderr lands in $ps_err
    local out rc
    set +e
    out="$(timeout "$WINDOWS_ROOTS_TIMEOUT" "$PS_SHELL" -NoProfile -NonInteractive -Command "$1" 2>"$ps_err")"
    rc=$?
    set -e
    printf '%s' "$out" | tr -d '\r'
    return "$rc"
}

# A thumbprint is the SHA-1 of the DER, upper case and unseparated, which is how Windows names a
# certificate in its stores. Taking the LAST block keeps the choice away from the first entries,
# which is where a store tends to hold its oldest and most load-bearing roots.
picked="$(python3 - "$roots" <<'PY'
import hashlib
import ssl
import sys

blocks, current = [], []
for line in open(sys.argv[1], encoding='ascii', errors='replace'):
    if line.startswith('-----BEGIN CERTIFICATE-----'):
        current = []
    elif line.startswith('-----END CERTIFICATE-----'):
        blocks.append('-----BEGIN CERTIFICATE-----\n' + ''.join(current) + '-----END CERTIFICATE-----\n')
    else:
        current.append(line)
prints = [hashlib.sha1(ssl.PEM_cert_to_DER_cert(b)).hexdigest().upper() for b in blocks]
# the count is the DISTINCT one, which is what the reader is asked for and what the second read
# is compared against: a raw block count would make a duplicate look like a missing certificate
print(prints[-1], len(set(prints)))
PY
)"
victim="${picked%% *}"
before="${picked##* }"
case "$victim:$before" in
    [0-9A-F][0-9A-F]*:[0-9]*) ;;
    *) echo "FAIL: could not pick a root to distrust (got '$picked')"; exit 1 ;;
esac
echo "==> Telling Windows to distrust one root the reader emitted ($victim)"

undistrust() {
    ps "\$s = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Disallowed','CurrentUser'; \$s.Open('ReadWrite'); foreach (\$c in @(\$s.Certificates | Where-Object { \$_.Thumbprint -eq '$victim' })) { \$s.Remove(\$c) }; \$s.Close()" >/dev/null 2>&1 || true
}

added=""
added="$(ps "\$t = '$victim'; \$c = \$null; foreach (\$store in 'Cert:\\LocalMachine\\Root', 'Cert:\\CurrentUser\\Root') { if (-not \$c -and (Test-Path \$store)) { \$c = @(Get-ChildItem -Path \$store | Where-Object { \$_.Thumbprint -eq \$t })[0] } }; if (-not \$c) { throw 'the emitted root is in neither Root store' }; \$s = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Disallowed','CurrentUser'; \$s.Open('ReadWrite'); \$s.Add(\$c); \$s.Close(); 'added'")" || true

if [ "$added" != "added" ]; then
    echo "SKIP: Windows would not let this run distrust a root, so the Disallowed half was NOT checked."
    echo "      PowerShell said:"
    sed 's/^/        /' "$ps_err" | head -20
    echo "PASS (read and load only)"
    exit 0
fi
trap 'rm -f "$roots" "$ps_err"; undistrust' EXIT

echo '==> Reading the stores again, the way the installer does'
again="$(mktemp)"
trap 'rm -f "$roots" "$ps_err" "$again"; undistrust' EXIT
windows_roots_pem > "$again"

python3 - "$again" "$victim" "$before" <<'PY'
import hashlib
import ssl
import sys

path, victim, before = sys.argv[1], sys.argv[2], int(sys.argv[3])
blocks, current = [], []
for line in open(path, encoding='ascii', errors='replace'):
    if line.startswith('-----BEGIN CERTIFICATE-----'):
        current = []
    elif line.startswith('-----END CERTIFICATE-----'):
        blocks.append('-----BEGIN CERTIFICATE-----\n' + ''.join(current) + '-----END CERTIFICATE-----\n')
    else:
        current.append(line)

emitted = {hashlib.sha1(ssl.PEM_cert_to_DER_cert(b)).hexdigest().upper() for b in blocks}
print(f'the reader emitted {len(emitted)} certificate(s), {before} before the root was distrusted')

failures = []
if victim in emitted:
    failures.append('a root Windows has been told to distrust is STILL exported as an anchor')
# exactly one fewer, so this cannot pass by the reader having quietly stopped emitting anything
if len(emitted) != before - 1:
    failures.append(f'expected {before - 1} certificates after distrusting one, got {len(emitted)}')
for failure in failures:
    print('FAIL: ' + failure)
sys.exit(1 if failures else 0)
PY
echo "PASS"
