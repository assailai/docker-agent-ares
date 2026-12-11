#!/bin/sh
# =============================================================================
# Ares Docker Agent - read the release this tree is
# =============================================================================
# agent/__version__.py is the one place the version lives, and this is the one thing that parses
# it. The same sed expression used to be written out in both release workflows, in the signing
# step, in the e2e check and in the updater image build, which is five copies of the parser that
# decides what a release is called.
#
#   scripts/read-version.sh            the working tree's agent/__version__.py
#   scripts/read-version.sh <path>     that file
#   scripts/read-version.sh <commit>   agent/__version__.py as of that commit
#
# Prints the version, or prints nothing and exits 1 when there is none to read - which is what
# every caller already treats as "could not parse".
# =============================================================================
set -eu

VERSION_FILE="agent/__version__.py"
what="${1:-$VERSION_FILE}"
body=""

if [ -f "$what" ]; then
    body="$(cat "$what")"
elif ! body="$(git show "${what}:${VERSION_FILE}" 2>/dev/null)"; then
    exit 1
fi

version="$(printf '%s\n' "$body" | sed -n 's/^__version__ = "\(.*\)"$/\1/p')"
[ -n "$version" ] || exit 1
printf '%s\n' "$version"
