#!/usr/bin/env bash
# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# The release refuses a Depos version that crates.io does not have, without
# the network: a stub cargo answers `cargo info` for one published version.
set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STUB_DIR="$(mktemp -d)"
trap 'rm -rf "${STUB_DIR}"' EXIT

cat > "${STUB_DIR}/cargo" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == info && "$2" == --quiet && "$3" == depos@0.5.8 ]] && exit 0
echo "error: could not find \`$3\` in registry" >&2
exit 101
STUB
chmod +x "${STUB_DIR}/cargo"
PATH="${STUB_DIR}:${PATH}"

# shellcheck source=depos_release_check.sh
source "${TOOLS_DIR}/depos_release_check.sh"

require_published_depos_version 0.5.8 || { echo "FAIL: a published version was refused"; exit 1; }

if message="$(require_published_depos_version 999.0.0 2>&1)"
then
   echo "FAIL: an unpublished version was accepted"
   exit 1
fi
[[ "${message}" == *"depos 999.0.0 is not on crates.io; publish Depos 999.0.0 first"* ]] ||
   { echo "FAIL: refusal does not name the version: ${message}"; exit 1; }

if require_published_depos_version "" 2>/dev/null
then
   echo "FAIL: an empty version was accepted"
   exit 1
fi
echo "PASS: prodigy_sdk_release_depos_check"
