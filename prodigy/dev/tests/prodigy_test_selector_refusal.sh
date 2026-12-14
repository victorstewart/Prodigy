#!/bin/bash
# usage: prodigy_test_selector_refusal.sh <unit binary> [value variable]
#
# A unit given a selector it does not know must exit non-zero before any test
# runs (tests/test_selector.h). Checks both an unknown value of the unit's
# value variable and an unknown PRODIGY_*_ONLY flag: each must exit 2 and print
# only the refusal and the list of valid selectors.
set -u
unit="$1"
variable="${2:-PRODIGY_TEST_ONLY}"
failed=0

check() {
   local label="$1"; shift
   local output status
   output="$(env -u PRODIGY_TEST_ONLY "$@" "${unit}" 2>&1)"
   status=$?
   if [ "${status}" -ne 2 ]; then
      echo "FAIL ${label}: exit ${status}, expected 2"
      failed=1
   fi
   if ! printf '%s\n' "${output}" | head -1 | grep -q '^REFUSED: unknown test selector'; then
      echo "FAIL ${label}: no refusal line"
      failed=1
   fi
   local other
   other="$(printf '%s\n' "${output}" | grep -v -e '^REFUSED: unknown test selector' -e '^Valid ' || true)"
   if [ -n "${other}" ]; then
      echo "FAIL ${label}: the unit printed more than the refusal, so something ran:"
      printf '%s\n' "${other}" | head -5
      failed=1
   fi
   [ "${failed}" -eq 0 ] && echo "PASS ${label}"
}

check "unknown ${variable}" "${variable}=prodigy-no-such-selector"
check "unknown selector flag" PRODIGY_TEST_NO_SUCH_SELECTOR_ONLY=1
exit "${failed}"
