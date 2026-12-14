#!/usr/bin/env bash
# Refuses to let Prodigy tests run as root in the host's initial PID namespace.
#
# A test that signals a computed pid of -1 as root (kill(-1, SIGKILL)) kills
# every process on the machine. Inside a private PID namespace the same mistake
# reaches only the test's own processes. CTest runs this before any test (see
# CTestCustom.cmake in the build tree); test executables carry the same check
# in tests/test_pid_namespace_guard.c.
#
# Run tests as:
#   prodigy/dev/tests/prodigy_test_pid_namespace.sh ctest ...
set -u

[[ "$(uname -s)" == Linux ]] || exit 0
[[ "$(id -u)" == 0 ]] || exit 0

wrapper="$(dirname "${BASH_SOURCE[0]}")/prodigy_test_pid_namespace.sh"

# The kernel's initial PID namespace always has inode 0xEFFFFFFC.
namespace="$(readlink /proc/self/ns/pid 2>/dev/null || true)"
if [[ -z "${namespace}" || "${namespace}" == "pid:[4026531836]" ]]; then
   echo "REFUSED: Prodigy tests run as root only inside a private PID namespace (pid namespace '${namespace:-unreadable}')." >&2
   echo "Run: ${wrapper} <ctest or test binary>" >&2
   exit 1
fi

# ctest as the namespace's pid 1 never reaps orphans, so a daemon a test
# stopped stays a zombie and looks alive to whoever waits for it to exit.
if [[ "$(cat /proc/1/comm 2>/dev/null)" == ctest ]]; then
   echo "REFUSED: ctest is pid 1 of this PID namespace and does not reap orphans." >&2
   echo "Run: ${wrapper} ctest ..." >&2
   exit 1
fi
exit 0
