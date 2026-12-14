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
#   unshare --pid --fork --kill-child --mount-proc -- ctest ...
set -u

[[ "$(uname -s)" == Linux ]] || exit 0
[[ "$(id -u)" == 0 ]] || exit 0

# The kernel's initial PID namespace always has inode 0xEFFFFFFC.
namespace="$(readlink /proc/self/ns/pid 2>/dev/null || true)"
if [[ -n "${namespace}" && "${namespace}" != "pid:[4026531836]" ]]; then
   exit 0
fi

echo "REFUSED: Prodigy tests run as root only inside a private PID namespace (pid namespace '${namespace:-unreadable}')." >&2
echo "Run: unshare --pid --fork --kill-child --mount-proc -- <ctest or test binary>" >&2
exit 1
