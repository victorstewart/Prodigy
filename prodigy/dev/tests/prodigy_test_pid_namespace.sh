#!/usr/bin/env bash
# Runs one Prodigy test command (ctest, a unit binary, a fixture) inside a
# private PID namespace, so a stray signal reaches only the test's processes.
#
#   prodigy/dev/tests/prodigy_test_pid_namespace.sh ctest --test-dir build ...
#
# The namespace's pid 1 is a bash that waits for the command and reaps every
# orphan reparented to it. A command run as pid 1 itself (ctest, or a test
# binary) never reaps them, so a daemon a test started and stopped would stay a
# zombie and look alive to whoever waits for it to exit. The trailing exit
# keeps bash from exec'ing the command in its place.
#
# Runtime harness tests need a cgroup with cpuset delegated, which systemd
# cannot create for a caller inside a PID namespace. As root, this wrapper
# therefore prepares one outside the namespace first: on a systemd host a
# transient scope with cpuset, cpu, memory and pids delegated; on a host whose
# init is not systemd (an Apple Container guest), a new child of its own
# cgroup. Inside it:
#   outer/  this script and the unshare process, invisible from inside the
#           namespace (they read as pid 0 there);
#   inner/  the namespace's init, the command and every test not launched
#           through prodigy_dev_delegated_scope.sh;
#   tests/  the delegated parent, named in PRODIGY_TEST_DELEGATED_CGROUP;
#           prodigy_dev_delegated_scope.sh gives each harness test a child.
# When no delegated cgroup can be prepared, the wrapper says why and those
# tests skip; every other test still runs.
set -u
(( $# > 0 )) || { echo "usage: $0 COMMAND [ARG...]" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${here}/prodigy_test_signal.sh"

controllers="+cpuset +cpu +memory +pids"
cgroupfs=/sys/fs/cgroup
unset PRODIGY_TEST_DELEGATED_CGROUP

initial_pid_namespace()
{
   # The kernel's initial PID namespace always has inode 0xEFFFFFFC.
   [[ "$(readlink /proc/self/ns/pid 2>/dev/null)" == "pid:[4026531836]" ]]
}

systemd_host()
{
   [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null
}

if [[ "${EUID}" -eq 0 && "${PRODIGY_TEST_PID_NAMESPACE_STAGE:-}" != scoped ]] && systemd_host && initial_pid_namespace
then
   # Rerun this script as the only process of a delegated transient scope.
   # The scope is a new unit beside the caller's, so it gets its own name (a
   # caller already in a pid-named scope would collide) and, when the runner
   # sets PRODIGY_TEST_MEMORY_MAX, its own memory cap with no swap.
   export PRODIGY_TEST_PID_NAMESPACE_STAGE=scoped
   scope_options=(--scope --quiet --collect --expand-environment=no -p Delegate="cpuset cpu memory pids")
   if [[ -n "${PRODIGY_TEST_MEMORY_MAX:-}" ]]
   then
      scope_options+=(-p MemoryMax="${PRODIGY_TEST_MEMORY_MAX}" -p MemorySwapMax=0)
   fi
   scope_name="prodigy-test-$$-${RANDOM}${RANDOM}"
   if systemd-run "${scope_options[@]}" --unit "${scope_name}-probe" -- true 2>/dev/null
   then
      exec systemd-run "${scope_options[@]}" --unit "${scope_name}" -- bash "${BASH_SOURCE[0]}" "$@"
   fi
   echo "NOTE: systemd-run cannot create a delegated scope here; harness tests that need one will skip" >&2
   unset PRODIGY_TEST_PID_NAMESPACE_STAGE
fi
stage="${PRODIGY_TEST_PID_NAMESPACE_STAGE:-}"
unset PRODIGY_TEST_PID_NAMESPACE_STAGE

base=""
home=""
created_base=0

prepare_delegation()
{
   [[ "${EUID}" -eq 0 && -f "${cgroupfs}/cgroup.controllers" ]] || return 1
   home="$(sed -n 's/^0:://p' /proc/self/cgroup)"
   [[ -n "${home}" ]] || return 1
   if [[ "${stage}" == scoped ]]
   then
      base="${cgroupfs}${home}"
   elif ! systemd_host
   then
      # A cgroup owned by this guest's own init: use a fresh child of it.
      echo "${controllers}" > "${cgroupfs}${home%/}/cgroup.subtree_control" 2>/dev/null || return 1
      base="${cgroupfs}${home%/}/prodigy-test-$$"
      mkdir "${base}" || return 1
      created_base=1
   else
      # A systemd host where no scope could be created: never write into a
      # cgroup systemd owns.
      return 1
   fi
   mkdir -p "${base}/outer" "${base}/inner" "${base}/tests" &&
      echo 0 > "${base}/outer/cgroup.procs" &&
      echo "${controllers}" > "${base}/cgroup.subtree_control" &&
      echo "${controllers}" > "${base}/tests/cgroup.subtree_control"
}

release_delegation()
{
   [[ -n "${base}" ]] || return 0
   find "${base}/tests" "${base}/inner" -depth -type d -exec rmdir {} + 2>/dev/null || true
   if (( created_base ))
   then
      echo 0 > "${cgroupfs}${home}/cgroup.procs" 2>/dev/null &&
         rmdir "${base}/outer" "${base}" 2>/dev/null || true
   fi
}

inner=""
if prepare_delegation
then
   export PRODIGY_TEST_DELEGATED_CGROUP="${base}/tests"
   inner="${base}/inner"
else
   release_delegation
   base=""
   echo "NOTE: no delegated cgroup for this run; harness tests that need one will skip" >&2
fi

unshare --pid --fork --kill-child --mount-proc -- \
   bash -c 'if [[ -n "$1" ]]; then echo 0 > "$1/cgroup.procs" || exit 125; fi; shift; "$@"; status=$?; exit "${status}"' \
   pidns-init "${inner}" "$@" 0<&0 &
child=$!
trap 'prodigy_test_signal TERM "${child}"' TERM INT HUP
status=0
while :
do
   wait "${child}" && status=0 || status=$?
   # A trapped signal interrupts wait (status > 128) while unshare runs on;
   # unshare's --kill-child then ends the whole namespace.
   (( status > 128 )) && kill -0 "${child}" 2>/dev/null || break
done
release_delegation
exit "${status}"
