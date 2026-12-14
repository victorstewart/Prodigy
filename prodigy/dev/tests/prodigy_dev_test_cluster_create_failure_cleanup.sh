#!/usr/bin/env bash
# A test-cluster createCluster whose virtual-datacenter provider fails before
# ready must remove everything it created under /var/lib/prodigy-test-clusters
# and return the provider's evidence to its caller, which keeps it under .run/.
#
# The failure is real and deterministic: Mothership runs in a cgroup that
# offers cpu, memory and pids but not cpuset, so the provider rejects it
# before it creates links, mounts or machines. That cgroup sits below the
# delegated cgroup the PID-namespace wrapper (prodigy_test_pid_namespace.sh)
# provides in PRODIGY_TEST_DELEGATED_CGROUP; systemd cannot create a scope for
# a caller inside the test's PID namespace.
set -Eeuo pipefail

prodigy_bin="${1:-}"
mothership_bin="${2:-}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "${script_dir}/../../.." && pwd -P)"
workspace_base=/var/lib/prodigy-test-clusters

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

if [[ ! -x "${prodigy_bin}" || ! -x "${mothership_bin}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership" >&2
   exit 2
fi

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: test-cluster create-failure cleanup requires the verified Linux guest" >&2
   exit 77
fi

marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
if [[ ! -f "${marker}" || "$(<"${marker}")" != prodigy-disposable-linux-v1 ||
   "$(stat -c %u "${marker}")" != 0 ]]
then
   echo "SKIP: test-cluster create-failure cleanup requires a verified disposable Linux boundary" >&2
   exit 77
fi
marker_mode="$(stat -c %a "${marker}")"
(( (8#${marker_mode} & 022) == 0 )) || fail "disposable marker is writable by group/other"

delegated="${PRODIGY_TEST_DELEGATED_CGROUP:-}"
if [[ -z "${delegated}" ]]
then
   echo "SKIP: no delegated cgroup to withhold cpuset from Mothership in: PRODIGY_TEST_DELEGATED_CGROUP is unset; run through prodigy/dev/tests/prodigy_test_pid_namespace.sh" >&2
   exit 77
fi
[[ "${delegated}" == /sys/fs/cgroup/* && -f "${delegated}/cgroup.subtree_control" ]] ||
   fail "PRODIGY_TEST_DELEGATED_CGROUP=${delegated} is not a cgroup v2 directory"
for command in jq mktemp timeout
do
   command -v "${command}" >/dev/null || { echo "SKIP: missing required command: ${command}" >&2; exit 77; }
done

prodigy_bin="$(realpath "${prodigy_bin}")"
mothership_bin="$(realpath "${mothership_bin}")"
[[ "$(dirname "${prodigy_bin}")" == "$(dirname "${mothership_bin}")" ]] ||
   fail "Prodigy and Mothership must come from one build"
case "$(uname -m)" in
   aarch64|arm64) architecture=aarch64 ;;
   x86_64|amd64) architecture=x86_64 ;;
   riscv64|riscv) architecture=riscv64 ;;
   *) echo "SKIP: unsupported architecture" >&2; exit 77 ;;
esac
bundle="$(dirname "${prodigy_bin}")/prodigy.${architecture}.bundle.tar.zst"
[[ -r "${bundle}" && -r "${bundle}.sha256" ]] || fail "the matching Prodigy bundle and checksum are required"

mkdir -p "${repo_root}/.run"
task_root="$(mktemp -d "${repo_root}/.run/test-cluster-create-failure.XXXXXX")"
evidence="${task_root}/evidence"
# Mothership runs in ${withheld}/mothership, whose parent passes on every
# delegated controller except cpuset.
withheld="${delegated}/create-failure-$$-${RANDOM}"

cleanup()
{
   local status="$?"
   trap - EXIT HUP INT TERM
   set +e
   if [[ -d "${withheld}" ]]
   then
      # Only processes this test placed there; cgroup.kill ends the subtree.
      echo 1 > "${withheld}/cgroup.kill" 2>/dev/null
      for _ in $(seq 50)
      do
         find "${withheld}" -depth -type d -exec rmdir {} + 2>/dev/null
         [[ -d "${withheld}" ]] || break
         sleep 0.1
      done
   fi
   if [[ "${status}" -ne 0 ]]
   then
      echo "EVIDENCE: ${task_root}" >&2
   else
      rm -rf "${task_root}"
   fi
   exit "${status}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "${evidence}" "${task_root}/share/prodigy"
ln "${bundle}" "${task_root}/share/prodigy/prodigy.${architecture}.bundle.tar.zst"
ln "${bundle}.sha256" "${task_root}/share/prodigy/prodigy.${architecture}.bundle.tar.zst.sha256"

list_workspace_base()
{
   [[ -d "${workspace_base}" ]] || return 0
   find "${workspace_base}" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort
}
list_workspace_base > "${evidence}/workspace-base.before"

create_request="$(jq -nc --arg name "create-failure-$$-${RANDOM}" '{
   name:$name,
   deploymentMode:"test",
   nBrains:1,
   autoscaleIntervalSeconds:180,
   machineSchemas:[{schema:"test-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],
   test:{
      machineCount:1,
      machineLogicalCores:2,
      machineMemoryMB:2048,
      machineStorageMB:4096,
      brainBootstrapFamily:"ipv4",
      enableFakeIpv4Boundary:false
   }
}')"

# The scope guard records the cgroup Mothership runs in and refuses to run it
# if cpuset is available, because then the create could succeed and leave a
# live cluster.
scope_guard="${task_root}/scope-guard.sh"
cat > "${scope_guard}" <<'GUARD'
set -euo pipefail
scope="$(cut -d: -f3 /proc/self/cgroup)"
controllers=" $(<"/sys/fs/cgroup${scope}/cgroup.controllers") "
printf '%s\n%s\n' "${scope}" "${controllers}" > "$1"
[[ "${scope}" == */create-failure-*/mothership && "${controllers}" != *" cpuset "* ]] || exit 90
shift
exec "$@"
GUARD

mkdir "${withheld}" "${withheld}/mothership"
echo "+cpu +memory +pids" > "${withheld}/cgroup.subtree_control"
started_at="$(date +%s)"
set +e
# The subshell moves itself (writing 0 names the writer) before it execs.
( echo 0 > "${withheld}/mothership/cgroup.procs" && exec bash "${scope_guard}" "${evidence}/scope.txt" \
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${task_root}/mothership.tidesdb" XDG_DATA_HOME="${task_root}/share" \
   timeout 600 "${mothership_bin}" createCluster "${create_request}" > "${evidence}/create-cluster.log" 2>&1 )
status=$?
set -e
elapsed=$(( $(date +%s) - started_at ))
list_workspace_base > "${evidence}/workspace-base.after"

[[ "${status}" -ne 90 ]] || fail "the cgroup unexpectedly offers cpuset; the failure cannot be forced"
grep -qx "${withheld#/sys/fs/cgroup}/mothership" "${evidence}/scope.txt" || fail "Mothership did not run inside the cgroup without cpuset"
[[ "${status}" -ne 0 ]] || fail "createCluster succeeded in a cgroup without cpuset"
# Other sessions may run their own test clusters on this host, so judge only
# the workspace this createCluster reported and anything derived from it.
workspace="$(grep -o "workspaceRoot=${workspace_base}/prodigy-vdc-0x[0-9a-fA-F]*" "${evidence}/create-cluster.log" | head -n 1)"
workspace="${workspace#workspaceRoot=}"
[[ "${workspace}" =~ ^${workspace_base}/prodigy-vdc-0x[0-9a-fA-F]{1,32}$ ]] ||
   fail "createCluster did not report the workspace it created"
residue="$(find "${workspace_base}" -mindepth 1 -maxdepth 1 -name "${workspace##*/}*" -printf '%f ' 2>/dev/null || true)"
[[ -z "${residue}" ]] || fail "a failed createCluster left state in ${workspace_base}: ${residue}"
grep -Fq "virtual datacenter provider failed before ready" "${evidence}/create-cluster.log" ||
   fail "createCluster did not report the provider's pre-ready failure"
grep -Fq "virtual datacenter requires cgroup controller cpuset" "${evidence}/create-cluster.log" ||
   fail "createCluster did not return the provider's evidence to its caller"
! grep -Fq "cleanupFailure=" "${evidence}/create-cluster.log" ||
   fail "Mothership could not stop the failed virtual datacenter"
(( elapsed < 150 )) || fail "createCluster waited ${elapsed}s for a provider that had already failed"

echo "PASS: a failed test-cluster create removed its workspace and returned the provider evidence in ${elapsed}s"
