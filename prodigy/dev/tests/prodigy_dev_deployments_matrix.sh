#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
PINGPONG_BIN="${3:-}"
PINGPONG_ALT_BIN="${4:-}"
PINGPONG_NOPORT_BIN="${5:-}"
PINGPONG_FAIL_BIN="${6:-}"
MODE="smoke"
ONLY_CASE=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_DEPLOYMENTS_MATRIX_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -n "${PINGPONG_ALT_BIN}" && "${PINGPONG_ALT_BIN}" != --* ]]
then
   shift 4 || true
else
   PINGPONG_ALT_BIN="${PINGPONG_BIN}"
   shift 3 || true
fi

if [[ $# -gt 0 && "${1:-}" != --* ]]
then
   PINGPONG_NOPORT_BIN="$1"
   shift
else
   PINGPONG_NOPORT_BIN="${PINGPONG_ALT_BIN}"
fi

if [[ $# -gt 0 && "${1:-}" != --* ]]
then
   PINGPONG_FAIL_BIN="$1"
   shift
else
   PINGPONG_FAIL_BIN=""
fi

while [[ $# -gt 0 ]]
do
   case "$1" in
      --mode=*)
         MODE="${1#*=}"
         ;;
      --only-case=*)
         ONLY_CASE="${1#*=}"
         ;;
      *)
         echo "unknown argument: $1"
         exit 2
         ;;
   esac
   shift
done

HARNESS="${SCRIPT_DIR}/prodigy_dev_netns_harness.sh"

if [[ "${MODE}" != "smoke" && "${MODE}" != "ci" ]]
then
   echo "FAIL: --mode must be smoke or ci"
   exit 1
fi

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${PINGPONG_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_pingpong_container [/path/to/prodigy_pingpong_container_alt] [/path/to/prodigy_pingpong_container_noport] [/path/to/prodigy_pingpong_container_crash] [--mode=smoke|ci]"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for netns deployments matrix"
   exit 77
fi

if [[ ! -x "${PRODIGY_BIN}" ]]
then
   echo "FAIL: prodigy binary is not executable: ${PRODIGY_BIN}"
   exit 1
fi

if [[ ! -x "${MOTHERSHIP_BIN}" ]]
then
   echo "FAIL: mothership binary is not executable: ${MOTHERSHIP_BIN}"
   exit 1
fi

if [[ ! -x "${PINGPONG_BIN}" ]]
then
   echo "FAIL: pingpong container binary is not executable: ${PINGPONG_BIN}"
   exit 1
fi

if [[ ! -x "${PINGPONG_ALT_BIN}" ]]
then
   echo "FAIL: pingpong alt container binary is not executable: ${PINGPONG_ALT_BIN}"
   exit 1
fi

if [[ ! -x "${PINGPONG_NOPORT_BIN}" ]]
then
   echo "FAIL: pingpong noport container binary is not executable: ${PINGPONG_NOPORT_BIN}"
   exit 1
fi

if [[ -n "${PINGPONG_FAIL_BIN}" && ! -x "${PINGPONG_FAIL_BIN}" ]]
then
   echo "FAIL: pingpong failing container binary is not executable: ${PINGPONG_FAIL_BIN}"
   exit 1
fi

if [[ ! -x "${HARNESS}" ]]
then
   echo "FAIL: harness is not executable: ${HARNESS}"
   exit 1
fi

deps=(awk btrfs cargo mkfs.btrfs mount umount stat zstd timeout ip rg)
for cmd in "${deps[@]}"
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
PINGPONG_BIN="$(readlink -f "${PINGPONG_BIN}" 2>/dev/null || printf '%s' "${PINGPONG_BIN}")"
PINGPONG_ALT_BIN="$(readlink -f "${PINGPONG_ALT_BIN}" 2>/dev/null || printf '%s' "${PINGPONG_ALT_BIN}")"
PINGPONG_NOPORT_BIN="$(readlink -f "${PINGPONG_NOPORT_BIN}" 2>/dev/null || printf '%s' "${PINGPONG_NOPORT_BIN}")"
if [[ -n "${PINGPONG_FAIL_BIN}" ]]
then
   PINGPONG_FAIL_BIN="$(readlink -f "${PINGPONG_FAIL_BIN}" 2>/dev/null || printf '%s' "${PINGPONG_FAIL_BIN}")"
fi
# The build's never-healthy pingpong beside the main binary: it runs under
# the member's own container identity but never reports healthy.  (The
# isolation probe prodigy_pingpong_container_unready exits unless it runs as
# uid 65534, so as an in-place member it crash-loops instead.)
PINGPONG_UNREADY_BIN="$(dirname "${PINGPONG_BIN}")/prodigy_pingpong_container_never_healthy"
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
export TMPDIR="${tmpdir}"
failed_cases=0
total_cases=0

cleanup()
{
   set +e

   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "DEBUG: preserved tmpdir ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
}
trap cleanup EXIT

# Harness-only applications.  Production MeshRegistry IDs (Nametag, Hot, Radar)
# carry their own admission contracts, which these fixtures do not model.
stateless_app_id="$(prodigy_dev_harness_application_id 0)"
stateless_app="$(prodigy_dev_harness_application_name "${stateless_app_id}")"
stateful_app_id="$(prodigy_dev_harness_application_id 1)"
stateful_app="$(prodigy_dev_harness_application_name "${stateful_app_id}")"
secondary_app_id="$(prodigy_dev_harness_application_id 2)"
secondary_app="$(prodigy_dev_harness_application_name "${secondary_app_id}")"

# Mothership assigns every deployment version; this token only keeps each
# case's Discombobulator project directory unique.
next_version_id()
{
   local version_id=$(( ($(date +%s%N) & 281474976710655) ))
   if [[ "${version_id}" -le 0 ]]
   then
      version_id=1
   fi
   echo "${version_id}"
}

build_blob_with_binary()
{
   local out_blob="$1"
   local app_id="$2"
   local version_id="$3"
   local binary_path="$4"
   local extra_lines="${5:-}"
   local project_dir="${tmpdir}/artifact-${app_id}-${version_id}"
   local discombobulator_file="${project_dir}/PingPong.DiscombobuFile"

   rm -rf "${project_dir}" >/dev/null 2>&1 || true
   mkdir -p "${project_dir}"
   cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${binary_path}") /root/pingpong_container
SURVIVE /root/pingpong_container
EOF
   [[ -z "${extra_lines}" ]] || printf '%s\n' "${extra_lines}" >> "${discombobulator_file}"
   prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
   cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/pingpong_container"]
EOF

   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${discombobulator_file}" \
      "${out_blob}" \
      "bin=$(dirname "${binary_path}")" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

build_blob_missing_binary()
{
   local out_blob="$1"
   local app_id="$2"
   local version_id="$3"
   local project_dir="${tmpdir}/artifact-missing-${app_id}-${version_id}"
   local discombobulator_file="${project_dir}/MissingBinary.DiscombobuFile"
   local bad_binary="${project_dir}/bad_container"

   rm -rf "${project_dir}" >/dev/null 2>&1 || true
   mkdir -p "${project_dir}"
   printf 'this is intentionally not an executable container\n' > "${bad_binary}"
   chmod 0644 "${bad_binary}"
   cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bad} ./bad_container /root/pingpong_container
SURVIVE /root/pingpong_container
EOF
   prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
   cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/pingpong_container"]
EOF

   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${discombobulator_file}" \
      "${out_blob}" \
      "bad=${project_dir}" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

build_blob_failing_binary()
{
   local out_blob="$1"
   local app_id="$2"
   local version_id="$3"

   if [[ -n "${PINGPONG_FAIL_BIN}" ]]
   then
      build_blob_with_binary "${out_blob}" "${app_id}" "${version_id}" "${PINGPONG_FAIL_BIN}"
   else
      build_blob_missing_binary "${out_blob}" "${app_id}" "${version_id}"
   fi
}

write_stateless_plan()
{
   local out_plan="$1"
   local app_id="$2"
   local nbase="$3"
   local cores="$4"
   local memory_mb="$5"
   local storage_mb="$6"
   local max_per_rack="$7"
   local max_per_machine="$8"
   local canary_count="$9"
   local canary_minutes="${10}"
   local public_endpoint="${11}"
   local moveable="${12}"
   local isolate_cpus="${13:-false}"
   local wormholes_json=""
   if [[ "${public_endpoint}" == true ]]
   then
      wormholes_json="$(prodigy_dev_public_endpoint_wormholes_json 19090)"
   fi

   cat > "${out_plan}" <<EOF
{
  "name": "$(prodigy_dev_harness_application_name "${app_id}")",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "${target_arch}",
	    "filesystemMB": 64,
	    "storageMB": ${storage_mb},
	    "memoryMB": ${memory_mb},
	    "isolateCPUs": ${isolate_cpus},
	    "nLogicalCores": ${cores},
	    "msTilHealthy": 2000,
    "sTilHealthcheck": 3,
    "sTilKillable": 30
  },
  "useHostNetworkNamespace": false,
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "canaryCount": ${canary_count},
  "canariesMustLiveForMinutes": ${canary_minutes},
  "stateless": {
    "nBase": ${nbase},
    "maxPerRackRatio": ${max_per_rack},
    "maxPerMachineRatio": ${max_per_machine},
    "moveableDuringCompaction": ${moveable}
  },
${wormholes_json}
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

write_stateful_plan()
{
   local out_plan="$1"
   local app_id="$2"
   local cores="$3"
   local memory_mb="$4"
   local storage_mb="$5"
   local canary_count="$6"
   local canary_minutes="$7"
   local allow_update="$8"
   local all_masters="${9:-false}"

   cat > "${out_plan}" <<EOF
{
  "name": "$(prodigy_dev_harness_application_name "${app_id}")",
  "config": {
    "type": "ApplicationType::stateful",
    "architecture": "${target_arch}",
	    "filesystemMB": 64,
	    "storageMB": ${storage_mb},
	    "memoryMB": ${memory_mb},
	    "isolateCPUs": false,
	    "nLogicalCores": ${cores},
	    "msTilHealthy": 2000,
    "sTilHealthcheck": 3,
    "sTilKillable": 30
  },
  "useHostNetworkNamespace": false,
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": true,
  "canaryCount": ${canary_count},
  "canariesMustLiveForMinutes": ${canary_minutes},
  "stateful": {
    "allowUpdateInPlace": ${allow_update},
    "neverShard": false,
    "allMasters": ${all_masters}
  },
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

# PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES (comma-separated case names) limits a
# focused run to those cases. Every case consults this before it counts,
# checks prerequisites or reports anything.
matrix_case_selected()
{
   local case_name="$1"
   if [[ -n "${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES:-}" &&
         ",${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES}," != *",${case_name},"* ]]
   then
      echo "CASE_SKIP ${case_name}"
      return 1
   fi
   return 0
}

run_harness_case()
{
   local case_name="$1"
   local duration_s="$2"
   shift 2

   matrix_case_selected "${case_name}" || return 0

   total_cases=$((total_cases + 1))

   local case_log="${tmpdir}/${case_name}.harness.log"
   echo "=== DEPLOYMENTS_CASE ${case_name} ==="

   if "${HARNESS}" "${PRODIGY_BIN}" \
      --brains=3 \
      --duration="${duration_s}" \
      --mothership-bin="${MOTHERSHIP_BIN}" \
      "$@" \
      >"${case_log}" 2>&1
   then
      echo "CASE_PASS ${case_name}"
      # The versions Mothership assigned, so a passing run records them too.
      grep -E '^MOTHERSHIP_DEPLOY ' "${case_log}" || true
   else
      failed_cases=$((failed_cases + 1))
      echo "CASE_FAIL ${case_name}"
      sed -n '1,260p' "${case_log}"
   fi
}

# stateful.allowUpdateInPlace version change: every member is updated inside
# its own container.  The harness asserts, read-only through Mothership, the
# same container UUIDs, cgroups and storage before and after, a restarted
# process in each, at most one member unhealthy at a time, and that clients
# keep reaching the store throughout: a stateless relay subscribed to every
# member's client service (all-masters, so every member serves clients) is
# probed on the public endpoint and must always reach at least all but one
# member, and every member at the new deployment afterwards.
write_inplace_stateful_plan()
{
   cat > "$1" <<EOF
{
  "name": "${stateful_app}",
  "config": {
    "type": "ApplicationType::stateful",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "isolateCPUs": false,
    "nLogicalCores": 1,
    "msTilHealthy": 2000,
    "sTilHealthcheck": 3,
    "sTilKillable": 30
  },
  "useHostNetworkNamespace": false,
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": true,
  "canaryCount": 0,
  "canariesMustLiveForMinutes": 1,
  "stateful": {
    "allowUpdateInPlace": true,
    "neverShard": true,
    "writerMode": "allMasters"
  },
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

write_inplace_relay_plan()
{
   cat > "$1" <<EOF
{
  "name": "${secondary_app}",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "isolateCPUs": false,
    "nLogicalCores": 1,
    "msTilHealthy": 2000,
    "sTilHealthcheck": 3,
    "sTilKillable": 30
  },
  "useHostNetworkNamespace": false,
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "canaryCount": 0,
  "canariesMustLiveForMinutes": 1,
  "stateless": {
    "nBase": 1,
    "maxPerRackRatio": 1.0,
    "maxPerMachineRatio": 1.0,
    "moveableDuringCompaction": false
  },
  "subscriptions": [
    {
      "service": "\${service:${stateful_app}/clients}",
      "startAt": "ContainerState::scheduled",
      "stopAt": "ContainerState::destroying",
      "nature": "SubscriptionNature::all"
    }
  ],
$(prodigy_dev_public_endpoint_wormholes_json 19090)
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

# runOnce task on a fresh test cluster: Mothership's createCluster gives the
# harness brand-new fake machines (no prior /var/lib/prodigy state), the task
# artifact is Discombobulator-built, and the task must run to succeeded on
# its own. Every launch failure reaches Brain by name, so a task that cannot
# start reports failed with its reason instead of staying "running".
# The task probe is built beside prodigy (prodigy_task_probe_container).
TASK_PROBE_BIN="${PRODIGY_DEV_TASK_PROBE_BIN:-$(dirname "${PRODIGY_BIN}")/prodigy_task_probe_container}"

build_task_blob()
{
   local out_blob="$1"
   local app_id="$2"
   local version_id="$3"
   local project_dir="${tmpdir}/artifact-task-${app_id}-${version_id}"
   local discombobulator_file="${project_dir}/TaskProbe.DiscombobuFile"

   rm -rf "${project_dir}" >/dev/null 2>&1 || true
   mkdir -p "${project_dir}"
   cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
ENV PRODIGY_TASK_PROBE_RESULT=deployments-matrix-task-result
COPY {bin} ./$(basename "${TASK_PROBE_BIN}") /root/task_probe_container
SURVIVE /root/task_probe_container
EOF
   prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
   cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/task_probe_container"]
EOF

   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${discombobulator_file}" \
      "${out_blob}" \
      "bin=$(dirname "${TASK_PROBE_BIN}")" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

write_task_plan()
{
   cat > "$1" <<EOF
{
  "name": "$2",
  "config": {
    "type": "ApplicationType::task",
    "taskExecutionPolicy": "TaskExecutionPolicy::runOnce",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "nLogicalCores": 1,
    "msTilHealthy": 1,
    "sTilHealthcheck": 1,
    "sTilKillable": 30
  },
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "requiresDatacenterUniqueTag": false
}
EOF
}

run_task_run_once_case()
{
   matrix_case_selected task_run_once_fresh_machine || return 0
   if [[ ! -x "${TASK_PROBE_BIN}" ]]
   then
      failed_cases=$((failed_cases + 1))
      total_cases=$((total_cases + 1))
      echo "CASE_FAIL task_run_once_fresh_machine (task probe binary is not executable: ${TASK_PROBE_BIN})"
      return
   fi
   local task_version task_plan task_blob
   task_version="$(next_version_id)"
   task_plan="${tmpdir}/task.run_once.plan.json"
   task_blob="${tmpdir}/task.run_once.container.zst"
   write_task_plan "${task_plan}" "${secondary_app}"
   build_task_blob "${task_blob}" "${secondary_app_id}" "${task_version}"
   run_harness_case "task_run_once_fresh_machine" 30 \
      --brains=1 \
      --machines=1 \
      --deploy-plan-json="${task_plan}" \
      --deploy-container-zstd="${task_blob}" \
      --deploy-task-report-state=succeeded \
      --deploy-task-report-expect='attempt=1 started=1 succeeded=1 failed=0 .*resultBytes=[1-9]'
   rg '^(MOTHERSHIP_CREATE_CLUSTER|MOTHERSHIP_REMOVE_CLUSTER|TASK_REPORT|TASK_JOURNAL_DIR|MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/task_run_once_fresh_machine.harness.log" || true
}

if [[ "${ONLY_CASE}" == task_run_once_fresh_machine ]]
then
   run_task_run_once_case
   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "FAIL: deployments matrix case ${ONLY_CASE} failed"
      exit 1
   fi
   echo "PASS: deployments matrix case ${ONLY_CASE} succeeded (mode=${MODE})"
   exit 0
fi

# The machine holding the Brain master and an all-masters stateful member is
# lost for good. A promoted master must report the full replicated deployment,
# never an empty one, declare the unreachable machine failed in bounded time
# without a provider identity, finish inventory recovery, and replace the lost
# member until three are healthy again.
run_stateful_master_machine_loss_case()
{
   local version plan blob
   version="$(next_version_id)"
   plan="${tmpdir}/stateful_master_machine_loss.plan.json"
   blob="${tmpdir}/stateful_master_machine_loss.container.zst"
   write_stateful_plan "${plan}" "${stateful_app_id}" 1 256 64 0 1 false true
   build_blob_with_binary "${blob}" "${stateful_app_id}" "${version}" "${PINGPONG_BIN}"
   run_harness_case "stateful_master_machine_loss" 420 \
      --machines=5 \
      --fault-mode=crash \
      --fault-targets=master-deployed \
      --fault-start=2 \
      --fault-duration=0 \
      --post-fault-window=12 \
      --expect-master-change=1 \
      --deploy-plan-json="${plan}" \
      --deploy-container-zstd="${blob}" \
      --deploy-skip-probe=1 \
      --deploy-report-application="${stateful_app}" \
      --deploy-report-attempts=900 \
      --deploy-report-after-permanent-fault=1 \
      --deploy-report-min-healthy=3 \
      --deploy-report-final-healthy-min=3 \
      --deploy-report-min-target=3 \
      --deploy-report-max-target-min=3
}

if [[ "${ONLY_CASE}" == stateful_master_machine_loss ]]
then
   run_stateful_master_machine_loss_case
   rg '^(FAULT_|APPLICATION_|DEPLOY_PLACEMENT|CASE_)' "${tmpdir}/stateful_master_machine_loss.harness.log" || true
   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "FAIL: deployments matrix case ${ONLY_CASE} failed"
      exit 1
   fi
   echo "PASS: deployments matrix case ${ONLY_CASE} succeeded (mode=${MODE})"
   exit 0
fi

# Single holder: the same three-member store with writerMode localSingleWriter.
# Prodigy pairs the relay (another application) with one member, chosen at
# random; the first holder's workload exits once (fault injection from the
# Discombobulator-built artifact itself), so the role must move, and the
# in-place update moves it again before each holder is stopped.  The relay is
# the client: it must never be paired with two members and must follow every
# move.
write_single_holder_stateful_plan()
{
   write_inplace_stateful_plan "$1"
   sed -i -e 's/"writerMode": "allMasters"/"writerMode": "localSingleWriter"/' "$1"
   grep -q '"writerMode": "localSingleWriter"' "$1"
}

run_single_holder_case()
{
   matrix_case_selected stateful_single_holder_kill_and_in_place || return 0
   local v1 v2 relay plan_v1 plan_v2 plan_relay blob_v1 blob_v2 blob_relay
   v1="$(next_version_id)"
   v2="$(next_version_id)"
   relay="$(next_version_id)"
   plan_v1="${tmpdir}/single-holder.v1.plan.json"
   plan_v2="${tmpdir}/single-holder.v2.plan.json"
   plan_relay="${tmpdir}/single-holder.relay.plan.json"
   blob_v1="${tmpdir}/single-holder.v1.container.zst"
   blob_v2="${tmpdir}/single-holder.v2.container.zst"
   blob_relay="${tmpdir}/single-holder.relay.container.zst"
   write_single_holder_stateful_plan "${plan_v1}"
   write_single_holder_stateful_plan "${plan_v2}"
   write_inplace_relay_plan "${plan_relay}"
   build_blob_with_binary "${blob_v1}" "${stateful_app_id}" "${v1}" "${PINGPONG_BIN}" \
      "$(printf 'ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1\nENV PINGPONG_SINGLE_HOLDER_CRASH_AFTER_MS=45000')"
   build_blob_with_binary "${blob_v2}" "${stateful_app_id}" "${v2}" "${PINGPONG_ALT_BIN}" "ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1"
   build_blob_with_binary "${blob_relay}" "${secondary_app_id}" "${relay}" "${PINGPONG_BIN}" "ENV PINGPONG_RELAY=1"
   run_harness_case "stateful_single_holder_kill_and_in_place" 600 \
      --deploy-plan-json="${plan_v1}" \
      --deploy-container-zstd="${blob_v1}" \
      --deploy-relay-plan-json="${plan_relay}" \
      --deploy-relay-container-zstd="${blob_relay}" \
      --deploy-second-plan-json="${plan_v2}" \
      --deploy-second-container-zstd="${blob_v2}" \
      --deploy-second-start=100 \
      --deploy-second-expect-in-place=1 \
      --deploy-single-holder=1 \
      "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
      --deploy-ping-port=19090 \
      --deploy-ping-payload=ping \
      --deploy-ping-expect=pong \
      --deploy-report-application="${stateful_app}" \
      --deploy-report-min-healthy=3 \
      --deploy-report-final-healthy-min=3 \
      --deploy-report-min-target=3 \
      --deploy-report-max-target-min=3
   rg '^(SINGLE_HOLDER_|INPLACE_|MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/stateful_single_holder_kill_and_in_place.harness.log" || true
}

if [[ "${ONLY_CASE}" == stateful_single_holder_kill_and_in_place ]]
then
   run_single_holder_case
   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "FAIL: deployments matrix case ${ONLY_CASE} failed"
      exit 1
   fi
   echo "PASS: deployments matrix case ${ONLY_CASE} succeeded (mode=${MODE})"
   exit 0
fi

if [[ -n "${ONLY_CASE}" && "${ONLY_CASE}" != stateful_upgrade_in_place_same_containers &&
      "${ONLY_CASE}" != stateful_upgrade_in_place_never_healthy_rolls_back ]]
then
   echo "FAIL: unknown --only-case ${ONLY_CASE}"
   exit 2
fi
if [[ -z "${ONLY_CASE}" || "${ONLY_CASE}" == stateful_upgrade_in_place_same_containers ]]
then
inplace_v1="$(next_version_id)"
inplace_v2="$(next_version_id)"
inplace_relay="$(next_version_id)"
inplace_plan_v1="${tmpdir}/inplace.v1.plan.json"
inplace_plan_v2="${tmpdir}/inplace.v2.plan.json"
inplace_plan_relay="${tmpdir}/inplace.relay.plan.json"
inplace_blob_v1="${tmpdir}/inplace.v1.container.zst"
inplace_blob_v2="${tmpdir}/inplace.v2.container.zst"
inplace_blob_relay="${tmpdir}/inplace.relay.container.zst"
write_inplace_stateful_plan "${inplace_plan_v1}"
write_inplace_stateful_plan "${inplace_plan_v2}"
write_inplace_relay_plan "${inplace_plan_relay}"
build_blob_with_binary "${inplace_blob_v1}" "${stateful_app_id}" "${inplace_v1}" "${PINGPONG_BIN}" "ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1"
build_blob_with_binary "${inplace_blob_v2}" "${stateful_app_id}" "${inplace_v2}" "${PINGPONG_ALT_BIN}" "ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1"
build_blob_with_binary "${inplace_blob_relay}" "${secondary_app_id}" "${inplace_relay}" "${PINGPONG_BIN}" "ENV PINGPONG_RELAY=1"
run_harness_case "stateful_upgrade_in_place_same_containers" 480 \
   --deploy-plan-json="${inplace_plan_v1}" \
   --deploy-container-zstd="${inplace_blob_v1}" \
   --deploy-relay-plan-json="${inplace_plan_relay}" \
   --deploy-relay-container-zstd="${inplace_blob_relay}" \
   --deploy-second-plan-json="${inplace_plan_v2}" \
   --deploy-second-container-zstd="${inplace_blob_v2}" \
   --deploy-second-start=25 \
   --deploy-second-expect-in-place=1 \
   "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
   --deploy-ping-port=19090 \
   --deploy-ping-payload=ping \
   --deploy-ping-expect=pong \
   --deploy-report-application="${stateful_app}" \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-min-target=3 \
   --deploy-report-max-target-min=3
rg '^(INPLACE_|MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/stateful_upgrade_in_place_same_containers.harness.log" || true
fi

# stateful.allowUpdateInPlace version change whose new binary runs but never
# reports healthy.  The first member updated misses its health deadline; the
# rollout halts by name (the member and its container UUID) and that member
# is rolled back inside its own container.  The deploy is rejected with that
# reason, and the original deployment must end running with all three
# members healthy; the harness removes the cluster on exit.  The original
# stays decommissioning until the Brain retires the failed deployment
# (PRODIGY_BRAIN_FAILED_DEPLOYMENT_CLEANER_INTERVAL_MS, 90 s), so the report
# wait covers that retention.
if [[ -z "${ONLY_CASE}" || "${ONLY_CASE}" == stateful_upgrade_in_place_never_healthy_rolls_back ]]
then
   if [[ ! -x "${PINGPONG_UNREADY_BIN}" ]]
   then
      echo "FAIL: never-ready pingpong container binary is not executable: ${PINGPONG_UNREADY_BIN}"
      exit 1
   fi
   unhealthy_v1="$(next_version_id)"
   unhealthy_v2="$(next_version_id)"
   unhealthy_plan_v1="${tmpdir}/inplace-unhealthy.v1.plan.json"
   unhealthy_plan_v2="${tmpdir}/inplace-unhealthy.v2.plan.json"
   unhealthy_blob_v1="${tmpdir}/inplace-unhealthy.v1.container.zst"
   unhealthy_blob_v2="${tmpdir}/inplace-unhealthy.v2.container.zst"
   write_inplace_stateful_plan "${unhealthy_plan_v1}"
   write_inplace_stateful_plan "${unhealthy_plan_v2}"
   build_blob_with_binary "${unhealthy_blob_v1}" "${stateful_app_id}" "${unhealthy_v1}" "${PINGPONG_BIN}" "ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1"
   build_blob_with_binary "${unhealthy_blob_v2}" "${stateful_app_id}" "${unhealthy_v2}" "${PINGPONG_UNREADY_BIN}" "ENV PINGPONG_SERVE_STATEFUL_CLIENTS=1"
   run_harness_case "stateful_upgrade_in_place_never_healthy_rolls_back" 420 \
      --deploy-plan-json="${unhealthy_plan_v1}" \
      --deploy-container-zstd="${unhealthy_blob_v1}" \
      --deploy-second-plan-json="${unhealthy_plan_v2}" \
      --deploy-second-container-zstd="${unhealthy_blob_v2}" \
      --deploy-second-start=25 \
      --deploy-second-expect-accept=0 \
      "--deploy-second-expect-text=stateful in-place update halted: member of shard group" \
      --deploy-skip-probe=1 \
      --deploy-report-application="${stateful_app}" \
      --deploy-report-deployment=primary \
      --deploy-report-state=DeploymentState::running \
      --deploy-report-attempts=600 \
      --deploy-report-min-healthy=3 \
      --deploy-report-final-healthy-min=3 \
      --deploy-report-min-target=3 \
      --deploy-report-max-target-min=3
   rg '^(MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/stateful_upgrade_in_place_never_healthy_rolls_back.harness.log" || true
   rg -o 'stateful in-place update halted: [^"]*' "${tmpdir}"/*never_healthy* "${tmpdir}"/deploy-second.log 2>/dev/null | head -5 || true
fi
if [[ -n "${ONLY_CASE}" ]]
then
   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "FAIL: deployments matrix case ${ONLY_CASE} failed"
      exit 1
   fi
   echo "PASS: deployments matrix case ${ONLY_CASE} succeeded (mode=${MODE})"
   exit 0
fi

# Case 1: stateless baseline deploy + communication smoke.
case1_version="$(next_version_id)"
case1_plan="${tmpdir}/case1.stateless_baseline.plan.json"
case1_blob="${tmpdir}/case1.stateless_baseline.container.zst"
write_stateless_plan "${case1_plan}" "${stateless_app_id}" 2 1 256 64 "1.0" "0.5" 0 1 true true
build_blob_with_binary "${case1_blob}" "${stateless_app_id}" "${case1_version}" "${PINGPONG_BIN}"
run_harness_case "stateless_baseline_smoke" 65 \
   --deploy-plan-json="${case1_plan}" \
   --deploy-container-zstd="${case1_blob}" \
   "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
   --deploy-ping-port=19090 \
   --deploy-ping-payload=ping \
   --deploy-ping-expect=pong \
   --deploy-report-application="${stateless_app}" \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-min-target=2 \
   --deploy-report-max-target-min=2

# Case 1b: runOnce task on a fresh fake machine runs to succeeded.
run_task_run_once_case

# Case 2: stateful baseline deploy + communication smoke.
case2_version="$(next_version_id)"
case2_plan="${tmpdir}/case2.stateful_baseline.plan.json"
case2_blob="${tmpdir}/case2.stateful_baseline.container.zst"
write_stateful_plan "${case2_plan}" "${stateful_app_id}" 1 256 64 0 1 true
build_blob_with_binary "${case2_blob}" "${stateful_app_id}" "${case2_version}" "${PINGPONG_BIN}"
run_harness_case "stateful_baseline_smoke" 80 \
   --deploy-plan-json="${case2_plan}" \
   --deploy-container-zstd="${case2_blob}" \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateful_app}" \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-min-target=3 \
   --deploy-report-max-target-min=3

# Case 3: stateless good upgrade rollout.
case3_v1="$(next_version_id)"
case3_v2="$(next_version_id)"
case3_plan_v1="${tmpdir}/case3.stateless_upgrade_good.v1.plan.json"
case3_plan_v2="${tmpdir}/case3.stateless_upgrade_good.v2.plan.json"
case3_blob_v1="${tmpdir}/case3.stateless_upgrade_good.v1.container.zst"
case3_blob_v2="${tmpdir}/case3.stateless_upgrade_good.v2.container.zst"
write_stateless_plan "${case3_plan_v1}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 false true
write_stateless_plan "${case3_plan_v2}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 1 1 false true
build_blob_with_binary "${case3_blob_v1}" "${stateless_app_id}" "${case3_v1}" "${PINGPONG_BIN}"
build_blob_with_binary "${case3_blob_v2}" "${stateless_app_id}" "${case3_v2}" "${PINGPONG_ALT_BIN}"
run_harness_case "stateless_upgrade_rollout_good" 120 \
   --deploy-plan-json="${case3_plan_v1}" \
   --deploy-container-zstd="${case3_blob_v1}" \
   --deploy-second-plan-json="${case3_plan_v2}" \
   --deploy-second-container-zstd="${case3_blob_v2}" \
   --deploy-second-start=3 \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateless_app}" \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-min-target=1 \
   --deploy-report-deployment=second \
   --deploy-report-state=DeploymentState::running \
   --deploy-report-final-healthy-max=1 \
   --deploy-report-final-target-max=1 \
   --deploy-report-attempts=420

# Case 4: stateful good upgrade rollout.
case4_v1="$(next_version_id)"
case4_v2="$(next_version_id)"
case4_plan_v1="${tmpdir}/case4.stateful_upgrade_good.v1.plan.json"
case4_plan_v2="${tmpdir}/case4.stateful_upgrade_good.v2.plan.json"
case4_blob_v1="${tmpdir}/case4.stateful_upgrade_good.v1.container.zst"
case4_blob_v2="${tmpdir}/case4.stateful_upgrade_good.v2.container.zst"
write_stateful_plan "${case4_plan_v1}" "${stateful_app_id}" 1 256 64 0 1 true
write_stateful_plan "${case4_plan_v2}" "${stateful_app_id}" 1 256 64 0 1 true
build_blob_with_binary "${case4_blob_v1}" "${stateful_app_id}" "${case4_v1}" "${PINGPONG_BIN}"
build_blob_with_binary "${case4_blob_v2}" "${stateful_app_id}" "${case4_v2}" "${PINGPONG_ALT_BIN}"
run_harness_case "stateful_upgrade_rollout_good" 140 \
   --deploy-plan-json="${case4_plan_v1}" \
   --deploy-container-zstd="${case4_blob_v1}" \
   --deploy-second-plan-json="${case4_plan_v2}" \
   --deploy-second-container-zstd="${case4_blob_v2}" \
   --deploy-second-start=25 \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateful_app}" \
   --deploy-report-deployment=second \
   --deploy-report-state=DeploymentState::running \
   --deploy-report-attempts=600 \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-min-target=3 \
   --deploy-report-max-target-min=3

# Case 5: stateless bad upgrade rollback (second deploy accepted, canary fails, previous remains).
case5_v1="$(next_version_id)"
case5_v2="$(next_version_id)"
case5_plan_v1="${tmpdir}/case5.stateless_upgrade_bad.v1.plan.json"
case5_plan_v2="${tmpdir}/case5.stateless_upgrade_bad.v2.plan.json"
case5_blob_v1="${tmpdir}/case5.stateless_upgrade_bad.v1.container.zst"
case5_blob_v2_bad="${tmpdir}/case5.stateless_upgrade_bad.v2.bad.container.zst"
write_stateless_plan "${case5_plan_v1}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 false true
write_stateless_plan "${case5_plan_v2}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 1 1 false true
build_blob_with_binary "${case5_blob_v1}" "${stateless_app_id}" "${case5_v1}" "${PINGPONG_BIN}"
build_blob_failing_binary "${case5_blob_v2_bad}" "${stateless_app_id}" "${case5_v2}"
run_harness_case "stateless_upgrade_rollback_bad" 150 \
   --deploy-plan-json="${case5_plan_v1}" \
   --deploy-container-zstd="${case5_blob_v1}" \
   --deploy-second-plan-json="${case5_plan_v2}" \
   --deploy-second-container-zstd="${case5_blob_v2_bad}" \
   --deploy-second-start=25 \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateless_app}" \
   --deploy-report-deployment=primary \
   --deploy-report-state=DeploymentState::running \
   --deploy-report-floor-min-runtime-ms=75000 \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-min-target=1 \
   --deploy-report-final-healthy-max=1 \
   --deploy-report-final-target-max=1 \
   --deploy-report-attempts=600

# Case 5b: a stateless TCP application whose container ignores stop and keeps
# serving its open connections is replaced. Neuron must kill it, with its
# whole cgroup, about 15 s after stop (its declared sTilKillable is 30), and
# the successor must serve.
rogue_v1="$(next_version_id)"
rogue_v2="$(next_version_id)"
rogue_plan_v1="${tmpdir}/rogue_drain.v1.plan.json"
rogue_plan_v2="${tmpdir}/rogue_drain.v2.plan.json"
rogue_blob_v1="${tmpdir}/rogue_drain.v1.container.zst"
rogue_blob_v2="${tmpdir}/rogue_drain.v2.container.zst"
if [[ -z "${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES:-}" ||
      ",${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES}," == *",stateless_tcp_drain_rogue_killed_at_bound,"* ]]
then
   write_stateless_plan "${rogue_plan_v1}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 true true
   write_stateless_plan "${rogue_plan_v2}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 true true
   build_blob_with_binary "${rogue_blob_v1}" "${stateless_app_id}" "${rogue_v1}" "${PINGPONG_BIN}" "ENV PINGPONG_IGNORE_STOP=1"
   # The successor must serve the same container port (19090); the alt
   # binary listens on 19091.
   build_blob_with_binary "${rogue_blob_v2}" "${stateless_app_id}" "${rogue_v2}" "${PINGPONG_BIN}"
fi
run_harness_case "stateless_tcp_drain_rogue_killed_at_bound" 300 \
   --deploy-plan-json="${rogue_plan_v1}" \
   --deploy-container-zstd="${rogue_blob_v1}" \
   --deploy-second-plan-json="${rogue_plan_v2}" \
   --deploy-second-container-zstd="${rogue_blob_v2}" \
   --deploy-second-start=5 \
   --deploy-second-rogue-drain=1 \
   "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
   --deploy-ping-port=19090 \
   --deploy-ping-payload=ping \
   --deploy-ping-expect=pong \
   --deploy-report-application="${stateless_app}" \
   --deploy-report-deployment=second \
   --deploy-report-state=DeploymentState::running \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-final-healthy-max=1 \
   --deploy-report-min-target=1 \
   --deploy-report-attempts=600
rg '^(ROGUE_|MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/stateless_tcp_drain_rogue_killed_at_bound.harness.log" 2>/dev/null || true

# Case 5c: a stateless TCP successor declares the primary's container port but
# its binary listens on another (the alt pingpong listens on 19091). Neuron
# never counts it healthy, so it is never routed and the primary is never
# withdrawn or stopped; the listener proof expires and fails it by name while
# the primary keeps serving every new connection.
wrongport_v1="$(next_version_id)"
wrongport_v2="$(next_version_id)"
wrongport_plan_v1="${tmpdir}/wrong_port.v1.plan.json"
wrongport_plan_v2="${tmpdir}/wrong_port.v2.plan.json"
wrongport_blob_v1="${tmpdir}/wrong_port.v1.container.zst"
wrongport_blob_v2="${tmpdir}/wrong_port.v2.container.zst"
if [[ -z "${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES:-}" ||
      ",${PRODIGY_DEV_DEPLOYMENTS_MATRIX_CASES}," == *",stateless_tcp_successor_wrong_port_keeps_primary,"* ]]
then
   write_stateless_plan "${wrongport_plan_v1}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 true true
   write_stateless_plan "${wrongport_plan_v2}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 true true
   build_blob_with_binary "${wrongport_blob_v1}" "${stateless_app_id}" "${wrongport_v1}" "${PINGPONG_BIN}"
   build_blob_with_binary "${wrongport_blob_v2}" "${stateless_app_id}" "${wrongport_v2}" "${PINGPONG_ALT_BIN}"
fi
run_harness_case "stateless_tcp_successor_wrong_port_keeps_primary" 300 \
   --deploy-plan-json="${wrongport_plan_v1}" \
   --deploy-container-zstd="${wrongport_blob_v1}" \
   --deploy-second-plan-json="${wrongport_plan_v2}" \
   --deploy-second-container-zstd="${wrongport_blob_v2}" \
   --deploy-second-start=5 \
   --deploy-second-wrong-port=1 \
   "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
   --deploy-ping-port=19090 \
   --deploy-ping-payload=ping \
   --deploy-ping-expect=pong
rg '^(WRONG_PORT_|MOTHERSHIP_DEPLOY|CASE_)' "${tmpdir}/stateless_tcp_successor_wrong_port_keeps_primary.harness.log" 2>/dev/null || true

# Case 6: stateful bad upgrade rollback.
case6_v1="$(next_version_id)"
case6_v2="$(next_version_id)"
case6_plan_v1="${tmpdir}/case6.stateful_upgrade_bad.v1.plan.json"
case6_plan_v2="${tmpdir}/case6.stateful_upgrade_bad.v2.plan.json"
case6_blob_v1="${tmpdir}/case6.stateful_upgrade_bad.v1.container.zst"
case6_blob_v2_bad="${tmpdir}/case6.stateful_upgrade_bad.v2.bad.container.zst"
write_stateful_plan "${case6_plan_v1}" "${stateful_app_id}" 1 256 64 0 1 true
write_stateful_plan "${case6_plan_v2}" "${stateful_app_id}" 1 256 64 1 1 true
build_blob_with_binary "${case6_blob_v1}" "${stateful_app_id}" "${case6_v1}" "${PINGPONG_BIN}"
build_blob_failing_binary "${case6_blob_v2_bad}" "${stateful_app_id}" "${case6_v2}"
run_harness_case "stateful_upgrade_rollback_bad" 170 \
   --deploy-plan-json="${case6_plan_v1}" \
   --deploy-container-zstd="${case6_blob_v1}" \
   --deploy-second-plan-json="${case6_plan_v2}" \
   --deploy-second-container-zstd="${case6_blob_v2_bad}" \
   --deploy-second-start=25 \
   --deploy-second-expect-accept=0 \
   --deploy-second-expect-text="SpinApplicationResponseCode::invalidPlan" \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateful_app}" \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-min-target=3 \
   --deploy-report-max-target-min=3 \
   --deploy-report-final-healthy-max=3 \
   --deploy-report-final-target-max=3

# Case 7: stateless scarcity forces machine-request path.
case7_version="$(next_version_id)"
case7_plan="${tmpdir}/case7.stateless_scarcity.plan.json"
case7_blob="${tmpdir}/case7.stateless_scarcity.container.zst"
write_stateless_plan "${case7_plan}" "${stateless_app_id}" 8 16 256 64 "1.0" "1.0" 0 1 false true
build_blob_with_binary "${case7_blob}" "${stateless_app_id}" "${case7_version}" "${PINGPONG_BIN}"
run_harness_case "stateless_scarcity_requests_machines" 70 \
   --deploy-plan-json="${case7_plan}" \
   --deploy-container-zstd="${case7_blob}" \
   --deploy-expect-accept=0 \
   --deploy-expect-text="can only fit" \
   --deploy-skip-probe=1

# Case 8: stateful scarcity forces machine-request path.
case8_version="$(next_version_id)"
case8_plan="${tmpdir}/case8.stateful_scarcity.plan.json"
case8_blob="${tmpdir}/case8.stateful_scarcity.container.zst"
write_stateful_plan "${case8_plan}" "${stateful_app_id}" 128 256 64 0 1 true
build_blob_with_binary "${case8_blob}" "${stateful_app_id}" "${case8_version}" "${PINGPONG_BIN}"
run_harness_case "stateful_scarcity_requests_machines" 90 \
   --deploy-plan-json="${case8_plan}" \
   --deploy-container-zstd="${case8_blob}" \
   --deploy-expect-accept=0 \
   --deploy-expect-text="can only fit" \
   --deploy-skip-probe=1

if [[ "${MODE}" == "ci" ]]
then
   # Case 9: compaction path for a stateless target.
   case9_a_version="$(next_version_id)"
   case9_b_version="$(next_version_id)"
   case9_c_version="$(next_version_id)"
   case9_plan_a="${tmpdir}/case9.compaction_stateless.a.plan.json"
   case9_plan_b="${tmpdir}/case9.compaction_stateless.b.plan.json"
   case9_plan_c="${tmpdir}/case9.compaction_stateless.c.plan.json"
   case9_blob_a="${tmpdir}/case9.compaction_stateless.a.container.zst"
   case9_blob_b="${tmpdir}/case9.compaction_stateless.b.container.zst"
   case9_blob_c="${tmpdir}/case9.compaction_stateless.c.container.zst"
   write_stateless_plan "${case9_plan_a}" "${stateless_app_id}" 2 3 256 64 "1.0" "0.5" 0 1 false true false
   write_stateless_plan "${case9_plan_b}" "${stateful_app_id}" 1 3 256 64 "1.0" "1.0" 0 1 false true false
   write_stateless_plan "${case9_plan_c}" "${secondary_app_id}" 1 6 256 64 "1.0" "1.0" 0 1 false true false
   build_blob_with_binary "${case9_blob_a}" "${stateless_app_id}" "${case9_a_version}" "${PINGPONG_NOPORT_BIN}"
   build_blob_with_binary "${case9_blob_b}" "${stateful_app_id}" "${case9_b_version}" "${PINGPONG_NOPORT_BIN}"
   build_blob_with_binary "${case9_blob_c}" "${secondary_app_id}" "${case9_c_version}" "${PINGPONG_NOPORT_BIN}"
   run_harness_case "stateless_compaction_path" 110 \
      --deploy-plan-json="${case9_plan_a}" \
      --deploy-container-zstd="${case9_blob_a}" \
      --deploy-second-plan-json="${case9_plan_b}" \
      --deploy-second-container-zstd="${case9_blob_b}" \
      --deploy-second-start=3 \
      --deploy-third-plan-json="${case9_plan_c}" \
      --deploy-third-container-zstd="${case9_blob_c}" \
      --deploy-third-start=15 \
      --deploy-skip-probe=1 \
      --deploy-report-application="${secondary_app}" \
      --deploy-report-min-healthy=1 \
      --deploy-report-final-healthy-min=1 \
      --deploy-report-min-target=1 \
      --deploy-report-max-target-min=1

   # Case 10: compaction path for a stateful target.
   case10_a_version="$(next_version_id)"
   case10_b_version="$(next_version_id)"
   case10_plan_a="${tmpdir}/case10.compaction_stateful.a.plan.json"
   case10_plan_b="${tmpdir}/case10.compaction_stateful.b.plan.json"
   case10_blob_a="${tmpdir}/case10.compaction_stateful.a.container.zst"
   case10_blob_b="${tmpdir}/case10.compaction_stateful.b.container.zst"
   write_stateless_plan "${case10_plan_a}" "${stateless_app_id}" 3 2 256 64 "1.0" "0.66" 0 1 false true
   write_stateful_plan "${case10_plan_b}" "${stateful_app_id}" 2 256 64 0 1 true
   build_blob_with_binary "${case10_blob_a}" "${stateless_app_id}" "${case10_a_version}" "${PINGPONG_NOPORT_BIN}"
   build_blob_with_binary "${case10_blob_b}" "${stateful_app_id}" "${case10_b_version}" "${PINGPONG_NOPORT_BIN}"
   run_harness_case "stateful_compaction_path" 130 \
      --deploy-plan-json="${case10_plan_a}" \
      --deploy-container-zstd="${case10_blob_a}" \
      --deploy-second-plan-json="${case10_plan_b}" \
      --deploy-second-container-zstd="${case10_blob_b}" \
      --deploy-second-start=3 \
      --deploy-skip-probe=1 \
      --deploy-report-application="${stateful_app}" \
      --deploy-report-min-healthy=1 \
      --deploy-report-final-healthy-min=1 \
      --deploy-report-min-target=3 \
      --deploy-report-max-target-min=3

   # Case 11: stateful good upgrade with update-in-place disabled.
   case11_v1="$(next_version_id)"
   case11_v2="$(next_version_id)"
   case11_plan_v1="${tmpdir}/case11.stateful_upgrade_no_inplace.v1.plan.json"
   case11_plan_v2="${tmpdir}/case11.stateful_upgrade_no_inplace.v2.plan.json"
   case11_blob_v1="${tmpdir}/case11.stateful_upgrade_no_inplace.v1.container.zst"
   case11_blob_v2="${tmpdir}/case11.stateful_upgrade_no_inplace.v2.container.zst"
   write_stateful_plan "${case11_plan_v1}" "${stateful_app_id}" 1 256 64 0 1 true
   write_stateful_plan "${case11_plan_v2}" "${stateful_app_id}" 1 256 64 0 1 false
   build_blob_with_binary "${case11_blob_v1}" "${stateful_app_id}" "${case11_v1}" "${PINGPONG_BIN}"
   build_blob_with_binary "${case11_blob_v2}" "${stateful_app_id}" "${case11_v2}" "${PINGPONG_ALT_BIN}"
   run_harness_case "stateful_upgrade_rollout_no_inplace" 170 \
      --deploy-plan-json="${case11_plan_v1}" \
      --deploy-container-zstd="${case11_blob_v1}" \
      --deploy-second-plan-json="${case11_plan_v2}" \
      --deploy-second-container-zstd="${case11_blob_v2}" \
      --deploy-second-start=25 \
      --deploy-skip-probe=1 \
      --deploy-report-application="${stateful_app}" \
      --deploy-report-min-healthy=3 \
      --deploy-report-final-healthy-min=3 \
      --deploy-report-min-target=3 \
      --deploy-report-max-target-min=3

   # Case 12: stateless compaction disabled by moveableDuringCompaction=false.
   case12_a_version="$(next_version_id)"
   case12_b_version="$(next_version_id)"
   case12_c_version="$(next_version_id)"
   case12_plan_a="${tmpdir}/case12.compaction_blocked_stateless.a.plan.json"
   case12_plan_b="${tmpdir}/case12.compaction_blocked_stateless.b.plan.json"
   case12_plan_c="${tmpdir}/case12.compaction_blocked_stateless.c.plan.json"
   case12_blob_a="${tmpdir}/case12.compaction_blocked_stateless.a.container.zst"
   case12_blob_b="${tmpdir}/case12.compaction_blocked_stateless.b.container.zst"
   case12_blob_c="${tmpdir}/case12.compaction_blocked_stateless.c.container.zst"
   write_stateless_plan "${case12_plan_a}" "${stateless_app_id}" 2 3 256 64 "1.0" "0.5" 0 1 false false false
   write_stateless_plan "${case12_plan_b}" "${stateful_app_id}" 1 3 256 64 "1.0" "1.0" 0 1 false false false
   write_stateless_plan "${case12_plan_c}" "${secondary_app_id}" 1 6 256 64 "1.0" "1.0" 0 1 false true false
   build_blob_with_binary "${case12_blob_a}" "${stateless_app_id}" "${case12_a_version}" "${PINGPONG_NOPORT_BIN}"
   build_blob_with_binary "${case12_blob_b}" "${stateful_app_id}" "${case12_b_version}" "${PINGPONG_NOPORT_BIN}"
   build_blob_with_binary "${case12_blob_c}" "${secondary_app_id}" "${case12_c_version}" "${PINGPONG_ALT_BIN}"
   run_harness_case "stateless_compaction_blocked_nonmoveable" 120 \
      --deploy-plan-json="${case12_plan_a}" \
      --deploy-container-zstd="${case12_blob_a}" \
      --deploy-second-plan-json="${case12_plan_b}" \
      --deploy-second-container-zstd="${case12_blob_b}" \
      --deploy-second-start=3 \
      --deploy-third-plan-json="${case12_plan_c}" \
      --deploy-third-container-zstd="${case12_blob_c}" \
      --deploy-third-start=3 \
      --deploy-third-expect-accept=0 \
      --deploy-third-expect-text="can only fit" \
      --deploy-skip-probe=1

   # Case 13: stateless machine lifecycle (deployed host crash -> drain + reschedule).
   case13_version="$(next_version_id)"
   case13_plan="${tmpdir}/case13.lifecycle_stateless_host_crash.plan.json"
   case13_blob="${tmpdir}/case13.lifecycle_stateless_host_crash.container.zst"
write_stateless_plan "${case13_plan}" "${stateless_app_id}" 2 1 256 64 "1.0" "0.5" 0 1 true true
   build_blob_with_binary "${case13_blob}" "${stateless_app_id}" "${case13_version}" "${PINGPONG_BIN}"
run_harness_case "stateless_machine_lifecycle_host_crash" 100 \
   --fault-mode=crash \
   --fault-targets=deployed-one \
   --fault-start=2 \
      --fault-duration=0 \
      --post-fault-window=40 \
      --expect-peer-recovery=1 \
      --deploy-plan-json="${case13_plan}" \
      --deploy-container-zstd="${case13_blob}" \
      "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
      --deploy-ping-port=19090 \
      --deploy-ping-payload=ping \
      --deploy-ping-expect=pong \
      --deploy-ping-after-fault=1 \
   --deploy-report-application="${stateless_app}" \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-min-target=2 \
   --deploy-report-max-target-min=2

   # Case 14: stateful machine lifecycle (deployed host crash -> drain + reschedule).
   case14_version="$(next_version_id)"
   case14_plan="${tmpdir}/case14.lifecycle_stateful_host_crash.plan.json"
   case14_blob="${tmpdir}/case14.lifecycle_stateful_host_crash.container.zst"
   write_stateful_plan "${case14_plan}" "${stateful_app_id}" 1 256 64 0 1 true
   build_blob_with_binary "${case14_blob}" "${stateful_app_id}" "${case14_version}" "${PINGPONG_BIN}"
   run_harness_case "stateful_machine_lifecycle_host_crash" 120 \
   --fault-mode=crash \
   --fault-targets=deployed-one \
   --fault-start=2 \
      --fault-duration=0 \
      --post-fault-window=40 \
      --expect-peer-recovery=1 \
      --deploy-plan-json="${case14_plan}" \
      --deploy-container-zstd="${case14_blob}" \
   --deploy-skip-probe=1 \
   --deploy-report-application="${stateful_app}" \
   --deploy-report-min-healthy=1 \
   --deploy-report-final-healthy-min=1 \
   --deploy-report-min-target=3 \
   --deploy-report-max-target-min=3

   # Case 14b: the master's machine, holding a stateful member, is lost for good.
   run_stateful_master_machine_loss_case

   # Case 15: cluster add-machine pressure path (scale-up request exceeds current cluster capacity).
   case15_v1="$(next_version_id)"
   case15_v2="$(next_version_id)"
   case15_plan_v1="${tmpdir}/case15.cluster_add_machine_request.v1.plan.json"
   case15_plan_v2="${tmpdir}/case15.cluster_add_machine_request.v2.plan.json"
   case15_blob_v1="${tmpdir}/case15.cluster_add_machine_request.v1.container.zst"
   case15_blob_v2="${tmpdir}/case15.cluster_add_machine_request.v2.container.zst"
   write_stateless_plan "${case15_plan_v1}" "${stateless_app_id}" 1 1 256 64 "1.0" "1.0" 0 1 true true
   write_stateless_plan "${case15_plan_v2}" "${stateless_app_id}" 8 16 256 64 "1.0" "1.0" 0 1 true true
   build_blob_with_binary "${case15_blob_v1}" "${stateless_app_id}" "${case15_v1}" "${PINGPONG_BIN}"
   build_blob_with_binary "${case15_blob_v2}" "${stateless_app_id}" "${case15_v2}" "${PINGPONG_ALT_BIN}"
   run_harness_case "cluster_add_machine_request_stateless" 140 \
      --deploy-plan-json="${case15_plan_v1}" \
      --deploy-container-zstd="${case15_blob_v1}" \
      --deploy-second-plan-json="${case15_plan_v2}" \
      --deploy-second-container-zstd="${case15_blob_v2}" \
      --deploy-second-start=10 \
      --deploy-second-expect-accept=0 \
      --deploy-second-expect-text="can only fit" \
      "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
      --deploy-ping-port=19090 \
      --deploy-ping-payload=ping \
      --deploy-ping-expect=pong \
      --deploy-report-application="${stateless_app}" \
      --deploy-report-min-healthy=1 \
      --deploy-report-final-healthy-min=1 \
      --deploy-report-min-target=1 \
      --deploy-report-max-target-min=1 \
      --deploy-report-final-target-max=1

   # Case 16: cluster remove-machine path (deployed host crash drains and reschedules workload).
   case16_version="$(next_version_id)"
   case16_plan="${tmpdir}/case16.cluster_remove_machine_stateless.plan.json"
   case16_blob="${tmpdir}/case16.cluster_remove_machine_stateless.container.zst"
   write_stateless_plan "${case16_plan}" "${stateless_app_id}" 2 1 256 64 "1.0" "0.5" 0 1 true true
   build_blob_with_binary "${case16_blob}" "${stateless_app_id}" "${case16_version}" "${PINGPONG_BIN}"
   run_harness_case "cluster_remove_machine_stateless_host_crash" 110 \
      --fault-mode=crash \
      --fault-targets=deployed-one \
      --fault-start=2 \
      --fault-duration=0 \
      --post-fault-window=45 \
      --expect-peer-recovery=1 \
      --deploy-plan-json="${case16_plan}" \
      --deploy-container-zstd="${case16_blob}" \
      "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}" \
      --deploy-ping-port=19090 \
      --deploy-ping-payload=ping \
      --deploy-ping-expect=pong \
      --deploy-ping-after-fault=1 \
      --deploy-report-application="${stateless_app}" \
      --deploy-report-min-healthy=1 \
      --deploy-report-final-healthy-min=1 \
      --deploy-report-min-target=2 \
      --deploy-report-max-target-min=2
fi

if [[ "${failed_cases}" -ne 0 ]]
then
   echo "FAIL: deployments matrix had ${failed_cases}/${total_cases} failing cases"
   exit 1
fi

echo "PASS: deployments matrix succeeded (${total_cases} cases, mode=${MODE})"
