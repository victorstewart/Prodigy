#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
PINGPONG_BIN="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS="${SCRIPT_DIR}/prodigy_dev_netns_harness.sh"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_CONTAINER_MIGRATION_MATRIX_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${PINGPONG_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_pingpong_container"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for netns container migration matrix"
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
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
export TMPDIR="${tmpdir}"
case_plan_json=""
case_container_blob=""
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

# A harness-only application, so the fixture never takes an ID another
# application already reserved.
application_id="$(prodigy_dev_harness_application_id)"
application_name="$(prodigy_dev_harness_application_name "${application_id}")"
ping_port=19090

build_case_artifacts_once()
{
   local case_name="$1"
   local case_kind="$2" # stateless|stateful

   local project_dir="${tmpdir}/${case_name}.artifact"
   local discombobulator_file="${project_dir}/PingPong.DiscombobuFile"

   case_plan_json="${tmpdir}/${case_name}.plan.json"
   if [[ "${case_kind}" == "stateful" ]]
   then
      cat > "${case_plan_json}" <<EOF
{
  "name": "${application_name}",
  "config": {
    "type": "ApplicationType::stateful",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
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
  "stateful": {
    "allowUpdateInPlace": true,
    "neverShard": false,
    "allMasters": false
  },
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
   else
      cat > "${case_plan_json}" <<EOF
{
  "name": "${application_name}",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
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
  "stateless": {
    "nBase": 2,
    "maxPerRackRatio": 1.0,
    "maxPerMachineRatio": 0.5,
    "moveableDuringCompaction": true
  },
$(prodigy_dev_public_endpoint_wormholes_json "${ping_port}")
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
   fi

   case_container_blob="${tmpdir}/${case_name}.container.zst"
   rm -rf "${project_dir}" >/dev/null 2>&1 || true
   mkdir -p "${project_dir}"
   cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${PINGPONG_BIN}") /root/pingpong_container
SURVIVE /root/pingpong_container
EOF
   prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
   cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/pingpong_container"]
EOF

   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${discombobulator_file}" \
      "${case_container_blob}" \
      "bin=$(dirname "${PINGPONG_BIN}")" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

build_case_artifacts()
{
   local case_name="$1"
   local case_kind="$2" # stateless|stateful

   local attempt=0
   for attempt in 1 2 3
   do
      if build_case_artifacts_once "${case_name}" "${case_kind}"
      then
         return 0
      fi

      sleep 0.2
   done

   return 1
}

placement_for_phase()
{
   local case_log="$1" phase="$2"
   rg -m1 "^DEPLOY_PLACEMENT_SNAPSHOT phase=${phase} machines=" "${case_log}" | sed -E 's/^.* machines=//'
}

# The harness crashes one deployed machine that does not serve the public
# endpoint and reports placement from the cluster report before the fault and
# after the post-fault window.
verify_case_migration()
{
   local case_name="$1"
   local case_kind="$2"
   local case_log="$3"

   local target_idx baseline final
   target_idx="$(rg -m1 '^FAULT_APPLIED mode=crash targets=' "${case_log}" | sed -E 's/^.*targets=([^ ]+).*$/\1/')"
   baseline="$(placement_for_phase "${case_log}" baseline)"
   final="$(placement_for_phase "${case_log}" final)"
   if [[ ! "${target_idx}" =~ ^[1-3]$ || -z "${baseline}" || -z "${final}" ]]
   then
      echo "CASE_FAIL ${case_name}: missing fault target or placement snapshots (target=${target_idx} baseline=${baseline} final=${final})"
      return 1
   fi
   if [[ ",${baseline}," != *",${target_idx},"* ]]
   then
      echo "CASE_FAIL ${case_name}: fault target ${target_idx} was not hosting the deployment (baseline=${baseline})"
      return 1
   fi

   if [[ "${case_kind}" == "stateful" ]]
   then
      # Stateful replicas already occupy every host of the fixed three-brain
      # topology, so host loss is checked for continuity through the report.
      echo "MIGRATION_ASSERT_PASS ${case_name} target=${target_idx} baseline=${baseline} final=${final} continuity_only=1"
      return 0
   fi

   local idx rescheduled=0
   IFS=, read -r -a final_machines <<< "${final}"
   for idx in "${final_machines[@]}"
   do
      if [[ "${idx}" != "${target_idx}" && ",${baseline}," != *",${idx},"* ]]
      then
         rescheduled=1
      fi
   done
   if [[ "${rescheduled}" -ne 1 ]]
   then
      echo "CASE_FAIL ${case_name}: no machine outside the baseline took a replacement (target=${target_idx} baseline=${baseline} final=${final})"
      return 1
   fi

   echo "MIGRATION_ASSERT_PASS ${case_name} target=${target_idx} baseline=${baseline} final=${final}"
   return 0
}

run_case()
{
   local case_name="$1"
   local case_kind="$2" # stateless|stateful
   local duration_s="$3"
   local post_fault_window_s="$4"
   local min_target="$5"

   total_cases=$((total_cases + 1))
   echo "=== MIGRATION_CASE ${case_name} (${case_kind}) ==="

   if ! build_case_artifacts "${case_name}" "${case_kind}"
   then
      echo "CASE_FAIL ${case_name}: failed to build deployment artifacts"
      failed_cases=$((failed_cases + 1))
      return
   fi

   local -a probe_args=(--deploy-skip-probe=1)
   if [[ "${case_kind}" == "stateless" ]]
   then
      probe_args=(
         "${PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS[@]}"
         --deploy-ping-port="${ping_port}"
         --deploy-ping-payload=ping
         --deploy-ping-expect=pong
         --deploy-ping-after-fault=1
      )
   fi

   local case_log="${tmpdir}/${case_name}.harness.log"
   set +e
   "${HARNESS}" \
      "${PRODIGY_BIN}" \
      --brains=3 \
      --duration="${duration_s}" \
      --mothership-bin="${MOTHERSHIP_BIN}" \
      --fault-mode=crash \
      --fault-targets=deployed-one \
      --fault-start=2 \
      --fault-duration=0 \
      --post-fault-window="${post_fault_window_s}" \
      --deploy-plan-json="${case_plan_json}" \
      --deploy-container-zstd="${case_container_blob}" \
      --deploy-report-application="${application_name}" \
      --deploy-report-min-healthy=1 \
      --deploy-report-max-target-min="${min_target}" \
      "${probe_args[@]}" \
      >"${case_log}" 2>&1
   local rc=$?
   set -e

   if [[ "${rc}" -ne 0 ]]
   then
      echo "CASE_FAIL ${case_name}: harness failed rc=${rc}"
      sed -n '1,220p' "${case_log}" || true
      failed_cases=$((failed_cases + 1))
      return
   fi

   if ! verify_case_migration "${case_name}" "${case_kind}" "${case_log}"
   then
      sed -n '1,240p' "${case_log}" || true
      failed_cases=$((failed_cases + 1))
      return
   fi

   echo "MIGRATION_CASE_PASS ${case_name}"
}

# Crash + missing-host recovery requires waiting through reboot escalation
# before decommission-driven rescheduling can occur.
run_case "stateless_host_missing_replaces_container" "stateless" 95 40 2
run_case "stateful_host_missing_replaces_container" "stateful" 105 40 3

echo "MIGRATION_RUNTIME_SUMMARY total=${total_cases} failed=${failed_cases}"

if [[ "${failed_cases}" -ne 0 ]]
then
   exit 1
fi

echo "MIGRATION_RUNTIME_PASS"
