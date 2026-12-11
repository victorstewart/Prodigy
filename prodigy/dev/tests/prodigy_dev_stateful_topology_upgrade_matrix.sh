#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
PINGPONG_BIN="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS="${SCRIPT_DIR}/prodigy_dev_netns_harness.sh"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_STATEFUL_TOPOLOGY_UPGRADE_MATRIX_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${PINGPONG_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_pingpong_container"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for netns stateful topology upgrade matrix"
   exit 77
fi

for path in "${PRODIGY_BIN}" "${MOTHERSHIP_BIN}" "${PINGPONG_BIN}" "${HARNESS}"
do
   if [[ ! -x "${path}" ]]
   then
      echo "FAIL: required executable is not available: ${path}"
      exit 1
   fi
done

deps=(awk btrfs cargo mkfs.btrfs mount umount stat zstd timeout ip rg nproc)
for cmd in "${deps[@]}"
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

# The largest overlap keeps a three-core source beside a five-core target.
# Runtime reserves two additional CPUs; fake inventory cannot supply real CPUs.
available_cpus="$(nproc)"
if [[ "${available_cpus}" -lt 10 ]]
then
   echo "FAIL: stateful topology matrix requires at least 10 available CPUs (3 source + 5 target + 2 reserved); got ${available_cpus}"
   exit 1
fi

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
PINGPONG_BIN="$(readlink -f "${PINGPONG_BIN}" 2>/dev/null || printf '%s' "${PINGPONG_BIN}")"
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
export TMPDIR="${tmpdir}"
failed_cases=0
total_cases=0
selected_case="${PRODIGY_DEV_STATEFUL_TOPOLOGY_CASE:-}"
case "${selected_case}" in
   ""|stateful_vertical_core_raise_blue_green_cutover|stateful_odd_core_raise_blue_green_cutover|stateful_topology_upgrade_crash_recovery|stateful_repeated_topology_raise_soak) ;;
   *) echo "FAIL: unknown stateful topology case: ${selected_case}" >&2; exit 2 ;;
esac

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

# The default payload qualifies controller scheduling. Supplying the native
# Cold binary runs the same load/hold/fault assertions through the HSE path.
# The default payload is a harness-only application; production MeshRegistry
# IDs carry their own admission contracts (App6 is Nametag).
topology_application_id="$(prodigy_dev_harness_application_id)"
topology_application="$(prodigy_dev_harness_application_name "${topology_application_id}")"
topology_metric=pingpong.requests
native_cold=${PRODIGY_DEV_TOPOLOGY_COLD_BIN:-}
native_harness_options=()
if [[ -n "$native_cold" ]]; then
   [[ -x "$native_cold" && -r "${NAMETAG_ROOT:?}/infrastructure/prodigy/dev/tests/discombobulator_container_packaging.sh" ]]
   source "$NAMETAG_ROOT/infrastructure/prodigy/dev/tests/discombobulator_container_packaging.sh"
   discombobulator_prepare "$tmpdir"
   topology_application=Cold
   topology_application_id=4 # production Cold: the native binary carries its admission contract
   topology_metric=kv.battery.shardPressure
   native_harness_options+=(--internal-transport-profile=aegis-x25519-v1)
fi

build_blob_with_binary()
{
   local out_blob="$1"
   local app_id="$2"
   local version_id="$3"
   local project_dir="${tmpdir}/artifact-${app_id}-${version_id}"
   local discombobulator_file="${project_dir}/PingPong.DiscombobuFile"

   if [[ -n "$native_cold" ]]; then
      local soname arrow path rest
      local -a libraries=()
      while read -r soname arrow path rest; do
         [[ "$arrow" == '=>' && "$path" == /* && "$soname" != */* ]] || continue
         libraries+=("$(readlink -e "$path")" "/usr/lib/$soname")
      done < <(ldd "$native_cold")
      discombobulator_package_binary "$native_cold" /root/cold "$app_id" "$version_id" "$out_blob" "${libraries[@]}"
      return
   fi

   rm -rf "${project_dir}" >/dev/null 2>&1 || true
   mkdir -p "${project_dir}"
   cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${PINGPONG_BIN}") /root/pingpong_container
SURVIVE /root/pingpong_container
EOF
   prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
   cat >> "${discombobulator_file}" <<'EOF'
ENV PINGPONG_PERIODIC_METRIC_INTERVAL_MS=1000
EXECUTE ["/root/pingpong_container"]
EOF

   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${discombobulator_file}" \
      "${out_blob}" \
      "bin=$(dirname "${PINGPONG_BIN}")" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

write_stateful_topology_upgrade_plan()
{
   local out_json="$1"
   local n_logical_cores="${2:-2}"
   local increment="${3:-2}"
   local memory_mb="${4:-256}"
   local storage_mb="${5:-64}"
   local filesystem_mb=64
   if [[ -n "$native_cold" ]]; then
      filesystem_mb=256
      storage_mb=1024
      memory_mb=1024
   fi

   cat > "${out_json}" <<EOF
{
  "name": "${topology_application}",
  "config": {
    "type": "ApplicationType::stateful",
    "architecture": "${target_arch}",
    "filesystemMB": ${filesystem_mb},
    "storageMB": ${storage_mb},
    "memoryMB": ${memory_mb},
    "nLogicalCores": ${n_logical_cores},
    "msTilHealthy": 2000,
    "sTilHealthcheck": 3,
    "sTilKillable": 30
  },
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
  "verticalScalers": [
    {
      "name": "${topology_metric}",
      "resource": "ScalingDimension::cpu",
      "increment": ${increment},
      "percentile": 90,
      "lookbackSeconds": 15,
      "minEvaluationIntervalSeconds": 120,
      "threshold": 0.000001,
      "direction": "upscale"
   }
  ],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

build_case_artifacts()
{
   local case_name="$1"
   local app_id="$2"
   local n_logical_cores="$3"
   local increment="$4"

   # Every case runs in a fresh harness cluster, so this plan is the
   # application's first submit and Mothership assigns version 1.
   case_version_id=1
   case_plan_json="${tmpdir}/${case_name}.plan.json"
   case_container_blob="${tmpdir}/${case_name}.container.zst"
   write_stateful_topology_upgrade_plan "${case_plan_json}" "${n_logical_cores}" "${increment}"
   build_blob_with_binary "${case_container_blob}" "${app_id}" "${case_version_id}"
}

run_case()
{
   local case_name="$1"
   shift

   if [[ -n "${selected_case}" && "${selected_case}" != "${case_name}" ]]
   then
      return 0
   fi
   total_cases=$((total_cases + 1))
   echo "=== STATEFUL_TOPOLOGY_CASE ${case_name} ==="

   local case_timeout=420
   if [[ -n "$native_cold" && "$case_name" == stateful_repeated_topology_raise_soak ]]; then
      # The native store must complete both cutovers before the five-minute hold.
      case_timeout=900
   fi
   # TERM only: the harness traps must finish removeCluster (no kill-after).
   if PRODIGY_AUTOSCALE_TRACE=1 \
      PRODIGY_STATEFUL_TOPOLOGY_ROLLBACK_WINDOW_SECONDS=0 \
      PRODIGY_DEV_REQUIRE_BRAIN_LOG_ATTEMPTS=240 \
      timeout --preserve-status "${PRODIGY_DEV_STATEFUL_TOPOLOGY_CASE_TIMEOUT_SECONDS:-${case_timeout}}s" \
      "${HARNESS}" "${PRODIGY_BIN}" "$@" "${native_harness_options[@]}"
   then
      echo "STATEFUL_TOPOLOGY_CASE_PASS ${case_name}"
      return
   fi

   echo "STATEFUL_TOPOLOGY_CASE_FAIL ${case_name}"
   failed_cases=$((failed_cases + 1))
   if [[ "${PRODIGY_DEV_STATEFUL_TOPOLOGY_STOP_ON_FAILURE:-0}" == 1 ]]
   then
      echo "STATEFUL_TOPOLOGY_RUNTIME_SUMMARY total=${total_cases} failed=${failed_cases} stoppedEarly=1"
      return 1
   fi
}

# NOTE(plan-schema): scalers have no plan bounds. These cases previously
# capped the vertical CPU scaler with maxValue (4 or 5 cores). The always-firing
# scaler now keeps raising cores while machine resources allow, so each case
# asserts the named topology raises and relies on the fake machines' logical
# cores (--test-machine-logical-cores) to end growth before the steady-state
# report checks.
build_case_artifacts "even_worker_raise" "$topology_application_id" 2 2
run_case "stateful_vertical_core_raise_blue_green_cutover" \
   --brains=3 \
   --test-machine-logical-cores=32 \
   --duration=180 \
   --expect-full-brain-registration=1 \
   --mothership-bin="${MOTHERSHIP_BIN}" \
   --mothership-autoscale-interval-seconds=3 \
   --deploy-plan-json="${case_plan_json}" \
   --deploy-container-zstd="${case_container_blob}" \
   --deploy-report-application="$topology_application" \
   --deploy-report-version-id="${case_version_id}" \
   --deploy-report-attempts=800 \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-final-healthy-max=3 \
   --deploy-report-min-target=3 \
   --deploy-report-final-target-max=3 \
   --deploy-report-max-deployed-min=6 \
   --deploy-report-final-deployed-max=3 \
   --deploy-report-max-crashes-max=0 \
   --deploy-report-runtime-cores-min=2 \
   --deploy-report-runtime-cores-max-min=4 \
   --deploy-report-require-scaler="$topology_metric" \
   --deploy-report-require-scaler-value-min=1 \
   --deploy-skip-probe=1 \
   --require-brain-log-substring="stateful topology upgrade arm" \
   --require-brain-log-substring="autoscale topologyCutover" \
   --require-brain-log-substring="cores=2->4 workers=1->2"

build_case_artifacts "odd_worker_raise" "$topology_application_id" 3 2
run_case "stateful_odd_core_raise_blue_green_cutover" \
   --brains=3 \
   --test-machine-logical-cores=32 \
   --duration=180 \
   --expect-full-brain-registration=1 \
   --mothership-bin="${MOTHERSHIP_BIN}" \
   --mothership-autoscale-interval-seconds=3 \
   --deploy-plan-json="${case_plan_json}" \
   --deploy-container-zstd="${case_container_blob}" \
   --deploy-report-application="$topology_application" \
   --deploy-report-version-id="${case_version_id}" \
   --deploy-report-attempts=800 \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-final-healthy-max=3 \
   --deploy-report-min-target=3 \
   --deploy-report-final-target-max=3 \
   --deploy-report-max-deployed-min=6 \
   --deploy-report-final-deployed-max=3 \
   --deploy-report-max-crashes-max=0 \
   --deploy-report-runtime-cores-min=3 \
   --deploy-report-runtime-cores-max-min=5 \
   --deploy-report-require-scaler="$topology_metric" \
   --deploy-report-require-scaler-value-min=1 \
   --deploy-skip-probe=1 \
   --require-brain-log-substring="stateful topology upgrade arm" \
   --require-brain-log-substring="autoscale topologyCutover" \
   --require-brain-log-substring="cores=3->5 workers=1->3"

build_case_artifacts "topology_crash_recovery" "$topology_application_id" 2 2
run_case "stateful_topology_upgrade_crash_recovery" \
   --brains=3 \
   --test-machine-logical-cores=32 \
   --duration=210 \
   --expect-full-brain-registration=1 \
   --expect-master-available=1 \
   --expect-peer-recovery=1 \
   --fault-mode=crash \
   --fault-targets=deployed \
   --fault-start=10 \
   --fault-duration=4 \
   --post-fault-window=30 \
   --mothership-bin="${MOTHERSHIP_BIN}" \
   --mothership-autoscale-interval-seconds=3 \
   --deploy-plan-json="${case_plan_json}" \
   --deploy-container-zstd="${case_container_blob}" \
   --deploy-report-application="$topology_application" \
   --deploy-report-version-id="${case_version_id}" \
   --deploy-report-attempts=900 \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-final-healthy-max=3 \
   --deploy-report-min-target=3 \
   --deploy-report-final-target-max=3 \
   --deploy-report-max-deployed-min=6 \
   --deploy-report-final-deployed-max=3 \
   --deploy-report-runtime-cores-min=2 \
   --deploy-report-runtime-cores-max-min=4 \
   --deploy-report-require-scaler="$topology_metric" \
   --deploy-report-require-scaler-value-min=1 \
   --deploy-skip-probe=1 \
   --require-brain-log-substring="stateful topology upgrade arm" \
   --require-brain-log-substring="autoscale topologyCutover"

build_case_artifacts "repeated_odd_soak" "$topology_application_id" 1 2
run_case "stateful_repeated_topology_raise_soak" \
   --deploy-report-success-hold-ms=300000 \
   --brains=3 \
   --test-machine-logical-cores=32 \
   --duration=300 \
   --expect-full-brain-registration=1 \
   --mothership-bin="${MOTHERSHIP_BIN}" \
   --mothership-autoscale-interval-seconds=3 \
   --deploy-plan-json="${case_plan_json}" \
   --deploy-container-zstd="${case_container_blob}" \
   --deploy-report-application="$topology_application" \
   --deploy-report-version-id="${case_version_id}" \
   --deploy-report-attempts=3000 \
   --deploy-report-min-healthy=3 \
   --deploy-report-final-healthy-min=3 \
   --deploy-report-final-healthy-max=3 \
   --deploy-report-min-target=3 \
   --deploy-report-final-target-max=3 \
   --deploy-report-max-deployed-min=6 \
   --deploy-report-final-deployed-max=3 \
   --deploy-report-max-crashes-max=0 \
   --deploy-report-runtime-cores-min=1 \
   --deploy-report-runtime-cores-max-min=5 \
   --deploy-report-require-scaler="$topology_metric" \
   --deploy-report-require-scaler-value-min=1 \
   --deploy-skip-probe=1 \
   --require-brain-log-substring="stateful topology upgrade arm" \
   --require-brain-log-substring="autoscale topologyCutover" \
   --require-brain-log-substring="cores=1->3 workers=1->1" \
   --require-brain-log-substring="cores=3->5 workers=1->3"

echo "STATEFUL_TOPOLOGY_RUNTIME_SUMMARY total=${total_cases} failed=${failed_cases}"

if [[ "${failed_cases}" -ne 0 ]]
then
   exit 1
fi

if [[ -n "${selected_case}" ]]
then
   [[ "${total_cases}" == 1 ]] || { echo "FAIL: selected case did not run" >&2; exit 1; }
   echo "STATEFUL_TOPOLOGY_SELECTED_CASE_PASS case=${selected_case}"
else
   echo "STATEFUL_TOPOLOGY_RUNTIME_PASS"
fi
