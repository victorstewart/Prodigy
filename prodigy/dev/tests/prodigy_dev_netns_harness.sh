#!/usr/bin/env bash
set -Eeuo pipefail

prodigy_bin="${1:-}"
shift || true

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

if [[ -z "${prodigy_bin}" || ! -x "${prodigy_bin}" ]]
then
   echo "usage: $0 /path/to/prodigy [Mothership test-cluster options]" >&2
   exit 2
fi

[[ "${EUID}" -eq 0 ]] || {
   echo "SKIP: Mothership test clusters require root" >&2
   exit 77
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "${script_dir}/../../.." && pwd -P)"
mkdir -p "${repo_root}/.run"

runner_mode=oneshot
runtime_qualification=
management_endpoint_address=
management_endpoint_port=43143
ordinary_observer_mothership=
two_cluster_coexistence=0
workspace_root=
manifest_path=
existing_cluster_name=
existing_workspace_root=
existing_manifest_path=
keep_existing_cluster=0
cleanup_receipt_path=
machines=3
brains=3
test_machine_logical_cores="${PRODIGY_DEV_TEST_MACHINE_LOGICAL_CORES:-8}"
test_machine_memory_mb="${PRODIGY_DEV_TEST_MACHINE_MEMORY_MB:-16384}"
test_machine_storage_mb="${PRODIGY_DEV_TEST_MACHINE_STORAGE_MB:-262144}"
duration=10
brain_bootstrap_family="${PRODIGY_DEV_BRAIN_BOOTSTRAP_FAMILY:-ipv4}"
internal_transport_profile=tls
inter_container_mtu=9000
enable_fake_ipv4_boundary="${PRODIGY_DEV_ENABLE_FAKE_IPV4_BOUNDARY:-0}"
mothership_bin=
mothership_autoscale_interval_seconds=180
mothership_update_prodigy_input=
mothership_update_start=2
mothership_plan_upgrade_target_bundle=
mothership_plan_upgrade_source_bundle=
mothership_plan_upgrade_operation_id=
update_continuity_probe=0
update_continuity_probe_interval_ms=250
update_continuity_max_failures=0
update_fault_receipt=
upgrade_qualification_case=
update_command_timeout=240
expect_os_update_recovery=0
# -1 skips the check; 0 forbids any OS update reboot; N waits for N rebooted machines.
expect_os_update_reboots=-1
# Requested through createCluster test.osUpdate: Mothership gives every fake
# machine this os-release identity and the Brains this update timing.
test_os_release_id=
test_os_release_version_id=
test_os_update_cadence_ms=0
test_os_update_command_reboot_deadline_ms=0
master_index=0
fault_mode=link
fault_targets=
fault_start=2
fault_wait_file=
fault_wait_timeout=60
fault_start_on_ready=0
fault_duration=0
fault_cycles=0
fault_down=1
fault_up=1
post_fault_window=8
fault_master_change_budget_ms="${PRODIGY_DEV_FAULT_MASTER_CHANGE_BUDGET_MS:-9000}"
update_master_change_budget_ms="${PRODIGY_DEV_UPDATE_MASTER_CHANGE_BUDGET_MS:-15000}"
update_order_budget_ms="${PRODIGY_DEV_UPDATE_ORDER_BUDGET_MS:-15000}"
expect_master_available=-1
expect_master_change=-1
expect_master_change_during_fault=-1
expect_peer_recovery=-1
expect_full_brain_registration=0
deploy_plan_json=
deploy_container_zstd=
deploy_expect_accept=1
deploy_expect_text=
deploy_second_plan_json=
deploy_second_container_zstd=
deploy_second_start=0
deploy_second_expect_accept=1
deploy_second_expect_text=
deploy_second_container_log_receipt=
deploy_second_receipt_ack_file=
deploy_final_logs=0
deploy_second_expect_in_place=0
# For a task primary deployment: poll Mothership's taskReport for the assigned
# version until it reaches this TaskExecutionState name (for example
# succeeded) and the report line also matches deploy_task_report_expect.
deploy_task_report_state=
deploy_task_report_expect=
deploy_task_report_attempts=240
deploy_second_rogue_drain=0
deploy_second_wrong_port=0
# With the in-place observation: the application's writerMode is
# localSingleWriter.  The relay must be paired with at most one member
# in every round and must follow the role as it moves.
deploy_single_holder=0
# A stateless relay subscribed to the in-place application's client service,
# deployed after the primary and served on the public endpoint: clients reach
# the stateful members only through it.
deploy_relay_plan_json=
deploy_relay_container_zstd=
deploy_third_plan_json=
deploy_third_container_zstd=
deploy_third_start=0
deploy_third_expect_accept=1
deploy_third_expect_text=
deploy_fourth_plan_json=
deploy_fourth_container_zstd=
deploy_fourth_start=0
deploy_fourth_expect_accept=1
deploy_fourth_expect_text=
deploy_fourth_container_log_receipt=
deploy_ping_port=0
deploy_ping_payload=ping
deploy_ping_expect=pong
deploy_ping_all=0
deploy_ping_after_fault=0
# After a permanent fault (--fault-duration=0), require the application report
# constraints again and require every report the new master serves for the
# application after the fault to carry a nonzero target: a failover must never
# report an empty deployment.
deploy_report_after_permanent_fault=0
deploy_skip_probe=0
# Serve the primary deployment on a Mothership-registered wormhole address and
# probe only that address. Container network namespaces are not reachable at
# the machine addresses, and admission rejects host-network plans.
deploy_public_endpoint=0
deploy_report_application=
# Require the selected deployment block to report this state, for example
# DeploymentState::running after a canary is promoted or a bad version rolls back.
deploy_report_state=
# Select the version Mothership assigned to one deployment of this run
# (primary, second, third or fourth) instead of the newest deployment.
deploy_report_deployment=
deploy_assigned_version_primary=
deploy_assigned_version_second=
deploy_assigned_version_third=
deploy_assigned_version_fourth=
deploy_report_version_id=0
deploy_report_version_min=0
deploy_report_attempts=180
deploy_report_min_healthy=0
deploy_report_max_healthy_min=0
deploy_report_final_healthy_min=0
deploy_report_final_healthy_max=-1
deploy_report_min_target=0
deploy_report_max_target_min=0
deploy_report_final_target_max=-1
deploy_report_min_deployed=0
deploy_report_max_deployed_min=0
deploy_report_final_deployed_max=-1
deploy_report_min_shard_groups=0
deploy_report_max_shard_groups_min=0
deploy_report_final_shard_groups_max=-1
deploy_report_max_crashes_max=-1
deploy_report_runtime_cores_min=0
deploy_report_runtime_memory_min_mb=0
deploy_report_runtime_storage_min_mb=0
deploy_report_runtime_cores_max_min=0
deploy_report_runtime_memory_max_min_mb=0
deploy_report_runtime_storage_max_min_mb=0
deploy_report_require_scaler=
deploy_report_require_scaler_value_min=0
deploy_report_traffic_burst=1
deploy_report_success_hold_ms="${PRODIGY_DEV_DEPLOY_REPORT_SUCCESS_HOLD_MS:-2500}"
deploy_report_floor_min_runtime_ms="${PRODIGY_DEV_DEPLOY_REPORT_FLOOR_MIN_RUNTIME_MS:-0}"
deploy_report_poll_interval_ms="${PRODIGY_DEV_DEPLOY_REPORT_POLL_INTERVAL_MS:-300}"
deploy_mesh_mode=
deploy_mesh_require_all=0
declare -a required_log_substrings=()
declare -a required_cluster_report_substrings=()

while [[ $# -gt 0 ]]
do
   case "$1" in
      --runtime-qualification=*)
         runtime_qualification="${1#*=}"
         ;;
      --internal-transport-profile=*)
         internal_transport_profile="${1#*=}"
         [[ "${internal_transport_profile}" == tls || "${internal_transport_profile}" == aegis-x25519-v1 ]] || fail "unsupported internal transport profile"
         ;;
      --ordinary-observer-mothership=*)
         ordinary_observer_mothership="${1#*=}"
         ;;
      --two-cluster-coexistence=*)
         two_cluster_coexistence="${1#*=}"
         ;;
      --require-brain-log-substring=*)
         required_log_substrings+=("${1#*=}")
         ;;
      --require-cluster-report-substring=*)
         required_cluster_report_substrings+=("${1#*=}")
         ;;
      --existing-cluster-name=*)
         existing_cluster_name="${1#*=}"
         ;;
      --workspace-root=*)
         fail "Mothership derives and owns the test-cluster workspace; --workspace-root is no longer a harness option"
         ;;
      --existing-workspace-root=*)
         existing_workspace_root="${1#*=}"
         ;;
      --existing-manifest-path=*)
         existing_manifest_path="${1#*=}"
         ;;
      --keep-existing-cluster=*)
         keep_existing_cluster="${1#*=}"
         ;;
      --cleanup-receipt-path=*)
         cleanup_receipt_path="${1#*=}"
         ;;
      --tunnel-ebpf=*|--host-ingress-ebpf=*|--host-egress-ebpf=*|--fake-ipv4-boundary-ebpf=*|--private-ipv4-prefix=*|--switchboard-gateway-index=*)
         fail "runtime-owned artifact and network overrides are no longer harness options: ${1%%=*}"
         ;;
      --deploy-final-logs=1|--deploy-final-logs=pulse)
         [[ "$deploy_final_logs" == 0 ]] || fail "duplicate final log request"
         deploy_final_logs="${1#*=}"
         ;;
      --deploy-second-receipt-ack-file=*)
         [[ -z "$deploy_second_receipt_ack_file" && -n "${1#*=}" ]] || fail "expected one nonempty second receipt acknowledgement path"
         deploy_second_receipt_ack_file="${1#*=}"
         ;;
      --fault-wait-file=*)
         fault_wait_file="${1#*=}"
         ;;
      --fault-wait-timeout=*)
         fault_wait_timeout="${1#*=}"
         ;;
      --mothership-plan-upgrade-target-bundle=*|--mothership-plan-upgrade-source-bundle=*|--mothership-plan-upgrade-operation-id=*|--update-continuity-probe=*|--update-continuity-probe-interval-ms=*|--update-continuity-max-failures=*|--update-fault-receipt=*|--update-command-timeout=*|--upgrade-qualification-case=*|--deploy-second-expect-in-place=*|--deploy-second-rogue-drain=*|--deploy-second-wrong-port=*|--deploy-relay-plan-json=*|--deploy-relay-container-zstd=*|--deploy-task-report-state=*|--deploy-task-report-expect=*|--deploy-task-report-attempts=*|--deploy-single-holder=*)
         key="${1%%=*}"
         key="${key#--}"
         key="${key//-/_}"
         printf -v "${key}" '%s' "${1#*=}"
         ;;
      --runner-mode=*|--manifest-path=*|--machines=*|--brains=*|--test-machine-logical-cores=*|--test-machine-memory-mb=*|--test-machine-storage-mb=*|--duration=*|--brain-bootstrap-family=*|--inter-container-mtu=*|--enable-fake-ipv4-boundary=*|--mothership-bin=*|--mothership-autoscale-interval-seconds=*|--mothership-update-prodigy-input=*|--mothership-update-start=*|--expect-os-update-recovery=*|--expect-os-update-reboots=*|--test-os-release-id=*|--test-os-release-version-id=*|--test-os-update-cadence-ms=*|--test-os-update-command-reboot-deadline-ms=*|--master-index=*|--fault-mode=*|--fault-targets=*|--fault-start=*|--fault-start-on-ready=*|--fault-duration=*|--fault-cycles=*|--fault-down=*|--fault-up=*|--post-fault-window=*|--fault-master-change-budget-ms=*|--update-master-change-budget-ms=*|--update-order-budget-ms=*|--expect-master-available=*|--expect-master-change=*|--expect-master-change-during-fault=*|--expect-peer-recovery=*|--expect-full-brain-registration=*|--deploy-plan-json=*|--deploy-container-zstd=*|--deploy-expect-accept=*|--deploy-expect-text=*|--deploy-second-plan-json=*|--deploy-second-container-zstd=*|--deploy-second-start=*|--deploy-second-expect-accept=*|--deploy-second-expect-text=*|--deploy-second-container-log-receipt=*|--deploy-third-plan-json=*|--deploy-third-container-zstd=*|--deploy-third-start=*|--deploy-third-expect-accept=*|--deploy-third-expect-text=*|--deploy-fourth-plan-json=*|--deploy-fourth-container-zstd=*|--deploy-fourth-start=*|--deploy-fourth-expect-accept=*|--deploy-fourth-expect-text=*|--deploy-fourth-container-log-receipt=*|--deploy-ping-port=*|--deploy-ping-payload=*|--deploy-ping-expect=*|--deploy-ping-all=*|--deploy-ping-after-fault=*|--deploy-report-after-permanent-fault=*|--deploy-skip-probe=*|--deploy-public-endpoint=*|--deploy-report-application=*|--deploy-report-state=*|--deploy-report-deployment=*|--deploy-report-version-id=*|--deploy-report-version-min=*|--deploy-report-attempts=*|--deploy-report-min-healthy=*|--deploy-report-max-healthy-min=*|--deploy-report-final-healthy-min=*|--deploy-report-final-healthy-max=*|--deploy-report-min-target=*|--deploy-report-max-target-min=*|--deploy-report-final-target-max=*|--deploy-report-min-deployed=*|--deploy-report-max-deployed-min=*|--deploy-report-final-deployed-max=*|--deploy-report-min-shard-groups=*|--deploy-report-max-shard-groups-min=*|--deploy-report-final-shard-groups-max=*|--deploy-report-max-crashes-max=*|--deploy-report-runtime-cores-min=*|--deploy-report-runtime-memory-min-mb=*|--deploy-report-runtime-storage-min-mb=*|--deploy-report-runtime-cores-max-min=*|--deploy-report-runtime-memory-max-min-mb=*|--deploy-report-runtime-storage-max-min-mb=*|--deploy-report-require-scaler=*|--deploy-report-require-scaler-value-min=*|--deploy-report-traffic-burst=*|--deploy-report-success-hold-ms=*|--deploy-report-floor-min-runtime-ms=*|--deploy-report-poll-interval-ms=*|--deploy-mesh-mode=*|--deploy-mesh-require-all=*)
         key="${1%%=*}"
         key="${key#--}"
         key="${key//-/_}"
         printf -v "${key}" '%s' "${1#*=}"
         ;;
      *)
         echo "unknown argument: $1" >&2
         exit 2
         ;;
   esac
   shift
done

# An opted-in observer publishes its acknowledgement by renaming a complete
# file in the same directory. Pin that directory before launch, then require
# the name still to be absent immediately before announcing the receipt.
second_receipt_ack()
{
   python3 -IB - "${deploy_second_receipt_ack_file}" "${second_receipt_parent:-}" "${1:-}" "$deploy_final_logs" "${tmpdir:-}" <<'RECEIPT_ACK'
import os, stat, sys, time

path, expected, marker, final, tmp = sys.argv[1:]
parts = path.split('/')
if parts[0] or any(part in ('', '.', '..') for part in parts[1:]):
    sys.exit('expected an absolute acknowledgement path without aliases')

def parent():
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    for part in parts[1:-1]:
        child = os.open(part, flags, dir_fd=fd)
        os.close(fd)
        fd = child
    return fd

directory = parent()
identity = os.fstat(directory)
name = parts[-1]
if final in ('1', 'pulse'):
    if identity.st_uid != os.geteuid() or stat.S_IMODE(identity.st_mode) != 0o700:
        sys.exit('expected private roster directory')
    try:
        os.stat(name + '.roster', dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        sys.exit('roster must be fresh')
try:
    os.stat(name, dir_fd=directory, follow_symlinks=False)
except FileNotFoundError:
    pass
else:
    sys.exit('acknowledgement must be fresh')
token = f'{identity.st_dev}:{identity.st_ino}'
if not marker:
    print(token)
    sys.exit(0)
if token != expected:
    sys.exit('acknowledgement directory changed')
print(marker, flush=True)
deadline = time.monotonic() + 60
while time.monotonic() < deadline:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        continue
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 9:
        sys.exit('invalid acknowledgement file')
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    if (not os.path.samestat(info, os.fstat(fd)) or os.read(fd, 10) != b'captured\n' or
            not os.path.samestat(identity, os.fstat(parent())) or
            not os.path.samestat(info, os.stat(name, dir_fd=directory, follow_symlinks=False)) or
            os.fstat(fd).st_ctime_ns != info.st_ctime_ns):
        sys.exit('invalid acknowledgement')
    if final in ('1', 'pulse'):
        roster = name + '.roster'
        source = os.open(roster, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        meta = os.fstat(source)
        data = os.read(source, 1025)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
                meta.st_uid != identity.st_uid or stat.S_IMODE(meta.st_mode) != 0o600 or
                not 0 < len(data) == meta.st_size <= 1024 or
                not os.path.samestat(meta, os.stat(roster, dir_fd=directory, follow_symlinks=False)) or
                os.fstat(source).st_ctime_ns != meta.st_ctime_ns or
                not os.path.samestat(identity, os.fstat(parent()))):
            sys.exit('invalid terminal roster')
        with os.fdopen(os.open(tmp + '/final-logs.ack', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(f'{int(deadline * 1e9)} {time.monotonic_ns()}\n'.encode() + data)
    if time.monotonic() < deadline:
        sys.exit(0)
sys.exit('timed out waiting for receipt acknowledgement')
RECEIPT_ACK
}

if [[ "$deploy_final_logs" != 0 ]]
then
   [[ -n "$deploy_second_receipt_ack_file" && (
         ( "$deploy_final_logs" == 1 && "$deploy_report_application" == Truth && "$machines" == 4 ) ||
         ( "$deploy_final_logs" == pulse && "$deploy_report_application" == Pulse &&
           "$machines" == 3 && "$deploy_report_min_healthy" == 3 )
      ) && "$brains" == 3 && "$runner_mode" == oneshot &&
      -z "$existing_cluster_name$existing_workspace_root$existing_manifest_path$runtime_qualification" &&
      "$two_cluster_coexistence" == 0 &&
      "${PRODIGY_DEV_KEEP_TMP:-0}" == 1 && -z "$deploy_third_plan_json$deploy_fourth_plan_json" ]] ||
      fail "final logs require a fresh Truth (4) or Pulse (3) qualification with acknowledgement and kept evidence"
fi
if [[ -n "$deploy_second_receipt_ack_file" ]]
then
   [[ -n "$deploy_second_container_log_receipt" ]] || fail "acknowledgement requires a second container log receipt"
   second_receipt_parent="$(second_receipt_ack)" || fail "invalid second receipt acknowledgement path"
fi

if [[ "${runtime_qualification}" == management-endpoint || "${runtime_qualification}" == management-endpoint-fallback ]]
then
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" == apple-container && -n "${PRODIGY_DEV_APPLE_CONTAINER_ID:-}" &&
      "${PRODIGY_BPF_AUTHORIZATION:-}" == guest-only && "$(uname -r)" == *-appledev &&
      "$(systemd-detect-virt --container)" == container-other ]] ||
      fail "management endpoint qualification requires the launcher-verified Apple Container"
   [[ "${runner_mode}" == oneshot && -z "${existing_cluster_name}" && "${two_cluster_coexistence}" == 0 &&
      -z "${fault_targets}" && -z "${PRODIGY_MOTHERSHIP_TIDESDB_PATH:-}${PRODIGY_MOTHERSHIP_DAEMON_DIR:-}" ]] ||
      fail "management endpoint qualification owns its cluster, registry and faults"
   [[ ( "${machines}" == 3 && "${brains}" == 3 ) ||
      ( "${runtime_qualification}" == management-endpoint-fallback && "${machines}" == 1 && "${brains}" == 1 ) ]] ||
      fail "management endpoint qualification requires three Brains or a single-Brain fallback-only cluster"
   [[ -r "${deploy_plan_json}" && -r "${deploy_container_zstd}" ]] ||
      fail "management endpoint qualification needs the build-generated resolver plan and app artifact"
   enable_fake_ipv4_boundary=1
   management_endpoint_address=2602:fac0:0:12ab:34cd::42
fi

for command in jq mktemp rg sed timeout
do
   command -v "${command}" >/dev/null || {
      echo "SKIP: missing required command: ${command}" >&2
      exit 77
   }
done

unsigned()
{
   [[ "$1" =~ ^[0-9]+$ ]]
}

boolean()
{
   [[ "$1" == 0 || "$1" == 1 ]]
}

[[ -z "${deploy_task_report_state}" || "${deploy_task_report_state}" =~ ^(succeeded|failed|lost|cancelled|expired)$ ]] ||
   fail "--deploy-task-report-state must name a terminal TaskExecutionState"
[[ -z "${deploy_task_report_state}" || -n "${deploy_plan_json}" ]] || fail "--deploy-task-report-state requires a primary deployment"
[[ "${deploy_task_report_attempts}" =~ ^[1-9][0-9]*$ ]] || fail "--deploy-task-report-attempts must be positive"
[[ "${expect_os_update_reboots}" =~ ^(-1|0|[1-9][0-9]*)$ ]] || fail "--expect-os-update-reboots must be -1, 0, or a machine count"
[[ -z "${deploy_report_state}" || "${deploy_report_state}" =~ ^DeploymentState::(waitingToDeploy|canaries|deploying|running|decommissioning)$ ]] ||
   fail "--deploy-report-state must name a live DeploymentState"
[[ -z "${deploy_report_state}" || -n "${deploy_report_application}" ]] || fail "--deploy-report-state requires --deploy-report-application"
[[ -z "${deploy_report_deployment}" || "${deploy_report_deployment}" =~ ^(primary|second|third|fourth)$ ]] ||
   fail "--deploy-report-deployment must be primary, second, third or fourth"
[[ -z "${deploy_report_deployment}" || ( -n "${deploy_report_application}" && "${deploy_report_version_id}" == 0 ) ]] ||
   fail "--deploy-report-deployment requires --deploy-report-application and excludes --deploy-report-version-id"
for value in "${test_os_update_cadence_ms}" "${test_os_update_command_reboot_deadline_ms}" "${machines}" "${brains}" "${test_machine_logical_cores}" "${test_machine_memory_mb}" "${test_machine_storage_mb}" "${duration}" "${inter_container_mtu}" "${mothership_autoscale_interval_seconds}" "${update_command_timeout}" "${update_continuity_probe_interval_ms}" "${update_continuity_max_failures}" "${fault_start}" "${fault_wait_timeout}" "${fault_duration}" "${fault_cycles}" "${fault_down}" "${fault_up}" "${post_fault_window}" "${deploy_fourth_start}" "${deploy_ping_port}" "${deploy_report_attempts}" "${deploy_report_poll_interval_ms}"
do
   unsigned "${value}" || fail "numeric option is invalid: ${value}"
done
[[ "${machines}" -ge 1 && "${machines}" -le 128 && "${brains}" -ge 1 && "${brains}" -le "${machines}" ]] || fail "machines/brains shape is invalid"
if [[ -n "${fault_wait_file}" ]]
then
   [[ "${fault_wait_file}" == /* && ! -e "${fault_wait_file}" &&
      -d "$(dirname "${fault_wait_file}")" && ! -L "$(dirname "${fault_wait_file}")" ]] ||
      fail "fault wait file must name a new file in a non-symlink absolute directory"
fi
[[ "${runner_mode}" == oneshot || "${runner_mode}" == persistent ]] || fail "runner mode must be oneshot or persistent"
[[ "${brain_bootstrap_family}" =~ ^(ipv4|private6|public6|multihome6)$ ]] || fail "brain bootstrap family is invalid"
[[ "${fault_mode}" =~ ^(link|crash|flap)$ ]] || fail "fault mode is invalid"
for value in "${two_cluster_coexistence}" "${enable_fake_ipv4_boundary}" "${update_continuity_probe}" "${fault_start_on_ready}" "${expect_full_brain_registration}" "${deploy_expect_accept}" "${deploy_second_expect_accept}" "${deploy_third_expect_accept}" "${deploy_fourth_expect_accept}" "${deploy_ping_all}" "${deploy_ping_after_fault}" "${deploy_report_after_permanent_fault}" "${deploy_skip_probe}" "${deploy_public_endpoint}" "${deploy_report_version_min}" "${deploy_mesh_require_all}" "${expect_os_update_recovery}"
do
   boolean "${value}" || fail "boolean option is invalid: ${value}"
done
boolean "${keep_existing_cluster}" || fail "keep-existing-cluster must be boolean"
if [[ -n "${cleanup_receipt_path}" ]]
then
   [[ "${cleanup_receipt_path}" == /* && ! -e "${cleanup_receipt_path}" &&
      -d "$(dirname "${cleanup_receipt_path}")" && ! -L "$(dirname "${cleanup_receipt_path}")" ]] ||
      fail "cleanup receipt must name a new file in a non-symlink absolute directory"
fi
attach_existing_cluster=0
if [[ -n "${existing_cluster_name}" || -n "${existing_workspace_root}" || -n "${existing_manifest_path}" || "${keep_existing_cluster}" == 1 ]]
then
   [[ -n "${existing_cluster_name}" && -n "${existing_workspace_root}" && -n "${existing_manifest_path}" &&
      "${keep_existing_cluster}" == 1 ]] ||
      fail "existing cluster attach requires name, workspace, manifest, and keep-existing-cluster=1"
   [[ "${existing_cluster_name}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail "existing cluster name is invalid"
   [[ "${existing_workspace_root}" == /* && "${existing_manifest_path}" == /* ]] ||
      fail "existing cluster workspace and manifest must be absolute"
   [[ "${existing_workspace_root}" =~ ^/var/lib/prodigy-test-clusters/prodigy-vdc-0x[0-9a-fA-F]{1,32}$ ]] ||
      fail "existing cluster workspace must be the Mothership-derived test-cluster workspace"
   [[ -d "${existing_workspace_root}" && ! -L "${existing_workspace_root}" ]] ||
      fail "existing cluster workspace must be a non-symlink directory"
   [[ -f "${existing_manifest_path}" && ! -L "${existing_manifest_path}" ]] ||
      fail "existing cluster manifest must be a non-symlink regular file"
   [[ "$(readlink -f "${existing_manifest_path}")" == "$(readlink -f "${existing_workspace_root}")/test-cluster-manifest.json" ]] ||
      fail "existing cluster manifest must be the workspace test-cluster manifest"
   [[ -n "${PRODIGY_MOTHERSHIP_TIDESDB_PATH:-}" && "${PRODIGY_MOTHERSHIP_TIDESDB_PATH}" == /* &&
      -d "${PRODIGY_MOTHERSHIP_TIDESDB_PATH}" && ! -L "${PRODIGY_MOTHERSHIP_TIDESDB_PATH}" ]] ||
      fail "existing cluster attach requires a non-symlink absolute Mothership state directory"
   [[ "${runner_mode}" == oneshot && -z "${runtime_qualification}" && "${two_cluster_coexistence}" == 0 ]] ||
      fail "existing cluster attach only supports normal one-shot harness trials"
   attach_existing_cluster=1
fi
if [[ "${PRODIGY_DEV_STORAGE_MANAGED_POOL:-0}" == replicated ]]
then
   marker=/run/prodigy-disposable-linux
   [[ "$two_cluster_coexistence" == 0 && -z "$runtime_qualification" &&
      "$machines" =~ ^[34]$ && "$brains" == 3 && "$test_machine_storage_mb" == 12544 &&
      "$enable_fake_ipv4_boundary" == 0 && "${PRODIGY_DEV_TEST_BOUNDARY:-}" == wizard-kvm-guest ]] ||
      fail "replicated storage requires a private 3/3 or 4/3 KVM cluster with 12544 MiB per machine"
   [[ "$(systemd-detect-virt --vm)" == kvm && "$(stat -f -c %T /)" == overlayfs &&
      "$(stat -f -c %T /var/lib/prodigy-test-clusters)" == btrfs &&
      -f "$marker" && ! -L "$marker" && "$(stat -c %u:%g:%a "$marker")" == 0:0:600 &&
      "$(<"$marker")" == prodigy-disposable-linux-v1 &&
      -e /proc/self/ns/net && -e /proc/1/ns/net && -e /proc/self/ns/mnt && -e /proc/1/ns/mnt &&
      ! /proc/self/ns/net -ef /proc/1/ns/net && ! /proc/self/ns/mnt -ef /proc/1/ns/mnt ]] ||
      fail "replicated storage requires the isolated disposable KVM boundary"
fi
if [[ -n "${update_fault_receipt}" ]]
then
   fail "receipt-gated update faults require the typed per-member rollout receipt report; descriptive clusterReport updateStage is not a receipt"
fi
if [[ -n "${mothership_plan_upgrade_target_bundle}" || -n "${mothership_plan_upgrade_source_bundle}" || -n "${mothership_plan_upgrade_operation_id}" ]]
then
   [[ -n "${mothership_plan_upgrade_target_bundle}" && -n "${mothership_plan_upgrade_source_bundle}" && -n "${mothership_plan_upgrade_operation_id}" ]] ||
      fail "planUpgrade requires target bundle, source bundle, and canonical operation ID"
fi
if [[ -n "${mothership_update_prodigy_input}" ]]
then
   [[ "${mothership_plan_upgrade_operation_id}" =~ ^0x[0-9a-f]{1,32}$ &&
      ! "${mothership_plan_upgrade_operation_id}" =~ ^0x0+$ ]] ||
      fail "updateProdigy requires a nonzero lower-case 0x hex operation ID"
fi
if [[ -n "${upgrade_qualification_case}" ]]
then
   [[ "${upgrade_qualification_case}" =~ ^(serial-normal|follower-link-flap|controller-crash)$ ]] ||
      fail "unsupported upgrade qualification case: ${upgrade_qualification_case}"
   [[ -n "${mothership_update_prodigy_input}" && -n "${mothership_plan_upgrade_target_bundle}" ]] ||
      fail "upgrade qualification requires planUpgrade and updateProdigy inputs"
   [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && "${machines}" -ge 3 ]] ||
      fail "upgrade qualification requires an enabled deployment probe on at least three machines"
   [[ "${enable_fake_ipv4_boundary}" == 1 ]] ||
      fail "upgrade qualification probes a balancer-served public endpoint and requires the fake IPv4 boundary"
fi
harness_public_prefix_placeholder=__HARNESS_PUBLIC_ROUTABLE_PREFIX_UUID__
deploy_plan_files=()
for plan in "${deploy_plan_json}" "${deploy_relay_plan_json}" "${deploy_second_plan_json}" "${deploy_third_plan_json}" "${deploy_fourth_plan_json}"
do
   [[ -z "${plan}" ]] || deploy_plan_files+=("${plan}")
done
if [[ "${deploy_public_endpoint}" == 1 ]]
then
   [[ -z "${upgrade_qualification_case}" ]] || fail "upgrade qualification owns its public endpoint"
   [[ "${enable_fake_ipv4_boundary}" == 1 ]] ||
      fail "a public deployment endpoint is served through the fake IPv4 boundary and requires it"
   # With a relay, the relay is what the harness reaches; otherwise the primary.
   public_plan="${deploy_relay_plan_json:-${deploy_plan_json}}"
   public_role="${deploy_relay_plan_json:+relay}"
   [[ -n "${public_plan}" ]] && rg -qF "${harness_public_prefix_placeholder}" "${public_plan}" ||
      fail "a public deployment endpoint requires the ${public_role:-primary} plan to declare a wormhole on ${harness_public_prefix_placeholder}"
else
   for plan in "${deploy_plan_files[@]}"
   do
      ! rg -qF "${harness_public_prefix_placeholder}" "${plan}" ||
         fail "plan ${plan} declares the harness public endpoint without --deploy-public-endpoint=1"
   done
fi
# Applications run in their own network namespaces, which the machine
# addresses do not reach, so every application probe crosses a wormhole.
if [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && "${deploy_public_endpoint}" == 0 && -z "${upgrade_qualification_case}" ]]
then
   fail "application probes require --deploy-public-endpoint=1 or --deploy-skip-probe=1"
fi
boolean "${deploy_second_rogue_drain}" || fail "boolean option is invalid: ${deploy_second_rogue_drain}"
if [[ "${deploy_second_rogue_drain}" == 1 ]]
then
   [[ "${deploy_public_endpoint}" == 1 && "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 &&
      -n "${deploy_second_plan_json}" && "${deploy_second_expect_in_place}" == 0 ]] ||
      fail "rogue drain observation needs a public endpoint probe and a replacing second deployment"
fi
boolean "${deploy_second_wrong_port}" || fail "boolean option is invalid: ${deploy_second_wrong_port}"
if [[ "${deploy_second_wrong_port}" == 1 ]]
then
   [[ "${deploy_public_endpoint}" == 1 && "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 &&
      -n "${deploy_second_plan_json}" && "${deploy_second_expect_in_place}" == 0 && "${deploy_second_rogue_drain}" == 0 ]] ||
      fail "wrong-port observation needs a public endpoint probe and a replacing second deployment"
fi
if [[ -n "${deploy_relay_plan_json}" || -n "${deploy_relay_container_zstd}" ]]
then
   [[ -n "${deploy_relay_plan_json}" && -n "${deploy_relay_container_zstd}" ]] || fail "a relay deployment requires both plan and container"
   [[ "${deploy_second_expect_in_place}" == 1 && "${deploy_public_endpoint}" == 1 && "${deploy_ping_port}" -gt 0 ]] ||
      fail "a relay deployment serves in-place observation on the public endpoint and needs a probe port"
fi
if [[ "${update_continuity_probe}" == 1 ]]
then
   [[ -n "${mothership_update_prodigy_input}" ]] || fail "concurrent update probes require --mothership-update-prodigy-input"
   [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 ]] || fail "concurrent update probes require an enabled deployment probe"
   [[ -n "${deploy_report_application}" ]] || fail "concurrent update probes require --deploy-report-application"
fi
if [[ "${enable_fake_ipv4_boundary}" == 1 && "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != 1 ]]
then
   fail "fake IPv4 boundary requires explicitly authorized BPF attachment"
fi

prodigy_bin="$(readlink -f "${prodigy_bin}")"
if [[ -z "${mothership_bin}" ]]
then
   mothership_bin="$(dirname "${prodigy_bin}")/mothership"
fi
mothership_bin="$(readlink -f "${mothership_bin}")"
[[ -x "${mothership_bin}" ]] || fail "Mothership binary is not executable: ${mothership_bin}"
[[ -x "$(dirname "${mothership_bin}")/prodigy" ]] || fail "Mothership has no sibling Prodigy binary"
[[ "$(readlink -f "$(dirname "${mothership_bin}")/prodigy")" == "${prodigy_bin}" ]] || fail "Mothership and requested Prodigy must be sibling release artifacts"
# Mothership installs its sibling bundle on every fake machine, not the bare
# executable, so a bundle left over from an earlier build would test old code.
harness_installed_bundle="$(dirname "${mothership_bin}")/prodigy.$(uname -m).bundle.tar.zst"
[[ -r "${harness_installed_bundle}" ]] || fail "Mothership has no sibling Prodigy bundle: ${harness_installed_bundle}"
harness_bundle_contract="$(tar --zstd -tf "${harness_installed_bundle}" | rg '^(\./)?containers/plans/upgrade-compatibility[.]json$')" ||
   fail "the sibling Prodigy bundle has no upgrade contract: ${harness_installed_bundle}"
harness_bundle_prodigy="$(tar --zstd -xOf "${harness_installed_bundle}" -- "${harness_bundle_contract}" | jq -r '.prodigySHA256')"
[[ "${harness_bundle_prodigy}" == "$(sha256sum "${prodigy_bin}" | cut -d' ' -f1)" ]] ||
   fail "the Prodigy bundle Mothership installs was not built from the requested Prodigy; rebuild prodigy_bundle: ${harness_installed_bundle}"
if [[ -n "${runtime_qualification}" ]]
then
   export PRODIGY_DEV_ENABLE_FAKE_IPV4_BOUNDARY="${enable_fake_ipv4_boundary}"
   export PRODIGY_DEV_TEST_MACHINE_LOGICAL_CORES="${test_machine_logical_cores}"
   export PRODIGY_DEV_TEST_MACHINE_MEMORY_MB="${test_machine_memory_mb}"
   export PRODIGY_DEV_TEST_MACHINE_STORAGE_MB="${test_machine_storage_mb}"
   case "${runtime_qualification}" in
      management-endpoint|management-endpoint-fallback) ;;
      ordinary)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         ordinary_args=()
         if [[ -n "${ordinary_observer_mothership}" ]]; then
            [[ -x "${ordinary_observer_mothership}" ]] || fail "ordinary observer is not executable"
            ordinary_args+=(--observer-mothership "${ordinary_observer_mothership}")
         fi
         exec bash "${script_dir}/prodigy_dev_ordinary_qualification.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" "${ordinary_args[@]}"
         ;;
      stateful-topology)
         exec bash "${script_dir}/prodigy_dev_stateful_topology_upgrade_matrix.sh" "${prodigy_bin}" "${mothership_bin}" "$(dirname "${prodigy_bin}")/prodigy_pingpong_container_noport"
         ;;
      os-update)
         exec bash "${script_dir}/prodigy_dev_os_update_reimage_matrix.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      stateless-placement)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec "${script_dir}/prodigy_dev_placement_runtime_qualification.sh" "${prodigy_bin}" "${mothership_bin}" "${deploy_container_zstd}" "${deploy_plan_json}"
         ;;
      retained-follower)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec bash "${script_dir}/prodigy_dev_storage_multidrive_resize_smoke.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" follower-retained 0 \
            "$(dirname "${prodigy_bin}")/prodigy.$(uname -m).bundle.tar.zst"
         ;;
      *) fail "unknown runtime qualification scenario: ${runtime_qualification}" ;;
   esac
fi
if [[ "${two_cluster_coexistence}" == 1 ]]
then
   exec "${script_dir}/prodigy_dev_two_cluster_coexistence.sh" "${prodigy_bin}" "${mothership_bin}"
fi

tmpdir="$(mktemp -d "${repo_root}/.run/prodigy-dev-harness.XXXXXX")"
owned_mothership_state=0
if [[ "${attach_existing_cluster}" == 1 ]]
then
   workspace_root="${existing_workspace_root}"
   provider_manifest="${existing_manifest_path}"
   manifest_path="${existing_manifest_path}"
   cluster_name="${existing_cluster_name}"
   create_log="${tmpdir}/attach.log"
else
   # Mothership derives and owns the test workspace from the cluster UUID;
   # the harness reads it back from the createCluster report.
   workspace_root=
   provider_manifest=
   cluster_name="harness-$$-${RANDOM}"
   if [[ -z "${PRODIGY_MOTHERSHIP_TIDESDB_PATH:-}" ]]
   then
      # This run owns its Mothership state, and with it the daemon serving it.
      if [[ -n "${management_endpoint_address}" ]]
      then
         # Keep Mothership's Unix socket on the guest filesystem.
         # The disposable guest owns its registry and local sockets.
         management_state_dir="$(mktemp -d /run/prodigy-management-endpoint.XXXXXX)"
         export PRODIGY_MOTHERSHIP_TIDESDB_PATH="${management_state_dir}/mothership.tidesdb"
      else
         export PRODIGY_MOTHERSHIP_TIDESDB_PATH="${tmpdir}/mothership.tidesdb"
      fi
      owned_mothership_state=1
   fi
   create_log="${tmpdir}/create.log"
fi
cluster_created=0
# Set once createCluster has been invoked. An interrupted createCluster may
# already own a provider workspace, so cleanup must ask Mothership to remove it.
cluster_create_attempted=0
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
update_command_pid=
upgrade_fault_pid=
upgrade_public_address=

final_logs_copied=0
copy_observation_logs()
{
   if [[ -n "${management_state_dir:-}" && -r "${PRODIGY_MOTHERSHIP_TIDESDB_PATH}/daemon/daemon.log" ]]
   then
      cp -p "${PRODIGY_MOTHERSHIP_TIDESDB_PATH}/daemon/daemon.log" "${tmpdir}/mothership-daemon.log"
   fi
   [[ -s "${provider_manifest}" ]] || return 0
   mkdir -p "${tmpdir}/logs"
   while IFS=$'\t' read -r index role log_path
   do
      [[ -r "${log_path}" ]] || continue
      cp -p "${log_path}" "${tmpdir}/logs/machine${index}.${role}.stdout.log"
   done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog] | @tsv' "${provider_manifest}")
   cp -p "${provider_manifest}" "${tmpdir}/test-cluster-manifest.json" 2>/dev/null || true
}

cleanup()
{
   local status="$?"
   local preserve_tmp="${keep_tmp}"
   local cleanup_failure=
   local remove_status=0
   local observation_logs_copied="$final_logs_copied"
   trap - EXIT HUP INT TERM
   set +e
   if [[ -n "${management_fault_pid:-}" ]]
   then
      wait "${management_fault_pid}" || status=1
   fi
   [[ "${status}" -eq 0 ]] || preserve_tmp=1
   if [[ -n "${update_command_pid}" ]] && kill -0 "${update_command_pid}" >/dev/null 2>&1
   then
      kill "${update_command_pid}" >/dev/null 2>&1 || true
      wait "${update_command_pid}" >/dev/null 2>&1 || true
   fi
   if [[ -n "${upgrade_fault_pid}" ]] && kill -0 "${upgrade_fault_pid}" >/dev/null 2>&1
   then
      wait "${upgrade_fault_pid}" >/dev/null 2>&1 || true
   fi

   preserve_observation_logs()
   {
      [[ "${observation_logs_copied}" == 1 ]] && return
      copy_observation_logs
      observation_logs_copied=1
   }

   if [[ "${preserve_tmp}" == 1 ]]
   then
      preserve_observation_logs
   fi
   if [[ "${cluster_created}" == 0 && "${cluster_create_attempted}" == 1 ]] &&
      ! rg -q '^createCluster success=' "${create_log}" 2>/dev/null
   then
      # createCluster was interrupted before it reported a result, so it may
      # already own a provider workspace. Remove whatever it created; a
      # missing record is clean. A reported result keeps its own ownership.
      "${mothership_bin}" removeCluster "${cluster_name}" >"${tmpdir}/remove.log" 2>&1 || remove_status="$?"
      if ! rg -q '(^|[[:space:]])removeCluster success=1([[:space:]]|$)' "${tmpdir}/remove.log" &&
         ! rg -q '^removeCluster success=0 removed=0 identity=[^ ]+ failure=record not found$' "${tmpdir}/remove.log"
      then
         cleanup_failure="removeCluster after an unfinished createCluster exited with status ${remove_status}"
         preserve_tmp=1
         preserve_observation_logs
      fi
   fi
   if [[ "${cluster_created}" == 1 ]]
   then
      "${mothership_bin}" removeCluster "${cluster_name}" >"${tmpdir}/remove.log" 2>&1 || remove_status="$?"
      if [[ "${remove_status}" -ne 0 ]]
      then
         cleanup_failure="removeCluster exited with status ${remove_status}"
      elif ! rg -q '(^|[[:space:]])removeCluster success=1([[:space:]]|$)' "${tmpdir}/remove.log"
      then
         cleanup_failure="removeCluster did not report exact success receipt"
      elif [[ -n "${management_endpoint_address}" && -e "${workspace_root}" ]]
      then
         cleanup_failure="test provider workspace remains after removeCluster"
      elif [[ -n "${cleanup_receipt_path}" ]] && ! cp "${tmpdir}/remove.log" "${cleanup_receipt_path}"
      then
         cleanup_failure="could not preserve exact removeCluster receipt"
      fi
      [[ -n "${cleanup_failure}" ]] || echo "MOTHERSHIP_REMOVE_CLUSTER success name=${cluster_name}"
      if [[ -n "${cleanup_failure}" ]]
      then
         preserve_tmp=1
         preserve_observation_logs
      fi
   fi
   if [[ "${owned_mothership_state}" == 1 ]]
   then
      # The daemon serving this run's own state has nothing left to serve once
      # removal has run.  Stop it on every exit path: a preserved tmpdir keeps
      # the state, and with it the daemon, alive otherwise.
      local stop_status=0
      "${mothership_bin}" stop >"${tmpdir}/mothership-stop.log" 2>&1 || stop_status="$?"
      if [[ "${stop_status}" -ne 0 ]] || ! rg -q '^stop success=1( |$)' "${tmpdir}/mothership-stop.log"
      then
         [[ -n "${cleanup_failure}" ]] || cleanup_failure="mothership stop exited with status ${stop_status}"
         preserve_tmp=1
         preserve_observation_logs
      fi
   fi
   if [[ "${manifest_path}" != "${provider_manifest}" && -L "${manifest_path}" ]]
   then
      rm -f "${manifest_path}"
   fi
   if [[ "${preserve_tmp}" == 1 ]]
   then
      echo "DEBUG: preserved tmpdir ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
   if [[ -n "${cleanup_failure}" ]]
   then
      echo "FAIL: ${cleanup_failure}" >&2
      [[ "${status}" -ne 0 ]] || status=1
   fi
   exit "${status}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A deployment client may use the live persistent harness only. This does
# not permit adopting a retained provider or changing the registered target.
if [[ "${PRODIGY_DEV_STORAGE_MANAGED_POOL:-0}" == replicated && "$attach_existing_cluster" == 1 ]]
then
   timeout 8s "$mothership_bin" printClusters 2>&1 |
      awk -v prefix="  name=$cluster_name clusterUUID=${workspace_root##*-} deploymentMode=test " \
         'index($0, prefix) == 1 { found++ } END { exit found != 1 }' ||
      fail "replicated storage cluster name does not match the registered workspace"
   python3 - "$cluster_name" "$workspace_root" "$provider_manifest" "$0" "$machines" <<'PYLIVE'
import json, os, pathlib, re, sys
name, root, manifest, harness, requested = sys.argv[1:]
def require(ok):
    if not ok:
        sys.exit('replicated storage requires the original live managed run')
def arguments(process):
    return (process / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
require(requested in ('3', '4'))
count = int(requested)
match = re.fullmatch(r'harness-([1-9][0-9]*)-[0-9]+', name)
require(match)
owner = pathlib.Path('/proc') / match[1]
args = arguments(owner)
require(os.path.samefile(args[1], harness) and b'--runner-mode=persistent' in args)
owner_counts = [arg for arg in args if arg.startswith(b'--machines=')]
require(owner_counts == [b'--machines=' + requested.encode()] or (not owner_counts and count == 3))
require(all(arg == b'--brains=3' for arg in args if arg.startswith(b'--brains=')))
link, = [os.fsdecode(arg.split(b'=', 1)[1]) for arg in args if arg.startswith(b'--manifest-path=')]
require(os.path.islink(link) and os.path.realpath(link) == manifest)
for ns in ('mnt', 'net'):
    require(os.path.samefile(owner / 'ns' / ns, '/proc/self/ns/' + ns))
workspace = pathlib.Path(root)
require(str(workspace.resolve()) == root and manifest == root + '/test-cluster-manifest.json')
m = json.loads(pathlib.Path(manifest).read_bytes())
pid = m['parentPid']
require(type(pid) is int and pid > 1 and m['workspaceRoot'] == root and m['manifestPath'] == manifest
        and m['parentNamespace'] == f'pvd-p-{pid}' and m['machineCount'] == count and m['brainCount'] == 3
        and all(type(m[k]) is int for k in ('machineCount', 'brainCount', 'machineStorageMB', 'storageDeviceCount', 'storageDeviceMB'))
        and m['machineStorageMB'] == 12544 and m['storageDeviceCount'] == 2 and m['storageDeviceMB'] == 5120)
for key in ('pid', 'identity'):
    path = workspace / ('virtual-datacenter.' + key)
    require(not path.is_symlink() and path.read_text() == f'{pid}\n')
provider = pathlib.Path('/proc') / str(pid)
args = arguments(provider)
require(args[2:6] == [b'--serve', os.fsencode(root), requested.encode(), b'3'] and args[7] == b'0'
        and args[11:14] == [b'12544', b'2', b'5120'] and (len(args) == 15 or args[15] == b'0')
        and os.path.samefile(provider / 'ns/net', '/proc/self/ns/net')
        and not os.path.samefile(provider / 'ns/mnt', '/proc/self/ns/mnt'))
nodes = m['nodes']
require(len(nodes) == count and len({n['pid'] for n in nodes}) == count)
for i, node in enumerate(nodes, 1):
    require(type(node['index']) is int and node['index'] == i and node['role'] == ('brain' if i <= 3 else 'neuron')
            and node['namespace'] == f'pvd-m{i}-{pid}'
            and type(node['pid']) is int and node['pid'] > 1 and os.path.isdir(f"/proc/{node['pid']}"))
require((workspace / 'virtual-datacenter.runtime').read_text() ==
        ''.join(f"{n['pid']}\n" for n in nodes))
PYLIVE
fi

policies="${PRODIGY_DEV_CONFIGURE_OS_UPDATE_POLICIES_JSON:-[]}"
if [[ "${policies}" == '[]' && -n "${PRODIGY_DEV_CONFIGURE_TARGET_OS_ID:-}" && -n "${PRODIGY_DEV_CONFIGURE_TARGET_OS_VERSION_ID:-}" && -n "${PRODIGY_DEV_CONFIGURE_OS_UPDATE_COMMAND:-}" ]]
then
   policies="$(jq -nc \
      --arg osID "${PRODIGY_DEV_CONFIGURE_TARGET_OS_ID}" \
      --arg target "${PRODIGY_DEV_CONFIGURE_TARGET_OS_VERSION_ID}" \
      --arg command "${PRODIGY_DEV_CONFIGURE_OS_UPDATE_COMMAND}" \
      --arg include "${PRODIGY_DEV_CONFIGURE_INCLUDE_VMS_IN_OS_UPDATES:-1}" \
      '[{osID:$osID,targetVersionID:$target,command:$command,includeVMs:($include == "1")}]')"
fi
jq -e 'type == "array"' <<< "${policies}" >/dev/null || fail "OS update policies JSON is invalid"

if [[ "${attach_existing_cluster}" == 0 ]]
then
create_request="$(jq -nc \
   --arg name "${cluster_name}" \
   --arg family "${brain_bootstrap_family}" \
   --arg transport "${internal_transport_profile}" \
   --arg managementAddress "${management_endpoint_address}" \
   --argjson managementPort "${management_endpoint_port}" \
   --arg fake "${enable_fake_ipv4_boundary}" \
   --arg enabled "${PRODIGY_DEV_CONFIGURE_OS_UPDATES_ENABLED:-0}" \
   --argjson machines "${machines}" \
   --argjson brains "${brains}" \
   --argjson cores "${test_machine_logical_cores}" \
   --argjson memory "${test_machine_memory_mb}" \
   --argjson storage "${test_machine_storage_mb}" \
   --arg managedPool "${PRODIGY_DEV_STORAGE_MANAGED_POOL:-0}" \
   --argjson mtu "${inter_container_mtu}" \
   --arg osID "${test_os_release_id}" \
   --arg osVersionID "${test_os_release_version_id}" \
   --argjson osCadence "${test_os_update_cadence_ms}" \
   --argjson osDeadline "${test_os_update_command_reboot_deadline_ms}" \
   --argjson autoscale "${mothership_autoscale_interval_seconds}" \
   --argjson policies "${policies}" \
   --argjson drains "${PRODIGY_DEV_CONFIGURE_MAX_OS_DRAINS:-1}" \
   --argjson cadence "${PRODIGY_DEV_CONFIGURE_MACHINE_UPDATE_CADENCE_MINS:-15}" \
   '{
      name:$name,
      deploymentMode:"test",
      internalTransportProfile:$transport,
      nBrains:$brains,
      autoscaleIntervalSeconds:$autoscale,
      machineSchemas:[{schema:"test-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],
      test:({
         machineCount:$machines,
         machineLogicalCores:$cores,
         machineMemoryMB:$memory,
         machineStorageMB:$storage,
         brainBootstrapFamily:$family,
         enableFakeIpv4Boundary:($fake == "1"),
         interContainerMTU:$mtu
      } + (if $managedPool == "replicated" then {storageDeviceCount:2,storageDeviceMB:5120} else {} end)
        + (if $osID == "" then {} else {osUpdate:{osID:$osID,osVersionID:$osVersionID,cadenceMs:$osCadence,commandRebootDeadlineMs:$osDeadline}} end)),
      osUpdatePolicies:$policies,
      osUpdatesEnabled:($enabled == "1"),
      maxOSDrains:$drains,
      machineUpdateCadenceMins:$cadence
   } + (if $managementAddress == "" then {} else {
      managementEndpoint:{address:$managementAddress,port:$managementPort}
   } end)')"

cluster_create_attempted=1
if ! "${mothership_bin}" createCluster "${create_request}" >"${create_log}" 2>&1
then
   if rg -q "^createCluster success=0 created=1 name=${cluster_name} failure=" "${create_log}"
   then
      cluster_created=1
   fi
   sed -n '1,260p' "${create_log}" >&2
   fail "Mothership could not create the test cluster"
fi
cluster_created=1
workspace_root="$(sed -n 's/^    test workspaceRoot=\([^ ]*\) .*/\1/p' "${create_log}" | tail -n 1)"
[[ "${workspace_root}" =~ ^/var/lib/prodigy-test-clusters/prodigy-vdc-0x[0-9a-fA-F]{1,32}$ ]] ||
   fail "Mothership did not report its managed test-cluster workspace"
echo "MOTHERSHIP_CREATE_CLUSTER success name=${cluster_name} workspace=${workspace_root}"
provider_manifest="${workspace_root}/test-cluster-manifest.json"
if [[ -z "${manifest_path}" ]]
then
   manifest_path="${provider_manifest}"
fi

else
   printf 'MOTHERSHIP_ATTACH cluster=%s workspace=%s\n' "${cluster_name}" "${workspace_root}" >"${create_log}"
fi

for _ in $(seq 1 600)
do
   [[ -s "${provider_manifest}" ]] && break
   sleep 0.1
done
[[ -s "${provider_manifest}" ]] || fail "Mothership did not publish the test-cluster manifest"
if [[ -n "${management_endpoint_address}" ]]
then
   runtime_identity="$(<"${workspace_root}/virtual-datacenter.identity")"
   [[ "${runtime_identity}" =~ ^[1-9][0-9]*$ ]] || fail "management endpoint provider identity is absent"
   interface_suffix="${runtime_identity}"
   [[ "${#interface_suffix}" -le 8 ]] || interface_suffix="${interface_suffix: -8}"
   ip -j -6 route get "${management_endpoint_address}" >"${tmpdir}/management-endpoint-route.json"
   jq -e --arg device "vdh${interface_suffix}" \
      'length == 1 and .[0].dev == $device and .[0].gateway == "fd00:31::2"' \
      "${tmpdir}/management-endpoint-route.json" >/dev/null ||
      fail "management endpoint route does not cross the test provider edge"
   printf 'MANAGEMENT_ENDPOINT_BOUNDARY netns=%s edge=vdh%s\n' "$(readlink /proc/self/ns/net)" "${interface_suffix}"
fi
if [[ "${manifest_path}" != "${provider_manifest}" ]]
then
   mkdir -p "$(dirname "${manifest_path}")"
   ln -sfn "${provider_manifest}" "${manifest_path}"
fi

mothership_locked_retry()
{
   local output="$1" attempt
   shift
   for ((attempt = 0; attempt < 20; ++attempt))
   do
      if "$@" >"${output}" 2>&1; then return 0; fi
      grep -Fq 'tidesdb_open failed: locked (-12)' "${output}" || return 1
      sleep 0.1
   done
   return 1
}

# updateProdigy runs while probes and reports open the same Mothership
# registry. It fails with the registry lock before it dispatches anything, so
# it retries exactly like every other Mothership command here.
update_prodigy()
{
   mothership_locked_retry "${tmpdir}/update.log" timeout --preserve-status "${update_command_timeout}"s \
      "${mothership_bin}" updateProdigy "${cluster_name}" "${mothership_update_prodigy_input}" "${mothership_plan_upgrade_operation_id}"
}

cluster_report()
{
   local output="$1"
   mothership_locked_retry "${output}" timeout 8s "${mothership_bin}" clusterReport "${cluster_name}"
}

application_report()
{
   local application="$1"
   local output="$2"
   timeout 8s "${mothership_bin}" applicationReport "${cluster_name}" "${application}" >"${output}" 2>&1
}

container_logs()
{
   local application="$1"
   local output="$2"
   shift 2
   timeout 25s "${mothership_bin}" containerLogs "${cluster_name}" "${application}" "$@" >"${output}" 2>&1
}

report_healthy_count()
{
   rg -c '^[[:space:]]*Machine: state=healthy ' "$1" 2>/dev/null || true
}

report_ready_count()
{
   rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$1" 2>/dev/null || true
}

wait_cluster_healthy()
{
   local attempts="${1:-600}"
   local report="${tmpdir}/cluster-health.log"
   local healthy=0
   local ready=0
   for _ in $(seq 1 "${attempts}")
   do
      if cluster_report "${report}"
      then
         healthy="$(report_healthy_count "${report}")"
         ready="$(report_ready_count "${report}")"
         if [[ "${healthy:-0}" -ge "${machines}" && "${ready:-0}" -ge "${machines}" ]]
         then
            return 0
         fi
      fi
      sleep 0.2
   done
   sed -n '1,240p' "${report}" >&2 || true
   return 1
}

# A cluster created with OS updates starts updating as soon as its membership
# settles, so some machine may already be draining or rebooting. Its initial
# gate is formation: every machine reported under one master. The OS update
# assertions below then decide recovery.
wait_cluster_formed()
{
   local report="${tmpdir}/cluster-health.log"
   local members=0
   local masters=0
   for _ in $(seq 1 600)
   do
      if cluster_report "${report}"
      then
         members="$(rg -c '^[[:space:]]*Machine: state=' "${report}" 2>/dev/null || true)"
         masters="$(rg -c '^[[:space:]]*lifecycle .*currentMaster=1( |$)' "${report}" 2>/dev/null || true)"
         if [[ "${members:-0}" -ge "${machines}" && "${masters:-0}" == 1 ]]
         then
            return 0
         fi
      fi
      sleep 0.2
   done
   sed -n '1,240p' "${report}" >&2 || true
   return 1
}

if [[ -n "${test_os_release_id}" ]]
then
   wait_cluster_formed || fail "test cluster did not form"
elif [[ -n "${management_endpoint_address}" ]]
then
   wait_cluster_healthy 20 || fail "management endpoint test cluster did not become healthy"
else
   wait_cluster_healthy || fail "test cluster did not become healthy"
fi
if [[ -n "${management_endpoint_address}" ]]
then
   source "${script_dir}/prodigy_dev_management_endpoint_qualification.sh"
   qualify_management_endpoint
   exit 0
fi

initial_report="${tmpdir}/cluster-initial.log"
cluster_report "${initial_report}" || fail "initial cluster report failed"

master_index_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ {
         machine = 0
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            machine = value[1] - 9
      }
      /^[[:space:]]*lifecycle / && /currentMaster=1/ {
         if (machine > 0) {
            print machine
            exit
         }
      }
   ' "$1"
}

brain_indices_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ && /role=brain/ {
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            print value[1] - 9
      }
   ' "$1" | sort -n
}

deployed_indices_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ {
         machine = 0
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            machine = value[1] - 9
      }
      /^[[:space:]]*placement / && /containers=[^ ]/ {
         if (machine > 0) print machine
      }
   ' "$1" | sort -nu
}

initial_master="$(master_index_from_report "${initial_report}")"
[[ -n "${initial_master}" ]] || fail "cluster has no single reported master"
echo "MOTHERSHIP_BOOTSTRAP success cluster=${cluster_name} masterIndex=${initial_master} machines=${machines} brains=${brains}"

if [[ "${runner_mode}" == persistent ]]
then
   while true
   do
      sleep 0.5
   done
fi

application_name_for_plan()
{
   local plan="$1"
   local value
   # A plan names its own application with its top-level "name"; Mothership
   # resolves that name to the numeric ID.
   value="$(jq -r '.name | select(type == "string") // empty' "${plan}")"
   [[ "${value}" =~ ^[A-Za-z0-9_.-]{1,96}$ ]] || return 1
   echo "${value}"
}

declare -A prepared_application_kinds=()
resolved_plan=
resolved_application=
resolved_application_id=
deploy_assigned_version=
prepare_plan()
{
   local plan="$1"
   local label="$2"
   [[ -r "${plan}" ]] || fail "deployment plan is not readable: ${plan}"
   jq -e 'type == "object" and (.config | type == "object")' "${plan}" >/dev/null || fail "deployment plan is invalid: ${plan}"
   resolved_application="$(application_name_for_plan "${plan}")" ||
      fail "deployment plan ${plan}: top-level name must be the application's unique name (1-96 characters of [A-Za-z0-9_.-])"
   resolved_application_id=
   # Harness fixtures keep their fenced HarnessApp.<N> ID; any other name is
   # reserved by name only and Mothership assigns or reuses its ID.
   local request
   if [[ "${resolved_application}" =~ ^HarnessApp\.([1-9][0-9]*)$ ]]
   then
      request="$(jq -nc --arg name "${resolved_application}" --argjson requested "${BASH_REMATCH[1]}" \
         '{applicationName:$name,requestedApplicationID:$requested}')"
   else
      request="$(jq -nc --arg name "${resolved_application}" '{applicationName:$name}')"
   fi
   local reserve_log="${tmpdir}/reserve-application-${label}.log"
   local reserved=
   for _ in $(seq 1 "${PRODIGY_DEV_RESERVE_ATTEMPTS:-8}")
   do
      if "${mothership_bin}" reserveApplicationID "${cluster_name}" "${request}" >"${reserve_log}" 2>&1 &&
         rg -q 'reserveApplicationID success=1' "${reserve_log}"
      then
         reserved="$(rg -m1 -o 'appID=[0-9]+' "${reserve_log}" | sed 's/appID=//')"
         break
      fi
      sleep 0.2
   done
   [[ "${reserved}" =~ ^[1-9][0-9]*$ ]] || {
      sed -n '1,180p' "${reserve_log}" >&2
      fail "application ID reservation failed for ${plan}"
   }
   resolved_application_id="${reserved}"

   # The plan is submitted as written: Mothership resolves its top-level name
   # to the reserved ID.
   resolved_plan="${tmpdir}/plan-${label}.json"
   cp "${plan}" "${resolved_plan}"

   local kind=stateless
   if [[ "$(jq -r '.isStateful // false' "${plan}")" == true || "$(jq -r '.config.type // ""' "${plan}")" == ApplicationType::stateful ]]
   then
      kind=stateful
   fi
   prepared_application_kinds["${resolved_application}"]="${kind}"
   local ref
   while IFS= read -r ref
   do
      [[ -n "${ref}" ]] || continue
      local body="${ref#*:}"
      body="${body%\}}"
      [[ "${body}" == */* ]] || fail "invalid symbolic service reference: ${ref}"
      local app="${body%%/*}"
      local service="${body#*/}"
      service="${service%.group[0-9]*}"
      local service_request
      # A reference to another application's service takes that
      # application's kind; a stateful role name takes its canonical slot
      # (MeshStatefulRole), the prefix Prodigy derives for that role.
      local service_kind="${prepared_application_kinds[${app}]:-${kind}}"
      local role_slot=0
      if [[ "${service_kind}" == stateful ]]
      then
         case "${service}" in
            clients) role_slot=1 ;;
            siblings) role_slot=2 ;;
            cousins) role_slot=3 ;;
            seeding) role_slot=4 ;;
            sharding) role_slot=5 ;;
         esac
      fi
      if [[ "${app}" == "${resolved_application}" ]]
      then
         service_request="$(jq -nc --arg app "${app}" --arg service "${service}" --arg kind "${service_kind}" --argjson appID "${reserved}" \
            '{applicationName:$app,applicationID:$appID,serviceName:$service,kind:$kind}')"
      else
         service_request="$(jq -nc --arg app "${app}" --arg service "${service}" --arg kind "${service_kind}" \
            '{applicationName:$app,serviceName:$service,kind:$kind}')"
      fi
      if [[ "${role_slot}" != 0 ]]
      then
         service_request="$(jq -c --argjson slot "${role_slot}" '. + {requestedServiceSlot:$slot}' <<< "${service_request}")"
      fi
      local service_log="${tmpdir}/reserve-service-${label}-$(tr '/ ' '__' <<< "${body}").log"
      if ! "${mothership_bin}" reserveServiceID "${cluster_name}" "${service_request}" >"${service_log}" 2>&1 ||
         ! rg -q 'reserveServiceID success=1' "${service_log}"
      then
         sed -n '1,180p' "${service_log}" >&2
         fail "service ID reservation failed for ${body}"
      fi
   done < <(jq -r '.. | objects | .service? // empty | select(type == "string") | select(test("^\\$\\{(service|svc):[^}]+\\}$"))' "${plan}")
}

deploy_one()
{
   local label="$1"
   local plan="$2"
   local blob="$3"
   local expect_accept="$4"
   local expect_text="$5"
   [[ -r "${blob}" ]] || fail "container artifact is not readable: ${blob}"
   prepare_plan "${plan}" "${label}"
   local payload
   payload="$(jq -c . "${resolved_plan}")"
   local output="${tmpdir}/deploy-${label}.log"
   local status=0
   # A test-cluster deploy returns once the Brain accepts the plan.  A deploy
   # expected to be refused waits for its outcome, so a refusal the Brain
   # reaches after accepting the plan (a halted in-place update) is seen.
   # The wait is bounded well inside the case's duration, so a refusal that
   # never comes fails by name instead of hanging the case.
   local wait_args=()
   if [[ "${expect_accept}" == 0 ]]
   then
      wait_args=(--wait=300)
   fi
   "${mothership_bin}" deploy "${cluster_name}" "${payload}" "${blob}" "${wait_args[@]}" >"${output}" 2>&1 || status=$?
   if [[ "${expect_accept}" == 1 && "${status}" -ne 0 ]]
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} was rejected"
   fi
   if [[ "${expect_accept}" == 0 && "${status}" -eq 0 ]]
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} was unexpectedly accepted"
   fi
   if [[ -n "${expect_text}" ]] && ! rg -Fq "${expect_text}" "${output}"
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} output omitted expected text"
   fi
   # Mothership assigns every version; report the one it assigned.
   local assigned_version=none
   local assigned_line
   assigned_line="$(rg -o 'deploy assigned applicationID=[0-9]+ versionID=[0-9]+' "${output}" | tail -n 1 || true)"
   if [[ -n "${assigned_line}" ]]
   then
      assigned_version="${assigned_line##*versionID=}"
   elif [[ "${expect_accept}" == 1 ]]
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} was accepted without Mothership reporting its assigned version"
   fi
   printf -v "deploy_assigned_version_${label}" '%s' "${assigned_version}"
   deploy_assigned_version="${assigned_version}"
   echo "MOTHERSHIP_DEPLOY label=${label} accepted=${expect_accept} application=${resolved_application} version=${assigned_version}"
}

container_log_receipt_until()
{
   local label="$1"
   local specification="$2"
   local attempts="${PRODIGY_DEV_CONTAINER_LOG_RECEIPT_ATTEMPTS:-60}"
   local application output attempt receipt_line receipt_matches receipt_index receipt_field receipt_token field_matches
   local -a receipt_parts receipt_tokens
   local maximum_bytes= marker
   if [[ "$label" == second && -n "$deploy_second_receipt_ack_file" ]]
   then
      maximum_bytes=1048576
   fi
   IFS='|' read -r -a receipt_parts <<< "${specification}"
   application="${receipt_parts[0]:-}"
   [[ -n "${application}" && "${#receipt_parts[@]}" -gt 1 ]] || return 1
   # The receipt is fenced to the immediately preceding deployment's
   # application, named as its plan names it (or by the ID Mothership reserved
   # for that name). containerLogs then reads that registered name.
   [[ -n "${resolved_application}" &&
      ( "${application}" == "${resolved_application}" || "${application}" == "${resolved_application_id}" ) ]] || return 1

   for attempt in $(seq 1 "${attempts}")
   do
      output="${tmpdir}/container-receipt-${label}-$(tr -cd 'A-Za-z0-9._-' <<< "${application}")-${attempt}.log"
      if container_logs "${resolved_application}" "${output}" ${maximum_bytes:+"$maximum_bytes"}
      then
         while IFS= read -r receipt_line
         do
            receipt_matches=1
            for ((receipt_index = 1; receipt_index < ${#receipt_parts[@]}; ++receipt_index))
            do
               receipt_field="${receipt_parts[receipt_index]}"
               field_matches=0
               read -r -a receipt_tokens <<< "${receipt_line}"
               for receipt_token in "${receipt_tokens[@]}"
               do
                  if [[ -n "${receipt_field}" && ( ( "${receipt_field}" != *= && "${receipt_token}" == "${receipt_field}" ) ||
                        ( "${receipt_field}" == *= && "${receipt_token}" == "${receipt_field}"?* ) ) ]]
                  then
                     field_matches=1
                     break
                  fi
               done
               [[ "${field_matches}" == 1 ]] || { receipt_matches=0; break; }
            done
            if [[ "${receipt_matches}" == 1 ]]
            then
               marker="CONTAINER_LOG_RECEIPT_ASSERT success label=${label} application=${application}"
               if [[ "$label" == second && -n "$deploy_second_receipt_ack_file" ]]
               then
                  if grep -aEq '(^|[[:space:]])truncated=1([[:space:]]|$)' "$output"
                  then
                     fail "second deployment container receipt was truncated"
                  else
                     [[ $? == 1 ]] || fail "could not check second deployment container receipt"
                  fi
                  second_receipt_ack "$marker" || fail "second deployment receipt acknowledgement failed"
               else
                  echo "$marker"
               fi
               return 0
            fi
         done < "${output}"
      fi
      sleep 0.2
   done
   return 1
}

# Serial-upgrade qualification serves its application only through a
# Mothership-registered wormhole address, so every client probe crosses the
# Switchboard balancer on the ingress machine and its upgrade handoff.
# The endpoint is a single-machine prefix, and a multi-machine cluster must
# name its ingress machine. Use the lowest-rack worker: a Brain fault never
# takes the ingress down, and its worker transition upgrades the balancer
# that serves every probe in place.
upgrade_ingress_machine_uuid()
{
   awk '
      /^[[:space:]]*Machine: / { worker = ($0 ~ / role=worker /); next }
      worker && /^[[:space:]]*identity uuid=/ {
         if (match($0, /uuid=(0x[0-9a-fA-F]+)/, id) && match($0, /rackUUID=([0-9]+)/, rack) &&
             (best == "" || rack[1] + 0 < bestRack)) { best = id[1]; bestRack = rack[1] + 0 }
         worker = 0
      }
      END { if (best == "") exit 1; print best }
   ' "$1"
}

# A generic public endpoint prefers the same lowest-rack worker. A cluster of
# brains alone serves it from its lowest-rack machine.
public_ingress_machine_uuid()
{
   upgrade_ingress_machine_uuid "$1" && return 0
   awk '
      /^[[:space:]]*identity uuid=/ {
         if (match($0, /uuid=(0x[0-9a-fA-F]+)/, id) && match($0, /rackUUID=([0-9]+)/, rack) &&
             (best == "" || rack[1] + 0 < bestRack)) { best = id[1]; bestRack = rack[1] + 0 }
      }
      END { if (best == "") exit 1; print best }
   ' "$1"
}

machine_index_for_uuid()
{
   awk -v want="$2" '
      /^[[:space:]]*Machine:/ {
         machine = 0
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value)) machine = value[1] - 9
      }
      /^[[:space:]]*identity uuid=/ && match($0, /uuid=(0x[0-9a-fA-F]+)/, id) && id[1] == want && machine > 0 {
         print machine; found = 1; exit
      }
      END { if (!found) exit 1 }
   ' "$1"
}

public_ingress_index=
if [[ -n "${upgrade_qualification_case}" || "${deploy_public_endpoint}" == 1 ]]
then
   cluster_report "${tmpdir}/upgrade-ingress-report.log" || fail "cluster report unavailable for public endpoint ingress selection"
   if [[ -n "${upgrade_qualification_case}" ]]
   then
      upgrade_ingress_uuid="$(upgrade_ingress_machine_uuid "${tmpdir}/upgrade-ingress-report.log")" ||
         fail "qualification cluster has no worker to serve the public endpoint"
      public_endpoint_name=upgrade-qualification-ipv4
   else
      upgrade_ingress_uuid="$(public_ingress_machine_uuid "${tmpdir}/upgrade-ingress-report.log")" ||
         fail "cluster has no machine to serve the public endpoint"
      public_endpoint_name=harness-public-ipv4
   fi
   public_ingress_index="$(machine_index_for_uuid "${tmpdir}/upgrade-ingress-report.log" "${upgrade_ingress_uuid}")" ||
      fail "public endpoint ingress machine ${upgrade_ingress_uuid} has no machine index"
   routable_log="${tmpdir}/upgrade-routable-subnet.log"
   mothership_locked_retry "${routable_log}" "${mothership_bin}" registerRoutableSubnet "${cluster_name}" \
      "{\"name\":\"${public_endpoint_name}\",\"kind\":\"BGP\",\"prefix\":\"198.18.0.1/32\",\"usage\":\"wormholes\",\"ingressScope\":\"singleMachine\",\"machineUUID\":\"${upgrade_ingress_uuid}\"}" ||
      { sed -n '1,120p' "${routable_log}" >&2; fail "Mothership could not register the qualification wormhole prefix"; }
   upgrade_routable_uuid="$(rg -m1 -o '\buuid=0x[0-9a-fA-F]+' "${routable_log}" | sed 's/uuid=//')"
   upgrade_public_address="$(rg -m1 -o '\bprefix=[0-9.]+/32' "${routable_log}" | sed 's/prefix=//; s#/32##')"
   [[ "${upgrade_routable_uuid}" =~ ^0x[0-9a-fA-F]+$ && "${upgrade_public_address}" == 198.18.0.1 ]] ||
      { sed -n '1,120p' "${routable_log}" >&2; fail "qualification wormhole registration reported no prefix identity"; }
   # The fake boundary sends the rest of 198.18/16 to machine 1; Mothership
   # routes this /32 to the prefix's registered ingress machine.
   ingress_log="${tmpdir}/upgrade-public-ingress.log"
   mothership_locked_retry "${ingress_log}" "${mothership_bin}" configureTestClusterPublicIngressSource "${cluster_name}" \
      --keep --bind "${upgrade_public_address}/32" ||
      { sed -n '1,120p' "${ingress_log}" >&2; fail "Mothership could not route the qualification endpoint to its ingress machine"; }
   if [[ -n "${upgrade_qualification_case}" ]]
   then
      rg -q '__UPGRADE_QUALIFICATION_ROUTABLE_PREFIX_UUID__' "${deploy_plan_json}" ||
         fail "upgrade qualification plan must serve its endpoint through the qualification wormhole prefix"
      sed "s/__UPGRADE_QUALIFICATION_ROUTABLE_PREFIX_UUID__/${upgrade_routable_uuid}/g" "${deploy_plan_json}" \
         >"${tmpdir}/upgrade-qualification-plan.json"
      deploy_plan_json="${tmpdir}/upgrade-qualification-plan.json"
      echo "UPGRADE_QUALIFICATION endpoint=${upgrade_public_address} routablePrefix=${upgrade_routable_uuid}"
   else
      for plan_variable in deploy_plan_json deploy_relay_plan_json deploy_second_plan_json deploy_third_plan_json deploy_fourth_plan_json
      do
         plan="${!plan_variable}"
         [[ -n "${plan}" ]] && rg -qF "${harness_public_prefix_placeholder}" "${plan}" || continue
         sed "s/${harness_public_prefix_placeholder}/${upgrade_routable_uuid}/g" "${plan}" >"${tmpdir}/${plan_variable}.public.json"
         printf -v "${plan_variable}" '%s' "${tmpdir}/${plan_variable}.public.json"
      done
      echo "DEPLOY_PUBLIC_ENDPOINT endpoint=${upgrade_public_address} routablePrefix=${upgrade_routable_uuid} ingressMachine=${public_ingress_index}"
   fi
fi

if [[ -n "${deploy_plan_json}" || -n "${deploy_container_zstd}" ]]
then
   [[ -n "${deploy_plan_json}" && -n "${deploy_container_zstd}" ]] || fail "primary deployment requires both plan and container"
   deploy_one primary "${deploy_plan_json}" "${deploy_container_zstd}" "${deploy_expect_accept}" "${deploy_expect_text}"
fi
# Read-only through Mothership: the primary task must reach its terminal
# state on its own; the report line carries the deciding attempt's reason.
if [[ -n "${deploy_task_report_state}" ]]
then
   task_report_log="${tmpdir}/task-report-primary.log"
   task_report_reached=0
   for _ in $(seq 1 "${deploy_task_report_attempts}")
   do
      timeout 8s "${mothership_bin}" taskReport "${cluster_name}" "${resolved_application}" "${deploy_assigned_version_primary}" \
         >"${task_report_log}" 2>&1 || true
      if rg -q "taskReport found=1 .* state=${deploy_task_report_state} " "${task_report_log}" &&
         { [[ -z "${deploy_task_report_expect}" ]] || rg -q -- "${deploy_task_report_expect}" "${task_report_log}"; }
      then
         task_report_reached=1
         break
      fi
      if rg -q "taskReport found=1 .* state=(succeeded|failed|lost|cancelled|expired) " "${task_report_log}"
      then
         break
      fi
      sleep 0.5
   done
   rg '^taskReport ' "${task_report_log}" | sed 's/^/TASK_REPORT /' || true
   if [[ "${task_report_reached}" -ne 1 ]]
   then
      sed -n '1,80p' "${task_report_log}" >&2
      fail "task ${resolved_application} version ${deploy_assigned_version_primary} did not reach ${deploy_task_report_state}"
   fi
   # Read-only: the task-attempt journal Prodigy created on the fake machine
   # it ran on (each fake machine's /var/lib is machines/<n>/var/lib).
   task_journal_dirs="$(find "${workspace_root}/machines" -mindepth 5 -maxdepth 5 -type d -path '*/var/lib/prodigy/task-attempts' 2>/dev/null | sort | tr '\n' ' ')"
   [[ -n "${task_journal_dirs}" ]] || fail "no fake machine holds the task-attempt journal Prodigy writes"
   echo "TASK_JOURNAL_DIR ${task_journal_dirs}"
   echo "TASK_REPORT_ASSERT success application=${resolved_application} version=${deploy_assigned_version_primary} state=${deploy_task_report_state}"
fi
in_place_application="${resolved_application}"
in_place_application_id="${resolved_application_id}"
in_place_primary_version="${deploy_assigned_version}"
relay_application=
if [[ -n "${deploy_relay_plan_json}" ]]
then
   deploy_one relay "${deploy_relay_plan_json}" "${deploy_relay_container_zstd}" 1 ""
   relay_application="${resolved_application}"
fi
# Same-container update observation, read-only through Mothership: the
# application report names its container UUIDs, and each pingpong member logs
# its cgroup, storage identity and start time (pingpong-identity) when it
# starts.  Stateful deployments cannot declare wormholes, so no external
# client can reach a member; serving continuity is sampled from the healthy
# (advertised) member count Mothership reports throughout the rollout.
in_place_report_uuids()
{
   sed -n -E 's/.*containerRuntime: .* uuid=([0-9]+).*/\1/p' "$1" | sort -u
}

in_place_identities()
{
   awk '
      /^container=/ { current = ""; if (match($0, /container=([^ ]+)/, id)) current = id[1]; next }
      current != "" && /pingpong-identity / { line = $0; sub(/.*pingpong-identity /, "", line); last[current] = line }
      END { for (key in last) print key, last[key] }
   ' "$1" | sort
}

in_place_field()
{
   local line="$1" key="$2"
   sed -n -E "s/.*(^| )${key}=([^ ]+).*/\\2/p" <<< "${line}"
}

relay_probe()
{
   timeout 5s "${mothership_bin}" probeTestCluster "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
      relay "$1" 3000 0 >/dev/null 2>&1
}

# Each round: the healthy member count Mothership reports (summed over the
# predecessor and successor deployments while both are listed), then two
# client probes through the relay on the public endpoint, one requiring any
# member to answer and one requiring all but at most one.
# Single-holder rounds: whether the relay is paired with exactly one member
# that answers, whether it is paired with two or three (a violation), and the
# member that answered.
single_holder_probe_loop()
{
   local stop="$1" out="$2" one two three holder uuid round=0
   while [[ ! -e "${stop}" ]]
   do
      # Refresh the member list now and then: a member Prodigy replaces
      # gets a new container UUID.
      round=$((round + 1))
      if (( round % 5 == 0 )) && application_report "${in_place_application}" "${tmpdir}/single-holder-report.log"
      then
         in_place_report_uuids "${tmpdir}/single-holder-report.log" >"${tmpdir}/single-holder-uuids.next"
         [[ -s "${tmpdir}/single-holder-uuids.next" ]] && mv "${tmpdir}/single-holder-uuids.next" "${tmpdir}/single-holder-uuids"
      fi
      one=0 two=0 three=0 holder=none
      relay_probe "contains:relay paired=1 answered=1 " && one=1
      relay_probe "contains:relay paired=2 " && two=1
      relay_probe "contains:relay paired=3 " && three=1
      if [[ "${one}" == 1 ]]
      then
         while read -r uuid
         do
            relay_probe "contains:relay paired=1 answered=1 |member=${uuid}@" && { holder="${uuid}"; break; }
         done <"${tmpdir}/single-holder-uuids"
      fi
      echo "$(date +%s%N) ${one} ${two} ${three} ${holder}" >>"${out}"
      sleep 0.2
   done
}

# Starts the single-holder rounds before the pre-update wait, so they cover
# the first holder's exit as well as the in-place update.
single_holder_start_probe()
{
   local attempt
   [[ -n "${in_place_application}" && -n "${relay_application}" ]] || fail "single-holder observation needs a deployed application and its relay"
   for attempt in $(seq 1 90)
   do
      if application_report "${in_place_application}" "${tmpdir}/single-holder-report.log"
      then
         in_place_report_uuids "${tmpdir}/single-holder-report.log" >"${tmpdir}/single-holder-uuids"
         [[ "$(wc -l <"${tmpdir}/single-holder-uuids")" -ge 2 ]] && break
      fi
      sleep 1
   done
   [[ "$(wc -l <"${tmpdir}/single-holder-uuids")" -ge 2 ]] || fail "single-holder observation could not list the members"
   rm -f "${tmpdir}/inplace-probe.stop" "${tmpdir}/single-holder-probe.log"
   single_holder_probe_loop "${tmpdir}/inplace-probe.stop" "${tmpdir}/single-holder-probe.log" &
   in_place_probe_pid=$!
   echo "SINGLE_HOLDER_PROBE_STARTED members=$(wc -l <"${tmpdir}/single-holder-uuids")"
}

in_place_probe_loop()
{
   local stop="$1" out="$2" members="$3" sample="${2}.report" healthy any most all
   while [[ ! -e "${stop}" ]]
   do
      healthy=
      if application_report "${in_place_application}" "${sample}"
      then
         healthy="$(sed -n -E 's/^[[:space:]]*nHealthy: ([0-9]+)$/\1/p' "${sample}" |
            awk '{ total += $1; seen = 1 } END { if (seen) print total }')"
      fi
      any=0
      most=0
      all=0
      relay_probe "contains:reach>=1" && any=1
      relay_probe "contains:reach>=$((members - 1))" && most=1
      relay_probe "contains:reach>=${members}" && all=1
      echo "$(date +%s%N) ${healthy:-none} ${any} ${most} ${all}" >>"${out}"
      sleep 0.2
   done
}

# The relay answer that names every member at one deployment.
in_place_members_expected()
{
   local deployment="$1" uuid expected="contains:"
   while read -r uuid
   do
      expected+="member=${uuid}@${deployment};|"
   done <"${tmpdir}/inplace-before-uuids"
   echo "${expected%|}"
}

in_place_capture_before()
{
   local attempt members expected
   [[ -n "${in_place_application}" && -n "${relay_application}" ]] || fail "in-place observation needs a deployed application and its relay"
   for attempt in $(seq 1 60)
   do
      if application_report "${in_place_application}" "${tmpdir}/inplace-before-report.log" &&
         container_logs "${in_place_application}" "${tmpdir}/inplace-before-logs.log"
      then
         in_place_report_uuids "${tmpdir}/inplace-before-report.log" >"${tmpdir}/inplace-before-uuids"
         in_place_identities "${tmpdir}/inplace-before-logs.log" >"${tmpdir}/inplace-before-identities"
         members="$(wc -l <"${tmpdir}/inplace-before-uuids")"
         [[ "${members}" -ge 2 && "$(wc -l <"${tmpdir}/inplace-before-identities")" == "${members}" ]] &&
            rg -q "^[[:space:]]*nHealthy: ${members}\$" "${tmpdir}/inplace-before-report.log" && break
      fi
      sleep 1
   done
   [[ "${members:-0}" -ge 2 && "$(wc -l <"${tmpdir}/inplace-before-identities")" == "${members}" ]] ||
      fail "in-place observation could not read every member's identity before the update"
   rg -q "^[[:space:]]*nHealthy: ${members}\$" "${tmpdir}/inplace-before-report.log" ||
      fail "in-place observation: not every member was healthy before the update"
   if [[ "${deploy_single_holder}" == 1 ]]
   then
      for attempt in $(seq 1 90)
      do
         relay_probe "contains:relay paired=1 answered=1 " && break
         sleep 1
      done
      relay_probe "contains:relay paired=1 answered=1 " ||
         fail "single-holder observation: the relay was not paired with exactly one answering member"
      echo "SINGLE_HOLDER_BEFORE members=${members} relay=${relay_application} relayPairedWithOne=1"
      date +%s%N >"${tmpdir}/single-holder-update-start"
      return 0
   fi
   expected="$(in_place_members_expected "$(( (in_place_application_id << 48) | in_place_primary_version ))")"
   for attempt in $(seq 1 90)
   do
      relay_probe "${expected}" && break
      sleep 1
   done
   relay_probe "${expected}" || fail "in-place observation: the relay did not reach every member before the update"
   echo "INPLACE_BEFORE members=${members} version=${in_place_primary_version} relay=${relay_application} relayReachesAll=1"
   sed 's/^/INPLACE_BEFORE_IDENTITY /' "${tmpdir}/inplace-before-identities"
   rm -f "${tmpdir}/inplace-probe.stop" "${tmpdir}/inplace-probe.log"
   in_place_probe_loop "${tmpdir}/inplace-probe.stop" "${tmpdir}/inplace-probe.log" "${members}" &
   in_place_probe_pid=$!
}

single_holder_assert_after()
{
   local members="$1" log="${tmpdir}/single-holder-probe.log" rounds twoHolders holders crashed updateStart firstRound
   local movesBeforeUpdate movesDuringUpdate
   rounds="$(wc -l <"${log}")"
   twoHolders="$(awk '$3 == 1 || $4 == 1' "${log}" | wc -l)"
   holders="$(awk '$5 != "none" { print $5 }' "${log}" | sort -u | wc -l)"
   updateStart="$(<"${tmpdir}/single-holder-update-start")"
   firstRound="$(awk 'NR == 1 { print $1 }' "${log}")"
   # A move is a round naming a different holder than the last named one.
   movesBeforeUpdate="$(awk -v cut="${updateStart}" '$5 != "none" { if (last != "" && $5 != last && $1 < cut) moves++; last = $5 } END { print moves + 0 }' "${log}")"
   movesDuringUpdate="$(awk -v cut="${updateStart}" '$5 != "none" { if (last != "" && $5 != last && $1 >= cut) moves++; last = $5 } END { print moves + 0 }' "${log}")"
   crashed=0
   if container_logs "${in_place_application}" "${tmpdir}/single-holder-logs.log"
   then
      crashed="$(rg -c 'pingpong single-holder crash generation=1' "${tmpdir}/single-holder-logs.log" || true)"
      rg -o 'pingpong single-holder .*' "${tmpdir}/single-holder-logs.log" | sed 's/^/SINGLE_HOLDER_NOTICE /' || true
   fi
   echo "SINGLE_HOLDER_PROBE rounds=${rounds} pairedWithMore=${twoHolders} distinctHolders=${holders} firstRoundNs=${firstRound} updateStartNs=${updateStart} movesBeforeUpdate=${movesBeforeUpdate} movesDuringUpdate=${movesDuringUpdate} crashLinesStillLogged=${crashed:-0}"
   [[ "${rounds}" -ge 5 ]] || fail "single-holder observation: too few probe rounds (${rounds})"
   [[ "${twoHolders}" == 0 ]] || fail "single-holder observation: ${twoHolders} rounds found the relay paired with more than one member"
   echo "SINGLE_HOLDER_ASSERT never_more_than_one_holder rounds=${rounds}"
   # The first holder exits on its own while the client is already probing:
   # the client must see the role move before the update starts.
   [[ "${movesBeforeUpdate}" -ge 1 ]] ||
      fail "single-holder observation: the client did not see the role move after the holder exited"
   echo "SINGLE_HOLDER_ASSERT client_follows_the_move_after_the_holder_exits moves=${movesBeforeUpdate}"
   # The update stops every member in turn, so the role must move during it.
   [[ "${movesDuringUpdate}" -ge 1 ]] ||
      fail "single-holder observation: the client did not see the role move during the in-place update"
   echo "SINGLE_HOLDER_ASSERT client_follows_the_move_during_the_update moves=${movesDuringUpdate}"
   local attempt
   for attempt in $(seq 1 60)
   do
      relay_probe "contains:relay paired=1 answered=1 " && break
      sleep 1
   done
   relay_probe "contains:relay paired=1 answered=1 " ||
      fail "single-holder observation: the relay was not paired with exactly one member after the update"
   echo "SINGLE_HOLDER_ASSERT one_holder_after_update members=${members}"
}

# Single-holder mode asserts behaviour, not identity: a member that exited
# may come back in place or as a replacement, so only the update's version,
# the healthy count and the client's view are checked.
single_holder_wait_for_update()
{
   local version="${deploy_assigned_version}" members attempt finished=0
   [[ "${version}" =~ ^[0-9]+$ ]] || fail "single-holder observation: Mothership did not report the update's assigned version"
   members="$(wc -l <"${tmpdir}/inplace-before-uuids")"
   for attempt in $(seq 1 300)
   do
      if application_report "${in_place_application}" "${tmpdir}/single-holder-after-report.log" &&
         [[ "$(rg -c '^[[:space:]]*versionID:' "${tmpdir}/single-holder-after-report.log")" == 1 ]] &&
         rg -q "^[[:space:]]*versionID: ${version}\$" "${tmpdir}/single-holder-after-report.log" &&
         rg -q "^[[:space:]]*nHealthy: ${members}\$" "${tmpdir}/single-holder-after-report.log"
      then
         finished=1
         break
      fi
      sleep 1
   done
   sleep 3
   touch "${tmpdir}/inplace-probe.stop"
   wait "${in_place_probe_pid}" 2>/dev/null || true
   [[ "${finished}" == 1 ]] || fail "single-holder observation: the update did not finish with ${members} healthy members at version ${version}"
   echo "SINGLE_HOLDER_ASSERT update_finished members=${members} version=${version}"
   single_holder_assert_after "${members}"
}

in_place_assert_after()
{
   local version attempt container before after key restarted members rounds minimum
   version="${deploy_assigned_version}"
   [[ "${version}" =~ ^[0-9]+$ ]] || fail "in-place observation: Mothership did not report the update's assigned version"
   members="$(wc -l <"${tmpdir}/inplace-before-uuids")"
   for attempt in $(seq 1 300)
   do
      restarted=0
      if application_report "${in_place_application}" "${tmpdir}/inplace-after-report.log" &&
         container_logs "${in_place_application}" "${tmpdir}/inplace-after-logs.log"
      then
         in_place_report_uuids "${tmpdir}/inplace-after-report.log" >"${tmpdir}/inplace-after-uuids"
         in_place_identities "${tmpdir}/inplace-after-logs.log" >"${tmpdir}/inplace-after-identities"
         while read -r container before
         do
            after="$(awk -v want="${container}" '$1 == want { $1 = ""; sub(/^ /, ""); print }' "${tmpdir}/inplace-after-identities")"
            [[ -n "${after}" && "$(in_place_field "${after}" bootNs)" != "$(in_place_field "${before}" bootNs)" ]] &&
               restarted=$((restarted + 1))
         done <"${tmpdir}/inplace-before-identities"
         if [[ "${restarted}" == "${members}" ]] &&
            [[ "$(rg -c '^[[:space:]]*versionID:' "${tmpdir}/inplace-after-report.log")" == 1 ]] &&
            rg -q "^[[:space:]]*versionID: ${version}\$" "${tmpdir}/inplace-after-report.log" &&
            rg -q "^[[:space:]]*nHealthy: ${members}\$" "${tmpdir}/inplace-after-report.log"
         then
            break
         fi
      fi
      sleep 1
   done
   # The rollout is complete.  Clients keep observing it: every member must
   # stay reachable through the relay for the whole hold, so a loss that
   # starts only after the last member was updated is caught too.
   local completedNs hold
   completedNs="$(date +%s%N)"
   hold="${PRODIGY_DEV_INPLACE_HOLD_SECONDS:-60}"
   [[ "${hold}" =~ ^[0-9]+$ ]] || fail "in-place observation: invalid PRODIGY_DEV_INPLACE_HOLD_SECONDS"
   sleep "${hold}"
   touch "${tmpdir}/inplace-probe.stop"
   wait "${in_place_probe_pid}" 2>/dev/null || true
   [[ "${restarted}" == "${members}" ]] || fail "in-place observation: only ${restarted}/${members} members restarted in their containers"
   cmp -s "${tmpdir}/inplace-before-uuids" "${tmpdir}/inplace-after-uuids" ||
      fail "in-place observation: the container UUIDs changed across the update"
   echo "INPLACE_ASSERT same_container_uuids members=${members} version=${version}"
   while read -r container before
   do
      after="$(awk -v want="${container}" '$1 == want { $1 = ""; sub(/^ /, ""); print }' "${tmpdir}/inplace-after-identities")"
      echo "INPLACE_AFTER_IDENTITY ${container} ${after}"
      for key in cgroup storageDev storageToken storageInode
      do
         [[ "$(in_place_field "${after}" "${key}")" == "$(in_place_field "${before}" "${key}")" ]] ||
            fail "in-place observation: container ${container} changed ${key} across the update"
      done
   done <"${tmpdir}/inplace-before-identities"
   echo "INPLACE_ASSERT same_cgroup_and_storage members=${members}"
   rounds="$(wc -l <"${tmpdir}/inplace-probe.log")"
   minimum="$(awk '$2 != "none" && (seen == 0 || $2 < minimum) { minimum = $2; seen = 1 } END { print minimum + 0 }' "${tmpdir}/inplace-probe.log")"
   local anyFailures mostFailures
   anyFailures="$(awk '$3 != 1' "${tmpdir}/inplace-probe.log" | wc -l)"
   mostFailures="$(awk '$4 != 1' "${tmpdir}/inplace-probe.log" | wc -l)"
   echo "INPLACE_PROBE rounds=${rounds} minimumHealthy=${minimum} members=${members} relayAnyFailures=${anyFailures} relayAllButOneFailures=${mostFailures}"
   [[ "${rounds}" -ge 5 ]] || fail "in-place observation: too few probe rounds (${rounds})"
   [[ "${minimum}" -ge $((members - 1)) && "${minimum}" -ge 1 ]] ||
      fail "in-place observation: a sample found only ${minimum} of ${members} members healthy"
   echo "INPLACE_ASSERT at_most_one_member_unhealthy rounds=${rounds} minimumHealthy=${minimum}"
   [[ "${anyFailures}" == 0 ]] ||
      fail "in-place observation: ${anyFailures} client probe rounds through the relay reached no member"
   echo "INPLACE_ASSERT continuous_client_success rounds=${rounds}"
   [[ "${mostFailures}" == 0 ]] ||
      fail "in-place observation: ${mostFailures} client probe rounds reached fewer than $((members - 1)) of ${members} members"
   echo "INPLACE_ASSERT at_most_one_member_unreachable rounds=${rounds}"
   # Allow the last member's own reactivation to reach the relay, then require
   # every member in every round until the hold ends.
   local settleNs holdRounds holdFailures
   settleNs=$((completedNs + 5000000000))
   holdRounds="$(awk -v from="${settleNs}" '$1 >= from' "${tmpdir}/inplace-probe.log" | wc -l)"
   holdFailures="$(awk -v from="${settleNs}" '$1 >= from && $5 != 1' "${tmpdir}/inplace-probe.log" | wc -l)"
   echo "INPLACE_HOLD seconds=${hold} rounds=${holdRounds} relayAllFailures=${holdFailures}"
   [[ "${hold}" -lt 10 || "${holdRounds}" -ge 5 ]] || fail "in-place observation: too few post-rollout probe rounds (${holdRounds})"
   [[ "${holdFailures}" == 0 ]] ||
      fail "in-place observation: ${holdFailures} of ${holdRounds} client probe rounds after the rollout reached fewer than all ${members} members"
   echo "INPLACE_ASSERT every_member_reachable_after_rollout seconds=${hold} rounds=${holdRounds}"
   local successorDeployment
   successorDeployment="$(( (in_place_application_id << 48) | version ))"
   relay_probe "$(in_place_members_expected "${successorDeployment}")" ||
      fail "in-place observation: not every member answered clients at deployment ${successorDeployment} after the update"
   echo "INPLACE_ASSERT every_member_answers_after_update deployment=${successorDeployment}"
   if container_logs "${relay_application}" "${tmpdir}/inplace-relay-logs.log"
   then
      rg -o 'pingpong-relay .*' "${tmpdir}/inplace-relay-logs.log" | sed 's/^/INPLACE_RELAY /' || true
   fi
}

# Rogue drain (--deploy-second-rogue-drain=1). The primary deployment is a
# single stateless TCP container that ignores stop, keeps serving its open
# connections and never exits (pingpong PINGPONG_IGNORE_STOP=1). The second
# deployment replaces it. Observe only through Mothership (traffic probe,
# containerLogs, applicationReport) and the machines' Prodigy logs: the old
# container is stopped, still serves its open connections after stop, is
# killed at Neuron's 15 s bound with its whole cgroup tree removed, and the
# successor serves.
rogue_drain_capture_before()
{
   local attempt
   for attempt in $(seq 1 120)
   do
      timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
         "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >/dev/null 2>&1 && break
      sleep 0.5
   done
   timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
      "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >/dev/null 2>&1 ||
      fail "rogue drain observation: the primary never served its public endpoint"
   [[ "${resolved_application_id}" =~ ^[0-9]+$ && "${deploy_assigned_version_primary:-}" =~ ^[0-9]+$ ]] ||
      fail "rogue drain observation: the primary deployment has no assigned identity"
   rogue_application="${resolved_application}"
   rogue_deployment_id="$(( (resolved_application_id << 48) | deploy_assigned_version_primary ))"
   echo "ROGUE_BEFORE application=${rogue_application} deployment=${rogue_deployment_id}"
   # Four clients, each holding one connection and pinging every 250 ms for
   # 150 s: the open connections reach the rogue, the only server now.
   "${mothership_bin}" probeTestClusterTraffic "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
      "${deploy_ping_payload}" "${deploy_ping_expect}" 1000 0 4 600 250 >"${tmpdir}/rogue-traffic.log" 2>&1 &
   rogue_traffic_pid=$!
   sleep 2
}

rogue_machine_logs()
{
   local index role log_path
   while IFS=$'\t' read -r index role log_path
   do
      [[ -r "${log_path}" ]] && cat "${log_path}"
   done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog] | @tsv' "${provider_manifest}")
}

rogue_drain_assert_after()
{
   local attempt stop_ns="" logs="${tmpdir}/rogue-container-logs.log" expired=0 removed=0
   # The rogue logs when stop arrives (CLOCK_MONOTONIC); read it while it
   # still runs, then wait for Neuron to report the expired deadline and the
   # removed cgroup tree for exactly that deployment.
   for attempt in $(seq 1 240)
   do
      if [[ -z "${stop_ns}" ]] && container_logs "${rogue_application}" "${logs}"
      then
         stop_ns="$(sed -n -E 's/.*pingpong-stop-ignored monotonicNs=([0-9]+).*/\1/p' "${logs}" | head -n 1)"
         if [[ -n "${stop_ns}" ]]
         then
            # New admissions during the drain: four clients open fresh
            # connections now and ping every 250 ms for 30 s. They must
            # reach the successor and survive the rogue's kill.
            "${mothership_bin}" probeTestClusterTraffic "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
               "${deploy_ping_payload}" "${deploy_ping_expect}" 1000 0 4 120 250 >"${tmpdir}/rogue-drain-traffic.log" 2>&1 &
            rogue_drain_traffic_pid=$!
         fi
      fi
      rogue_machine_logs >"${tmpdir}/rogue-machine-logs.log" 2>/dev/null || true
      expired="$(rg -c "neuron container stop deadline expired uuid=[0-9]+ deploymentID=${rogue_deployment_id} stopTimeoutSeconds=15:" "${tmpdir}/rogue-machine-logs.log" || true)"
      removed="$(rg -c "neuron container cgroup tree removed uuid=[0-9]+ deploymentID=${rogue_deployment_id}\$" "${tmpdir}/rogue-machine-logs.log" || true)"
      [[ -n "${stop_ns}" && "${expired:-0}" -ge 1 && "${removed:-0}" -ge 1 ]] && break
      sleep 1
   done
   [[ -n "${stop_ns}" ]] || fail "rogue drain: the old container never logged that it received stop"
   [[ "${expired:-0}" -ge 1 ]] || fail "rogue drain: Neuron never killed the old container at its 15 s stop deadline"
   [[ "${removed:-0}" -ge 1 ]] || fail "rogue drain: Neuron never removed the old container's cgroup tree"
   echo "ROGUE_ASSERT killed_at_15s_deadline_and_cgroup_tree_removed deployment=${rogue_deployment_id}"
   # Neuron removes a cgroup only once it is empty, so no process remains.
   ! rg -q "neuron container cgroup tree still populated after cgroup.kill uuid=[0-9]+ " "${tmpdir}/rogue-machine-logs.log" ||
      fail "rogue drain: a container cgroup tree stayed populated after cgroup.kill"
   for attempt in $(seq 1 60)
   do
      if application_report "${rogue_application}" "${tmpdir}/rogue-report.log" &&
         ! rg -q "versionID: ${deploy_assigned_version_primary}\$" "${tmpdir}/rogue-report.log"
      then
         break
      fi
      sleep 1
   done
   ! rg -q "versionID: ${deploy_assigned_version_primary}\$" "${tmpdir}/rogue-report.log" ||
      fail "rogue drain: the old deployment is still reported"
   echo "ROGUE_ASSERT old_deployment_retired version=${deploy_assigned_version_primary}"
   # One fresh connection after the kill must reach the successor.
   local successor_probe=0
   timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
      "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >"${tmpdir}/rogue-successor-probe.log" 2>&1 || successor_probe=1
   echo "ROGUE_SUCCESSOR_PROBE failed=${successor_probe}"
   # The traffic probes end on their own within their bounded schedules.
   wait "${rogue_drain_traffic_pid}" 2>/dev/null || true
   wait "${rogue_traffic_pid}" 2>/dev/null || true
   local admission=0
   python3 - "${tmpdir}/rogue-drain-traffic.log" <<'ROGUE_ADMISSION' || admission=1
import json, sys
requests = []
for line in open(sys.argv[1], errors='replace'):
    line = line.strip()
    if line.startswith('{'):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get('type') == 'request':
            requests.append(item)
failed = [r for r in requests if not r['success']]
reconnected = [r for r in requests if r['connection'] > 1]
print(f"ROGUE_ADMISSION requests={len(requests)} failed={len(failed)} reconnected={len(reconnected)} "
      f"firstFailure={failed[0]['outcome'] if failed else None}")
sys.exit(0 if len(requests) == 480 and not failed and not reconnected else 1)
ROGUE_ADMISSION
   python3 - "${tmpdir}/rogue-traffic.log" "${stop_ns}" <<'ROGUE_TRAFFIC' || fail "rogue drain: client traffic did not show the old container serving after stop, its kill at the bound and the successor serving after it"
import json, sys
log, stop_ns = sys.argv[1], int(sys.argv[2])
requests = []
for line in open(log, errors='replace'):
    line = line.strip()
    if line.startswith('{'):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get('type') == 'request':
            requests.append(item)
first = [r for r in requests if r['connection'] == 1]
served_after_stop = [r for r in first if r['success'] and r['endNs'] > stop_ns]
last_served_ms = max((r['endNs'] - stop_ns for r in served_after_stop), default=0) // 1_000_000
broke = [r['endNs'] for r in first if not r['success'] and r['endNs'] > stop_ns]
broke_ms = (min(broke) - stop_ns) // 1_000_000 if broke else None
successor = [r for r in requests if r['connection'] > 1 and r['success'] and broke and r['startNs'] > min(broke)]
print(f"ROGUE_TRAFFIC requests={len(requests)} openConnectionServedAfterStop={len(served_after_stop)} "
      f"lastOpenServeAfterStopMs={last_served_ms} openConnectionBrokeAfterStopMs={broke_ms} successorServed={len(successor)}")
# It ignores stop, so its open connections keep being served until the kill
# at the 15 s bound, which must land by 15 s plus slack (kill, reap, the
# probe's 1 s request timeout).
ok = served_after_stop and last_served_ms >= 13_000 and broke_ms is not None and 14_000 <= broke_ms <= 18_000 and successor
sys.exit(0 if ok else 1)
ROGUE_TRAFFIC
   echo "ROGUE_ASSERT open_connection_served_until_the_bound_and_successor_serves"
   [[ "${admission}" == 0 ]] ||
      fail "rogue drain: new connections during the drain did not reach a successor that kept serving them through the old container's kill"
   echo "ROGUE_ASSERT drain_admissions_reach_the_successor_and_survive_the_kill"
}

# Successor on the wrong port (--deploy-second-wrong-port=1). The second
# deployment declares the primary's TCP port but its container listens on
# another. Neuron must never count it healthy: it fails it by name when the
# listener proof expires, and the primary, never withdrawn or stopped, keeps
# serving every new connection throughout. Observe only through Mothership
# and the machines' Prodigy logs.
wrong_port_assert_after()
{
   [[ "${resolved_application_id}" =~ ^[0-9]+$ && "${deploy_assigned_version_second:-}" =~ ^[0-9]+$ &&
      "${deploy_assigned_version_primary:-}" =~ ^[0-9]+$ ]] ||
      fail "wrong-port successor: the deployments have no assigned identity"
   local successor_deployment="$(( (resolved_application_id << 48) | deploy_assigned_version_second ))"
   local attempt served=0 refused=0 expired_at=0 now outcome refused_before=0 refused_after=0
   # One fresh connection a second: each is a new admission, so any routed
   # successor that does not listen would refuse some of them.
   for attempt in $(seq 1 120)
   do
      if timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${upgrade_public_address}" "${deploy_ping_port}" \
         "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >/dev/null 2>&1
      then
         served=$(( served + 1 ))
         outcome=served
      else
         refused=$(( refused + 1 ))
         outcome=refused
         if (( expired_at == 0 )); then refused_before=$(( refused_before + 1 )); else refused_after=$(( refused_after + 1 )); fi
      fi
      now="$(date +%s)"
      echo "${now} ${outcome} successorFailedAt=${expired_at}" >>"${tmpdir}/wrong-port-attempts.log"
      if (( expired_at == 0 ))
      then
         rogue_machine_logs >"${tmpdir}/wrong-port-machine-logs.log" 2>/dev/null || true
         if rg -q "neuron container TCP listener proof expired uuid=[0-9]+ deploymentID=${successor_deployment} port=${deploy_ping_port}:" \
            "${tmpdir}/wrong-port-machine-logs.log"
         then
            expired_at="${now}"
            application_report "${resolved_application}" "${tmpdir}/wrong-port-report-at-failure.log" || true
         fi
      fi
      # Keep observing for 20 s after the failure.
      (( expired_at != 0 && now - expired_at >= 20 )) && break
      sleep 1
   done
   echo "WRONG_PORT_TRAFFIC served=${served} refused=${refused} refusedBeforeFailure=${refused_before} refusedAfterFailure=${refused_after} successorFailed=$(( expired_at != 0 ))"
   (( expired_at != 0 )) || fail "wrong-port successor: Neuron never failed the successor that does not accept on its declared port"
   (( refused == 0 && served >= 30 )) || fail "wrong-port successor: new connections were refused while the successor was not accepting"
   ! rg -q "neuron containerHealthy uuid=[0-9]+ deploymentID=${successor_deployment} " "${tmpdir}/wrong-port-machine-logs.log" ||
      fail "wrong-port successor: Neuron reported the non-accepting successor healthy"
   application_report "${resolved_application}" "${tmpdir}/wrong-port-report.log" || true
   rg -n "versionID|state|did not accept TCP|failed" "${tmpdir}/wrong-port-report.log" | sed 's/^/WRONG_PORT_REPORT /' | head -40
   rg -q "versionID: ${deploy_assigned_version_primary}\$" "${tmpdir}/wrong-port-report.log" ||
      fail "wrong-port successor: the primary deployment is no longer reported"
   echo "WRONG_PORT_ASSERT successor_failed_by_name_and_primary_kept_serving"
   # The successor never took anything over, so the primary is running again
   # (not left decommissioning) and the successor is reported failed.
   local primary_state successor_state
   deployment_block_state()
   {
      awk -v want="$1" '
         /^[[:space:]]*versionID:/ { selected = ($2 + 0 == want) }
         selected && /^[[:space:]]*state: DeploymentState::/ { sub(/^[[:space:]]*state: /, ""); print; exit }
      ' "$2"
   }
   primary_state="$(deployment_block_state "${deploy_assigned_version_primary}" "${tmpdir}/wrong-port-report.log")"
   successor_state="$(deployment_block_state "${deploy_assigned_version_second}" "${tmpdir}/wrong-port-report.log")"
   echo "WRONG_PORT_STATES primary=${primary_state:-absent} successor=${successor_state:-absent}"
   [[ "${primary_state}" == DeploymentState::running ]] ||
      fail "wrong-port successor: the primary is ${primary_state:-absent} after its successor failed, not running"
   [[ "${successor_state}" == DeploymentState::failed ]] ||
      fail "wrong-port successor: the failed successor is reported ${successor_state:-absent}, not failed"
   echo "WRONG_PORT_ASSERT primary_running_after_the_successor_failed"
}

if [[ -n "${deploy_second_plan_json}" || -n "${deploy_second_container_zstd}" ]]
then
   [[ -n "${deploy_second_plan_json}" && -n "${deploy_second_container_zstd}" ]] || fail "second deployment requires both plan and container"
   [[ "${deploy_single_holder}" != 1 ]] || single_holder_start_probe
   sleep "${deploy_second_start}"
   [[ "${deploy_second_expect_in_place}" != 1 ]] || in_place_capture_before
   [[ "${deploy_second_rogue_drain}" != 1 ]] || rogue_drain_capture_before
   deploy_one second "${deploy_second_plan_json}" "${deploy_second_container_zstd}" "${deploy_second_expect_accept}" "${deploy_second_expect_text}"
   if [[ "${deploy_single_holder}" == 1 ]]
   then
      single_holder_wait_for_update
   elif [[ "${deploy_second_expect_in_place}" == 1 ]]
   then
      in_place_assert_after
   fi
   [[ "${deploy_second_rogue_drain}" != 1 ]] || rogue_drain_assert_after
   [[ "${deploy_second_wrong_port}" != 1 ]] || wrong_port_assert_after
fi
if [[ -n "${deploy_second_container_log_receipt}" ]]
then
   container_log_receipt_until second "${deploy_second_container_log_receipt}" || fail "second deployment container receipt did not arrive"
fi
if [[ -n "${deploy_third_plan_json}" || -n "${deploy_third_container_zstd}" ]]
then
   [[ -n "${deploy_third_plan_json}" && -n "${deploy_third_container_zstd}" ]] || fail "third deployment requires both plan and container"
   sleep "${deploy_third_start}"
   deploy_one third "${deploy_third_plan_json}" "${deploy_third_container_zstd}" "${deploy_third_expect_accept}" "${deploy_third_expect_text}"
fi

probe_once()
{
   local require_all="$1"
   local successes=0
   local address
   # The Mothership-registered public endpoint is the only address that
   # reaches an application; argument validation guarantees it exists.
   local -a addresses=("${upgrade_public_address}")
   for address in "${addresses[@]}"
   do
      if timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${address}" "${deploy_ping_port}" "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >/dev/null 2>&1
      then
         successes=$((successes + 1))
      elif [[ "${require_all}" == 1 ]]
      then
         return 1
      fi
   done
   [[ "${successes}" -gt 0 ]]
}

probe_until_ready()
{
   local require_all="$1"
   local attempts="${PRODIGY_DEV_DEPLOY_PING_ATTEMPTS:-180}"
   for _ in $(seq 1 "${attempts}")
   do
      probe_once "${require_all}" && return 0
      sleep 0.2
   done
   return 1
}

select_deployment_block()
{
   local report="$1"
   local block="$2"
   awk -v want="${deploy_report_version_id}" -v minimum="${deploy_report_version_min}" '
      /^[[:space:]]*versionID:/ {
         version = $2 + 0
         if (selected) exit
         if (want == 0 || (minimum == 0 && version == want) || (minimum == 1 && version >= want))
            selected = 1
      }
      selected { print }
   ' "${report}" >"${block}"
   [[ -s "${block}" ]]
}

block_scalar()
{
   local key="$1"
   local block="$2"
   local value
   value="$(rg -m1 -o "${key}:[[:space:]]*[0-9]+" "${block}" 2>/dev/null | sed -E 's/.*:[[:space:]]*//' || true)"
   echo "${value:-0}"
}

scaler_satisfied()
{
   local block="$1"
   [[ -z "${deploy_report_require_scaler}" ]] && return 0
   awk -v wanted="${deploy_report_require_scaler}" -v minimum="${deploy_report_require_scaler_value_min}" '
      /^[[:space:]]*name:/ {
         name = $0
         sub(/^[[:space:]]*name:[[:space:]]*/, "", name)
      }
      /^[[:space:]]*(nvalue|value):/ && name == wanted {
         value = $0
         sub(/^[[:space:]]*(nvalue|value):[[:space:]]*/, "", value)
         if ((value + 0) >= (minimum + 0)) found = 1
      }
      END { exit(found ? 0 : 1) }
   ' "${block}"
}

runtime_resources_satisfied()
{
   local block="$1"
   local seen=0
   local max_cores=0
   local max_memory=0
   local max_storage=0
   while read -r cores memory storage
   do
      seen=1
      [[ "${cores}" -ge "${deploy_report_runtime_cores_min}" ]] || return 1
      [[ "${memory}" -ge "${deploy_report_runtime_memory_min_mb}" ]] || return 1
      [[ "${storage}" -ge "${deploy_report_runtime_storage_min_mb}" ]] || return 1
      (( cores > max_cores )) && max_cores="${cores}"
      (( memory > max_memory )) && max_memory="${memory}"
      (( storage > max_storage )) && max_storage="${storage}"
   done < <(sed -n -E 's/.*containerRuntime: cores=([0-9]+) memMB=([0-9]+) storMB=([0-9]+).*/\1 \2 \3/p' "${block}")
   if [[ "${deploy_report_runtime_cores_min}" -gt 0 || "${deploy_report_runtime_memory_min_mb}" -gt 0 || "${deploy_report_runtime_storage_min_mb}" -gt 0 || "${deploy_report_runtime_cores_max_min}" -gt 0 || "${deploy_report_runtime_memory_max_min_mb}" -gt 0 || "${deploy_report_runtime_storage_max_min_mb}" -gt 0 ]]
   then
      [[ "${seen}" == 1 ]] || return 1
   fi
   [[ "${max_cores}" -ge "${deploy_report_runtime_cores_max_min}" &&
      "${max_memory}" -ge "${deploy_report_runtime_memory_max_min_mb}" &&
      "${max_storage}" -ge "${deploy_report_runtime_storage_max_min_mb}" ]]
}

wait_application_report()
{
   [[ -n "${deploy_report_application}" ]] || return 0
   local phase="${1:-initial}"
   if [[ -n "${deploy_report_deployment}" ]]
   then
      local assigned_variable="deploy_assigned_version_${deploy_report_deployment}"
      [[ "${!assigned_variable}" =~ ^[1-9][0-9]*$ ]] ||
         fail "deployment ${deploy_report_deployment} has no Mothership-assigned version to report"
      deploy_report_version_id="${!assigned_variable}"
      deploy_report_version_min=0
   fi
   local report="${tmpdir}/application-report.log"
   local block="${tmpdir}/application-deployment.log"
   if [[ "${phase}" != initial ]]
   then
      report="${tmpdir}/application-${phase}-report.log"
      block="${tmpdir}/application-${phase}-deployment.log"
   fi
   # Retain the observed transition peaks when requiring fresh recovery health.
   local peak_healthy="${application_report_peak_healthy:-0}"
   local peak_target="${application_report_peak_target:-0}"
   local peak_deployed="${application_report_peak_deployed:-0}"
   local peak_shards="${application_report_peak_shards:-0}"
   local started="$(date +%s%3N)"
   local stable_since=0
   local attempt
   for attempt in $(seq 1 "${deploy_report_attempts}")
   do
      if application_report "${deploy_report_application}" "${report}" && select_deployment_block "${report}" "${block}"
      then
         if rg -q '^[[:space:]]*state: DeploymentState::failed$' "${block}"
         then
            sed -n '1,260p' "${report}" >&2
            return 1
         fi
         local healthy target deployed shards crashes
         healthy="$(block_scalar nHealthy "${block}")"
         target="$(block_scalar nTarget "${block}")"
         deployed="$(block_scalar nDeployed "${block}")"
         shards="$(block_scalar nShardGroups "${block}")"
         crashes="$(block_scalar nCrashes "${block}")"
         if [[ "${application_report_forbid_empty:-0}" == 1 && "${target}" -eq 0 ]]
         then
            echo "APPLICATION_REPORT_EMPTY phase=${phase} healthy=${healthy} target=${target} deployed=${deployed}" >&2
            sed -n '1,260p' "${report}" >&2
            return 1
         fi
         (( healthy > peak_healthy )) && peak_healthy="${healthy}"
         (( target > peak_target )) && peak_target="${target}"
         (( deployed > peak_deployed )) && peak_deployed="${deployed}"
         (( shards > peak_shards )) && peak_shards="${shards}"

         local current_ok=1
         [[ "${healthy}" -ge "${deploy_report_min_healthy}" ]] || current_ok=0
         [[ "${target}" -ge "${deploy_report_min_target}" ]] || current_ok=0
         [[ "${deployed}" -ge "${deploy_report_min_deployed}" ]] || current_ok=0
         [[ "${shards}" -ge "${deploy_report_min_shard_groups}" ]] || current_ok=0
         [[ "${peak_healthy}" -ge "${deploy_report_max_healthy_min}" ]] || current_ok=0
         [[ "${peak_target}" -ge "${deploy_report_max_target_min}" ]] || current_ok=0
         [[ "${peak_deployed}" -ge "${deploy_report_max_deployed_min}" ]] || current_ok=0
         [[ "${peak_shards}" -ge "${deploy_report_max_shard_groups_min}" ]] || current_ok=0
         [[ "${healthy}" -ge "${deploy_report_final_healthy_min}" ]] || current_ok=0
         [[ "${deploy_report_final_healthy_max}" == -1 || "${healthy}" -le "${deploy_report_final_healthy_max}" ]] || current_ok=0
         [[ "${deploy_report_final_target_max}" == -1 || "${target}" -le "${deploy_report_final_target_max}" ]] || current_ok=0
         [[ "${deploy_report_final_deployed_max}" == -1 || "${deployed}" -le "${deploy_report_final_deployed_max}" ]] || current_ok=0
         [[ "${deploy_report_final_shard_groups_max}" == -1 || "${shards}" -le "${deploy_report_final_shard_groups_max}" ]] || current_ok=0
         [[ "${deploy_report_max_crashes_max}" == -1 || "${crashes}" -le "${deploy_report_max_crashes_max}" ]] || current_ok=0
         if [[ "$deploy_final_logs" == pulse ]]
         then
            [[ "$healthy" == 3 && "$target" == 3 && "$deployed" == 3 && "$crashes" == 0 ]] &&
               rg -q '^[[:space:]]*nCrashes: 0$' "$block" || current_ok=0
         fi
         runtime_resources_satisfied "${block}" || current_ok=0
         [[ -z "${deploy_report_state}" ]] || rg -q "^[[:space:]]*state: ${deploy_report_state}\$" "${block}" || current_ok=0
         scaler_satisfied "${block}" || current_ok=0

         local now elapsed stable
         now="$(date +%s%3N)"
         elapsed=$((now - started))
         if [[ "${current_ok}" == 1 && "${elapsed}" -ge "${deploy_report_floor_min_runtime_ms}" ]]
         then
            if [[ "${stable_since}" -eq 0 ]]; then
               stable_since="${now}"
               echo "APPLICATION_HOLD_START phase=${phase} elapsedMs=${elapsed} requiredMs=${deploy_report_success_hold_ms} peakDeployed=${peak_deployed}"
            fi
            stable=$((now - stable_since))
            if [[ "${stable}" -ge "${deploy_report_success_hold_ms}" ]]
            then
               application_report_peak_healthy="${peak_healthy}"
               application_report_peak_target="${peak_target}"
               application_report_peak_deployed="${peak_deployed}"
               application_report_peak_shards="${peak_shards}"
               echo "APPLICATION_REPORT_ASSERT success application=${deploy_report_application} phase=${phase} healthy=${healthy} target=${target} deployed=${deployed} shards=${shards} crashes=${crashes}"
               return 0
            fi
         else
            if ((stable_since > 0)); then
               echo "APPLICATION_HOLD_RESET phase=${phase} heldMs=$((now - stable_since)) healthy=${healthy} target=${target} deployed=${deployed} crashes=${crashes}"
            fi
            stable_since=0
         fi
      else
         if ((stable_since > 0)); then
            echo "APPLICATION_HOLD_RESET phase=${phase} reason=missing-report"
         fi
         # A missing observation breaks the continuous healthy hold window.
         stable_since=0
      fi

      if [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && ( "${deploy_report_traffic_burst}" -gt 1 || -n "${deploy_report_require_scaler}" ) ]]
      then
         for _ in $(seq 1 "${deploy_report_traffic_burst}")
         do
            probe_once 0 || true
         done
      fi
      printf -v poll_sleep '%d.%03d' "$((deploy_report_poll_interval_ms / 1000))" "$((deploy_report_poll_interval_ms % 1000))"
      sleep "${poll_sleep}"
   done
   sed -n '1,260p' "${report}" >&2 || true
   return 1
}

if wait_application_report
then
   if [[ -n "${deploy_report_application}" ]]
   then
      container_logs "${deploy_report_application}" "${tmpdir}/container-logs.log" || fail "Mothership could not read container logs through the production control path"
      rg -q '^container=.* state=(running|failed) ' "${tmpdir}/container-logs.log" || fail "Mothership returned no container log entries"
      echo "MOTHERSHIP_CONTAINER_LOGS success application=${deploy_report_application}"
   fi
else
   if [[ -n "${deploy_report_application}" ]]
   then
      container_logs "${deploy_report_application}" "${tmpdir}/container-logs.log" || true
      sed -n '1,260p' "${tmpdir}/container-logs.log" >&2 || true
   fi
   fail "application report constraints were not satisfied"
fi

if [[ -n "${deploy_fourth_plan_json}" || -n "${deploy_fourth_container_zstd}" ]]
then
   [[ -n "${deploy_fourth_plan_json}" && -n "${deploy_fourth_container_zstd}" ]] || fail "fourth deployment requires both plan and container"
   sleep "${deploy_fourth_start}"
   deploy_one fourth "${deploy_fourth_plan_json}" "${deploy_fourth_container_zstd}" "${deploy_fourth_expect_accept}" "${deploy_fourth_expect_text}"
fi
if [[ -n "${deploy_fourth_container_log_receipt}" ]]
then
   container_log_receipt_until fourth "${deploy_fourth_container_log_receipt}" || fail "fourth deployment container receipt did not arrive"
fi

if [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && "${PRODIGY_DEV_DEPLOY_SKIP_FINAL_PING:-0}" != 1 && "${deploy_ping_after_fault}" == 0 ]]
then
   probe_until_ready "${deploy_ping_all}" || fail "deployment probe did not become ready"
   echo "DEPLOY_PING success port=${deploy_ping_port}"
fi

run_update_admission()
{
   [[ -n "${mothership_plan_upgrade_target_bundle}" ]] || return 0
   local output="${tmpdir}/plan-upgrade.log"
   if ! "${mothership_bin}" planUpgrade "${cluster_name}" \
      "${mothership_plan_upgrade_target_bundle}" \
      "${mothership_plan_upgrade_source_bundle}" \
      "${mothership_plan_upgrade_operation_id}" >"${output}" 2>&1
   then
      sed -n '1,240p' "${output}" >&2
      fail "planUpgrade rejected the source/target admission"
   fi
   rg -q 'planUpgrade success=1 eligible=1' "${output}" || {
      sed -n '1,240p' "${output}" >&2
      fail "planUpgrade did not persist an eligible admission"
   }
   echo "MOTHERSHIP_UPDATE_ADMISSION success operationID=${mothership_plan_upgrade_operation_id}"
}

bundle_prodigy_digest()
{
   local bundle="$1" member
   member="$(tar --zstd -tf "${bundle}" | rg '^(\./)?containers/plans/upgrade-compatibility[.]json$')" || return 1
   [[ "${member}" != *$'\n'* ]] || return 1
   tar --zstd -xOf "${bundle}" -- "${member}" |
      jq -er '.prodigySHA256 | select(type == "string" and test("^[0-9a-f]{64}$"))'
}

run_update_continuity_sample()
{
   local sample="$1"
   local report="${tmpdir}/update-application-${sample}.log"
   if probe_once "${deploy_ping_all}"
   then
      update_continuity_successes=$((update_continuity_successes + 1))
   else
      update_continuity_failures=$((update_continuity_failures + 1))
   fi
   if ! application_report "${deploy_report_application}" "${report}" || rg -q '^[[:space:]]*state: DeploymentState::failed$' "${report}"
   then
      update_continuity_failures=$((update_continuity_failures + 1))
   fi
}

# Serial-upgrade release qualification. Every observation and fault is a
# Mothership operation; Mothership journals what it observed and seals the
# receipt. The harness only schedules: it never reads or edits the journals,
# and it never touches machines, BPF state or Prodigy installs.
upgrade_probe_round()
{
   # One fresh client connection per machine per round, all through the
   # balancer-served public endpoint.
   local index output started status
   for index in $(seq 1 "${machines}")
   do
      output="${tmpdir}/upgrade-probe.log"
      started="$(date +%s%3N)"
      status=0
      mothership_locked_retry "${output}" timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" \
         "${upgrade_public_address}" "${deploy_ping_port}" "${deploy_ping_payload}" "${deploy_ping_expect}" 700 0 || status=$?
      # Keep each failed probe's own report for diagnosis: a failed connect or
      # reply, and also a probe that never ran (registry lock exhaustion, or
      # the 3s command timeout), which Mothership cannot journal. Mothership's
      # journal remains the only evidence the seal reads.
      if (( status != 0 )) || grep -q "success=0" "${output}" 2>/dev/null
      then
         { printf 'probeFailure startedMs=%s endedMs=%s status=%s\n' "${started}" "$(date +%s%3N)" "${status}"; cat "${output}"; } \
            >> "${tmpdir}/upgrade-probe-failures.log"
      fi
   done
}

uuid_to_machine_index()
{
   local report="$1" uuid="$2"
   awk -v want="${uuid}" '
      /^[[:space:]]*identity uuid=/ {
         if (match($0, /uuid=([^ ]+)/, id) && match($0, /rackUUID=([0-9]+)/, rack) && id[1] == want) {
            print rack[1]
            exit
         }
      }
   ' "${report}"
}

run_upgrade_qualification()
{
   local case_name="${upgrade_qualification_case}"
   local fault_mode= fault_member= fault_index= target= transfer_seen=0 completed=0 poll=0 out
   for _ in $(seq 1 12)
   do
      upgrade_probe_round
      sleep 0.1
   done
   update_prodigy &
   update_command_pid="$!"
   local deadline=$((SECONDS + update_command_timeout + 600))
   while (( SECONDS < deadline ))
   do
      poll=$((poll + 1))
      upgrade_probe_round
      out="${tmpdir}/upgrade-rollout-$((poll % 2)).log"
      mothership_locked_retry "${out}" timeout 8s "${mothership_bin}" upgradeRolloutReport "${cluster_name}" || true
      cat "${out}" >> "${tmpdir}/upgrade-rollout.log"
      if rg -q '^upgradeRolloutReport success=1 .* valid=0 ' "${out}"
      then
         sed -n '1,120p' "${out}" >&2
         fail "rollout coordinator reported receipts that violate the serial contract"
      fi
      if [[ -z "${target}" ]]
      then
         target="$(sed -n 's/^upgradeRolloutReport success=1 .* target=\([0-9a-f]\{64\}\) .*/\1/p' "${out}" | head -n 1)"
      fi
      if rg -q '^upgradeRolloutReceipt .* kind=masterTransferIssued ' "${out}"
      then
         transfer_seen=1
      fi
      if [[ "${case_name}" != serial-normal && -z "${fault_mode}" ]] && rg -q '^upgradeRolloutReceipt .* kind=followerReady ' "${out}"
      then
         if [[ "${case_name}" == follower-link-flap ]]
         then
            fault_mode=flap
            fault_member="$(sed -n 's/^upgradeRolloutReceipt .* kind=followerReady member=\(0x[0-9a-f]*\) .*/\1/p' "${out}" | head -n 1)"
         else
            fault_mode=crash
            fault_member="$(sed -n 's/^upgradeRolloutReport success=1 .* coordinator=\(0x[0-9a-f]*\) .*/\1/p' "${out}" | head -n 1)"
         fi
         cluster_report "${tmpdir}/upgrade-fault-target.log" || fail "cluster report unavailable for fault target selection"
         fault_index="$(uuid_to_machine_index "${tmpdir}/upgrade-fault-target.log" "${fault_member}")"
         [[ "${fault_index}" =~ ^[1-9][0-9]*$ ]] || fail "rollout receipt member ${fault_member} does not map to a test machine"
         echo "UPGRADE_QUALIFICATION_FAULT case=${case_name} mode=${fault_mode} member=${fault_member} machine=${fault_index}"
         if [[ "${fault_mode}" == flap ]]
         then
            "${mothership_bin}" faultTestCluster "${cluster_name}" flap "${fault_index}" 0 2 1000 1000 >"${tmpdir}/upgrade-fault.log" 2>&1 &
         else
            "${mothership_bin}" faultTestCluster "${cluster_name}" crash "${fault_index}" 2000 0 0 0 >"${tmpdir}/upgrade-fault.log" 2>&1 &
         fi
         upgrade_fault_pid="$!"
      fi
      if [[ "${transfer_seen}" == 1 && -n "${target}" ]] &&
         rg -q "^upgradeRolloutCluster cluster observedAtMs=[0-9]+ brains=${brains} brainsReady=${brains} bundle=${target} workloadsHealthy=1\$" "${out}"
      then
         completed=1
         break
      fi
      sleep 0.1
   done
   [[ "${completed}" == 1 ]] || {
      sed -n '1,200p' "${tmpdir}/update.log" >&2 || true
      tail -n 80 "${tmpdir}/upgrade-rollout.log" >&2 || true
      fail "serial rollout did not complete on the target bundle"
   }
   for _ in $(seq 1 12)
   do
      upgrade_probe_round
      sleep 0.1
   done
   local update_status=0
   wait "${update_command_pid}" || update_status="$?"
   update_command_pid=
   [[ "${update_status}" -eq 0 ]] || { sed -n '1,240p' "${tmpdir}/update.log" >&2; fail "updateProdigy failed"; }
   if [[ -n "${upgrade_fault_pid}" ]]
   then
      local fault_status=0
      wait "${upgrade_fault_pid}" || fault_status="$?"
      upgrade_fault_pid=
      [[ "${fault_status}" -eq 0 ]] || { sed -n '1,80p' "${tmpdir}/upgrade-fault.log" >&2; fail "faultTestCluster failed"; }
   elif [[ "${case_name}" != serial-normal ]]
   then
      fail "rollout completed before a follower ready receipt allowed the ${case_name} fault"
   fi
   wait_cluster_healthy || fail "cluster did not recover after the serial rollout"
   if ! "${mothership_bin}" sealUpgradeQualification "${cluster_name}" "${mothership_plan_upgrade_operation_id}" "${case_name}" \
      "${mothership_plan_upgrade_source_bundle}" "${mothership_plan_upgrade_target_bundle}" >"${tmpdir}/upgrade-seal.log" 2>&1
   then
      sed -n '1,80p' "${tmpdir}/upgrade-seal.log" >&2
      fail "Mothership refused to seal the ${case_name} qualification"
   fi
   rg '^sealUpgradeQualification (evaluated|success=1) ' "${tmpdir}/upgrade-seal.log"
   echo "UPGRADE_QUALIFICATION success case=${case_name} target=${target}"
}

if [[ -n "${mothership_update_prodigy_input}" && -n "${upgrade_qualification_case}" ]]
then
   run_update_admission
   run_upgrade_qualification
elif [[ -n "${mothership_update_prodigy_input}" ]]
then
   run_update_admission
   sleep "${mothership_update_start}"
   update_before="$(date +%s%3N)"
   if [[ "${update_continuity_probe}" == 1 ]]
   then
      update_continuity_successes=0
      update_continuity_failures=0
      update_continuity_sample=0
      # updateProdigy acknowledges staging. Keep sampling until the original
      # cohort attests to the target archive and the workload has reconciled.
      update_target_sha="$(sha256sum <"${mothership_update_prodigy_input}")"
      update_target_sha="${update_target_sha%% *}"
      update_observer="${script_dir}/prodigy_dev_serial_upgrade_observation.py"
      update_target_elf="$(bundle_prodigy_digest "${mothership_update_prodigy_input}")" ||
         fail "target bundle has no unique upgrade contract with a Prodigy executable digest"
      update_source_sha="$(sha256sum <"${mothership_plan_upgrade_source_bundle}")"
      update_source_sha="${update_source_sha%% *}"
      update_source_elf="$(bundle_prodigy_digest "${mothership_plan_upgrade_source_bundle}")" ||
         fail "source bundle has no unique upgrade contract with a Prodigy executable digest"
      cluster_report "${tmpdir}/update-source-cluster.log" &&
         application_report "${deploy_report_application}" "${tmpdir}/update-source-application.log" &&
         select_deployment_block "${tmpdir}/update-source-application.log" "${tmpdir}/update-source-deployment.log" &&
         python3 "${update_observer}" capture "${workspace_root}" "${provider_manifest}" \
            "${tmpdir}/update-source-cluster.log" "${tmpdir}/update-source-pids.json" &&
         python3 "${update_observer}" verify "${machines}" "${update_source_sha}" \
            "${tmpdir}/update-source-cluster.log" "${tmpdir}/update-source-cluster.log" \
            "${tmpdir}/update-source-deployment.log" "${tmpdir}/update-source-deployment.log" \
            "${update_source_elf}" "${tmpdir}/update-source-pids.json" "${tmpdir}/update-source-pids.json" ||
         fail "original provider processes, exact source release or healthy workload could not be verified"
      update_deadline=$((SECONDS + update_command_timeout))
      update_prodigy &
      update_command_pid="$!"
      while kill -0 "${update_command_pid}" >/dev/null 2>&1
      do
         update_continuity_sample=$((update_continuity_sample + 1))
         run_update_continuity_sample "${update_continuity_sample}"
         printf -v update_probe_sleep '%d.%03d' "$((update_continuity_probe_interval_ms / 1000))" "$((update_continuity_probe_interval_ms % 1000))"
         sleep "${update_probe_sleep}"
      done
      update_status=0
      wait "${update_command_pid}" || update_status="$?"
      update_command_pid=
      if [[ "${update_status}" -ne 0 ]]
      then
         sed -n '1,240p' "${tmpdir}/update.log" >&2
         fail "updateProdigy failed"
      fi
      while true
      do
         update_continuity_sample=$((update_continuity_sample + 1))
         run_update_continuity_sample "${update_continuity_sample}"
         if cluster_report "${tmpdir}/update-cluster.log" &&
            select_deployment_block "${tmpdir}/update-application-${update_continuity_sample}.log" "${tmpdir}/update-deployment.log" &&
            [[ "$(rg -c "approvedBundleSHA256=${update_target_sha}( |$)" "${tmpdir}/update-cluster.log" || true)" == "${machines}" ]] &&
            python3 "${update_observer}" capture "${workspace_root}" "${provider_manifest}" \
               "${tmpdir}/update-cluster.log" "${tmpdir}/update-target-pids.json" &&
            python3 "${update_observer}" verify "${machines}" "${update_target_sha}" \
               "${tmpdir}/update-source-cluster.log" "${tmpdir}/update-cluster.log" \
               "${tmpdir}/update-source-deployment.log" "${tmpdir}/update-deployment.log" \
               "${update_target_elf}" "${tmpdir}/update-source-pids.json" "${tmpdir}/update-target-pids.json"
         then
            break
         fi
         (( SECONDS < update_deadline )) || fail "staged update did not converge on the target bundle and original healthy deployment"
         sleep "${update_probe_sleep:-0.25}"
      done
      [[ "${update_continuity_successes}" -gt 0 ]] || fail "no successful application probe occurred while updateProdigy was in progress"
      [[ "${update_continuity_failures}" -le "${update_continuity_max_failures}" ]] ||
         fail "application continuity failures exceeded update budget: ${update_continuity_failures}/${update_continuity_max_failures}"
      echo "UPDATE_CONTINUITY success=${update_continuity_successes} failures=${update_continuity_failures} probe=fresh-connection targetELF=${update_target_elf}"
   else
      update_prodigy || {
         sed -n '1,240p' "${tmpdir}/update.log" >&2
         fail "updateProdigy failed"
      }
   fi
   wait_cluster_healthy || fail "cluster did not recover after updateProdigy"
   update_after="$(date +%s%3N)"
   [[ $((update_after - update_before)) -le "${update_order_budget_ms}" || "${update_order_budget_ms}" -eq 0 ]] || fail "updateProdigy exceeded its completion budget"
fi

# Placement comes from the cluster report. Neuron's spin log lines exist only
# in debug-logging builds, so they cannot prove placement.
emit_placement_snapshot()
{
   local phase="$1" report="$2" placed
   placed="$(deployed_indices_from_report "${report}" | paste -sd, -)"
   echo "DEPLOY_PLACEMENT_SNAPSHOT phase=${phase} machines=${placed:-none}"
}

resolve_fault_targets()
{
   local specification="$1"
   local report="${tmpdir}/fault-target-report.log"
   cluster_report "${report}" || return 1
   local master
   master="$(master_index_from_report "${report}")"
   case "${specification}" in
      probe-other)
         [[ -n "${fault_wait_file}" && -s "${fault_wait_file}" && ! -L "${fault_wait_file}" ]] || return 1
         local receipt selected probe_indices
         receipt="$(cat "${fault_wait_file}")"
         [[ "${receipt}" =~ ^GRAPH_TWO_PROBE_SEEDED\ seal=[0-9a-f]+\ machines=([0-9,]+)\ fault_machine=([0-9]+)$ ]] || return 1
         probe_indices=",${BASH_REMATCH[1]},"
         selected="${BASH_REMATCH[2]}"
         [[ "${selected}" =~ ^[1-9][0-9]*$ && "${selected}" -le "${machines}" ]] || return 1
         [[ "${probe_indices}" != *",${selected},"* ]] || return 1
         echo "${selected}"
         ;;
      master)
         [[ -n "${master}" ]] || return 1
         echo "${master}"
         ;;
      follower1|follower2)
         local wanted=1
         [[ "${specification}" == follower1 ]] || wanted=2
         mapfile -t followers < <(brain_indices_from_report "${report}" | awk -v master="${master}" '$1 != master')
         [[ "${#followers[@]}" -ge "${wanted}" ]] || return 1
         echo "${followers[$((wanted - 1))]}"
         ;;
      deployed)
         local deployed
         deployed="$(deployed_indices_from_report "${report}" | paste -sd, -)"
         [[ -n "${deployed}" ]] || return 1
         echo "${deployed}"
         ;;
      master-deployed)
         # The current master, only when it also hosts the deployment.
         [[ -n "${master}" ]] || return 1
         deployed_indices_from_report "${report}" | rg -qx "${master}" || return 1
         echo "${master}"
         ;;
      deployed-one)
         # One machine that hosts the deployment and does not serve the public
         # endpoint, so a permanent crash leaves a brain quorum and a reachable
         # application.
         local one
         one="$(deployed_indices_from_report "${report}" | awk -v ingress="${public_ingress_index}" '$1 != ingress { print; exit }')"
         [[ -n "${one}" ]] || return 1
         echo "${one}"
         ;;
      *)
         [[ "${specification}" =~ ^[0-9]+(,[0-9]+)*$ ]] || return 1
         local index
         IFS=, read -r -a indices <<< "${specification}"
         for index in "${indices[@]}"
         do
            [[ "${index}" -ge 1 && "${index}" -le "${machines}" ]] || return 1
         done
         echo "${specification}"
         ;;
   esac
}

if [[ -n "${fault_targets}" ]]
then
   if [[ -n "${fault_wait_file}" ]]
   then
      fault_wait_deadline=$(( $(date +%s) + fault_wait_timeout ))
      while [[ ! -s "${fault_wait_file}" ]]
      do
         [[ ! -L "${fault_wait_file}" ]] || fail "fault wait file became a symlink"
         [[ $(date +%s) -lt ${fault_wait_deadline} ]] || fail "fault wait file was not published within ${fault_wait_timeout}s: ${fault_wait_file}"
         sleep 0.1
      done
      echo "FAULT_BARRIER path=${fault_wait_file}"
   fi
   sleep "${fault_start}"
   fault_report="${tmpdir}/fault-baseline.log"
   cluster_report "${fault_report}" || fail "could not report cluster before fault"
   fault_baseline_master="$(master_index_from_report "${fault_report}")"
   resolved_fault_targets="$(resolve_fault_targets "${fault_targets}")" || fail "could not resolve fault targets: ${fault_targets}"
   emit_placement_snapshot baseline "${fault_report}"
   echo "FAULT_BASELINE index=${fault_baseline_master}"
   echo "FAULT_PLAN mode=${fault_mode} targets=${resolved_fault_targets} duration=${fault_duration}s"
   duration_ms=$((fault_duration * 1000))
   down_ms=$((fault_down * 1000))
   up_ms=$((fault_up * 1000))
   fault_log="${tmpdir}/fault.log"
   fault_started="$(date +%s%3N)"
   mothership_locked_retry "${fault_log}" "${mothership_bin}" faultTestCluster "${cluster_name}" "${fault_mode}" "${resolved_fault_targets}" "${duration_ms}" "${fault_cycles}" "${down_ms}" "${up_ms}" &
   fault_pid="$!"
   echo "FAULT_APPLIED mode=${fault_mode} targets=${resolved_fault_targets}"
   sleep 0.2
   fault_changed=0
   fault_none=0
   first_change_ms=0
   monitor_deadline=$((fault_started + (fault_duration > 0 ? fault_duration * 1000 : post_fault_window * 1000)))
   while kill -0 "${fault_pid}" >/dev/null 2>&1 || [[ "$(date +%s%3N)" -lt "${monitor_deadline}" ]]
   do
      sample="${tmpdir}/fault-sample.log"
      if cluster_report "${sample}"
      then
         sample_master="$(master_index_from_report "${sample}")"
         if [[ -z "${sample_master}" ]]
         then
            fault_none=1
         elif [[ "${sample_master}" != "${fault_baseline_master}" ]]
         then
            fault_changed=1
            [[ "${first_change_ms}" -gt 0 ]] || first_change_ms="$(date +%s%3N)"
         fi
      else
         fault_none=1
      fi
      sleep 0.1
   done
   wait "${fault_pid}" || {
      sed -n '1,200p' "${fault_log}" >&2
      fail "Mothership fault operation failed"
   }
   sed -n '1,80p' "${fault_log}"

   if [[ "${fault_duration}" -gt 0 ]]
   then
      wait_cluster_healthy || fail "cluster did not recover after transient fault"
   elif [[ "${post_fault_window}" -gt 0 ]]
   then
      sleep 0.2
   fi
   final_fault_report="${tmpdir}/fault-final.log"
   final_master=
   if cluster_report "${final_fault_report}"
   then
      final_master="$(master_index_from_report "${final_fault_report}")"
   fi
   echo "FAULT_RESULT index=${final_master:-0} changed=${fault_changed} unavailable=${fault_none}"

   if [[ "${expect_master_available}" == 1 && -z "${final_master}" ]]
   then
      fail "expected a master after fault"
   elif [[ "${expect_master_available}" == 0 && "${fault_none}" != 1 && -n "${final_master}" ]]
   then
      fail "expected no master during the fault"
   fi
   if [[ "${expect_master_change}" == 1 && ( -z "${final_master}" || "${final_master}" == "${fault_baseline_master}" ) ]]
   then
      fail "expected master change after fault"
   elif [[ "${expect_master_change}" == 0 && -n "${final_master}" && "${final_master}" != "${fault_baseline_master}" ]]
   then
      fail "expected master stability after fault"
   fi
   if [[ "${expect_master_change_during_fault}" == 1 && "${fault_changed}" != 1 ]]
   then
      fail "expected master change during fault"
   elif [[ "${expect_master_change_during_fault}" == 0 && "${fault_changed}" != 0 ]]
   then
      fail "unexpected master change during fault"
   fi
   if [[ "${first_change_ms}" -gt 0 && "${fault_master_change_budget_ms}" -gt 0 && $((first_change_ms - fault_started)) -gt "${fault_master_change_budget_ms}" ]]
   then
      fail "master failover exceeded its latency budget"
   fi
   if [[ "${expect_peer_recovery}" == 1 && "${fault_duration}" -gt 0 ]]
   then
      wait_cluster_healthy || fail "expected peer recovery after fault"
   fi
   if [[ "${fault_duration}" -gt 0 && -n "${deploy_report_application}" ]]
   then
      wait_application_report post-fault || fail "application did not satisfy its report constraints after fault recovery"
   elif [[ "${fault_duration}" -eq 0 && "${deploy_report_after_permanent_fault}" == 1 ]]
   then
      [[ -n "${deploy_report_application}" ]] || fail "--deploy-report-after-permanent-fault requires --deploy-report-application"
      application_report_forbid_empty=1
      if ! wait_application_report post-permanent-fault
      then
         # Read-only evidence of where recovery stopped.
         cluster_report "${tmpdir}/post-permanent-fault-cluster.log" || true
         fail "application did not satisfy its report constraints after a permanent fault"
      fi
      application_report_forbid_empty=0
   fi
   if [[ "${deploy_ping_after_fault}" == 1 && "${deploy_skip_probe}" == 0 && "${deploy_ping_port}" -gt 0 ]]
   then
      probe_until_ready "${deploy_ping_all}" || fail "post-fault deployment probe did not recover"
      echo "POST_FAULT_DEPLOY_PING success port=${deploy_ping_port}"
   fi
   post_fault_report="${tmpdir}/fault-placement.log"
   if cluster_report "${post_fault_report}"
   then
      emit_placement_snapshot final "${post_fault_report}"
   fi
fi

if [[ -n "${deploy_mesh_mode}" ]]
then
   [[ "${deploy_ping_port}" -gt 0 ]] || fail "mesh assertions require an application protocol probe"
   probe_until_ready "${deploy_mesh_require_all}" || fail "mesh application protocol assertion failed"
   echo "DEPLOY_MESH_ASSERT success mode=${deploy_mesh_mode}"
fi

# The provider records each OS update reboot it performs; reading that record
# is observation only. A count is per distinct machine.
os_update_rebooted_machines()
{
   local record="${workspace_root}/machine-exits.log"
   [[ -r "${record}" ]] || { echo 0; return; }
   rg -o '^MOTHERSHIP_RUNTIME_OS_UPDATE_REBOOT epoch=[0-9]+ machine=([0-9]+) ' -r '$1' "${record}" | sort -u | wc -l
}

if [[ "${expect_os_update_reboots}" -gt 0 ]]
then
   rebooted=0
   for _ in $(seq 1 600)
   do
      rebooted="$(os_update_rebooted_machines)"
      [[ "${rebooted}" -lt "${expect_os_update_reboots}" ]] || break
      sleep 0.2
   done
   if [[ "${rebooted}" -lt "${expect_os_update_reboots}" ]]
   then
      cluster_report "${tmpdir}/os-update-stalled.log" || true
      cp "${workspace_root}/machine-exits.log" "${tmpdir}/os-update-machine-exits.log" 2>/dev/null || true
      fail "OS update rebooted ${rebooted} machines; expected ${expect_os_update_reboots}"
   fi
   # A Brain that accepted each machine's new os-release never updates it
   # again. Hold several cadence periods and require one reboot per machine.
   sleep "${PRODIGY_DEV_OS_UPDATE_SETTLE_SECONDS:-10}"
   reboots="$(rg -c '^MOTHERSHIP_RUNTIME_OS_UPDATE_REBOOT ' "${workspace_root}/machine-exits.log" || echo 0)"
   rebooted="$(os_update_rebooted_machines)"
   [[ "${reboots}" -eq "${rebooted}" ]] ||
      fail "OS update rebooted ${rebooted} machines ${reboots} times; an updated machine was updated again"
   echo "OS_UPDATE_REBOOT_ASSERT success machines=${rebooted}"
elif [[ "${expect_os_update_reboots}" -eq 0 ]]
then
   rebooted="$(os_update_rebooted_machines)"
   [[ "${rebooted}" -eq 0 ]] || fail "OS update rebooted ${rebooted} machines; expected none"
   echo "OS_UPDATE_REBOOT_ASSERT success machines=0"
fi

# Recovery is judged after the reboots above, so the last rebooted machine
# must be healthy again.
if [[ "${expect_os_update_recovery}" == 1 ]]
then
   wait_cluster_healthy || fail "cluster did not recover from its configured OS update"
fi

for substring in "${required_cluster_report_substrings[@]}"
do
   found=0
   report="${tmpdir}/required-cluster-report.log"
   for _ in $(seq 1 "${PRODIGY_DEV_REQUIRE_CLUSTER_REPORT_ATTEMPTS:-120}")
   do
      if cluster_report "${report}" && rg -Fq "${substring}" "${report}"
      then
         found=1
         break
      fi
      sleep 0.5
   done
   [[ "${found}" == 1 ]] || fail "cluster report omitted required substring: ${substring}"
   echo "CLUSTER_REPORT_ASSERT success substring='${substring}'"
done

# Full registration is judged last: an OS update cluster's machines are only
# all healthy again once their reboots and recovery have been observed above.
if [[ "${expect_full_brain_registration}" == 1 ]]
then
   final_registration_report="${tmpdir}/full-registration.log"
   registered=0
   for _ in $(seq 1 600)
   do
      if cluster_report "${final_registration_report}"
      then
         registered="$(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "${final_registration_report}" 2>/dev/null || true)"
         [[ "${registered:-0}" -lt "${brains}" ]] || break
      fi
      sleep 0.2
   done
   [[ "${registered:-0}" -ge "${brains}" ]] || fail "not all brains are registered"
fi

for substring in "${required_log_substrings[@]}"
do
   found=0
   for _ in $(seq 1 "${PRODIGY_DEV_REQUIRE_BRAIN_LOG_ATTEMPTS:-180}")
   do
      while IFS= read -r log_path
      do
         if [[ -r "${log_path}" ]] && rg -Fq "${substring}" "${log_path}"
         then
            found=1
            break
         fi
      done < <(jq -r '.nodes[] | select(.role == "brain") | .stdoutLog' "${provider_manifest}")
      [[ "${found}" == 0 ]] || break
      sleep 0.2
   done
   [[ "${found}" == 1 ]] || fail "brain logs omitted required substring: ${substring}"
   echo "BRAIN_LOG_ASSERT success substring='${substring}'"
done

final_report="${tmpdir}/cluster-final.log"
final_master=
if cluster_report "${final_report}"
then
   final_master="$(master_index_from_report "${final_report}")"
elif [[ "${expect_master_available}" != 0 ]]
then
   fail "final cluster report failed"
fi
if [[ "${expect_master_available}" == 1 && -z "${final_master}" ]]
then
   fail "final cluster report has no master"
fi
# Stop only after every ordinary health assertion. The capture handshake,
# Mothership dispatch and receipt collection share one monotonic deadline.
final_log_qualification()
{
   if [[ "$deploy_final_logs" == pulse ]]
   then
      set -- "$1" "$deploy_second_receipt_ack_file" "$second_receipt_parent" "$deploy_plan_json" \
         "${script_dir}/prodigy_dev_ordinary_resource_snapshot.py"
   fi
   python3 -IB - "$1" "$tmpdir" "$cluster_name" "$provider_manifest" "$mothership_bin" "$deploy_final_logs" "${@:2}" <<'FINAL_LOGS'
import base64, hashlib, json, os, re, stat, subprocess, sys, time
from pathlib import Path

PULSE = sys.argv[6:7] == ['pulse']
APPLICATION = 2 if PULSE else 10
DEPLOYMENT = (APPLICATION << 48) | 1
CRASHES = 0 if PULSE else 1
COUNT = 3 + CRASHES
SEGMENT = 64 << 20
FIRST = 4 << 20
TOKEN = b'PRODIGY_FINAL_LOGS'
LINE = re.compile(
    rb'PRODIGY_FINAL_LOGS uuid=([1-9][0-9]{0,38}) deployment=([1-9][0-9]{0,19}) '
    rb'pid=([1-9][0-9]{0,9}) birth=([1-9][0-9]{0,19}) code=([123]) status=(0|[1-9][0-9]{0,2}) '
    rb'ok=1 stdout_bytes=(0|[1-9][0-9]{0,6}) stdout_sha256=([a-f0-9]{64}) '
    rb'stderr_bytes=(0|[1-9][0-9]{0,6}) stderr_sha256=([a-f0-9]{64})\n')

def require(ok, reason):
    if not ok:
        sys.exit('final logs: ' + reason)

if PULSE:
    import runpy
    require(len(sys.argv) == 11, 'missing Pulse resource observer')
    helper = Path(sys.argv.pop())
    require(helper.is_absolute() and helper.name == 'prodigy_dev_ordinary_resource_snapshot.py' and
            helper.resolve(strict=True) == helper and helper.is_file(), 'invalid Pulse resource observer')
    resources = runpy.run_path(str(helper))

def roster(data, cluster):
    lines = data.decode('ascii').split('\n')
    require(len(lines) == COUNT + 3 and lines[-1] == '' and
            lines[:2] == ['cluster=' + cluster, f'deploymentID={DEPLOYMENT}'], 'wrong run')
    rows = []
    for label, line in zip(['crash'] * CRASHES + ['survivor'] * 3, lines[2:-1]):
        require(re.fullmatch(label + r'=[1-4](:[1-9][0-9]{0,38}){4}', line), 'malformed roster')
        row = list(map(int, line.split('=')[1].split(':')))
        require(max(row[1:3]) < 2**128 and 1 < row[3] < 2**31 and row[4] < 2**64, 'identity range')
        rows.append(row)
    require(all(len(set(col)) == 3 for col in list(zip(*rows[CRASHES:]))[:4]), 'ambiguous survivors')
    if PULSE:
        require([r[0] for r in rows] == [1, 2, 3], 'wrong Pulse placement')
    else:
        require(any(row[:3] == rows[0][:3] and row[4] > rows[0][4] for row in rows[1:]),
                'ambiguous replacement')
    return rows

def birth(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    require(fields[0] not in ('Z', 'X', 'x'), 'dead process')
    return int(fields[19])

def machines(manifest, rows, live):
    root = manifest.parent
    doc = json.loads(manifest.read_bytes())
    owner = doc['parentPid']
    nodes = doc['nodes']
    require(manifest.name == 'test-cluster-manifest.json' and doc['manifestPath'] == str(manifest) and
            doc['workspaceRoot'] == str(root) and doc['machineCount'] == len(nodes) == COUNT and
            doc['brainCount'] == 3 and owner > 1 and doc['parentNamespace'] == f'pvd-p-{owner}' and
            (root / 'virtual-datacenter.runtime').read_text() == ''.join(f"{n['pid']}\n" for n in nodes),
            'provider changed')
    result = []
    for index, node in enumerate(nodes, 1):
        pid = node['pid']
        ns = f'pvd-m{index}-{owner}'
        net = Path(f'/proc/{pid}/ns/net')
        require(node['index'] == index and node['namespace'] == ns and
                node['role'] == ('brain' if index <= 3 else 'neuron') and
                node['stdoutLog'] == str(root / f'machine{index}.log') and
                net.samefile('/run/netns/' + ns) and not net.samefile('/proc/self/ns/net') and
                os.path.samefile(f'/proc/{pid}/ns/pid', '/proc/self/ns/pid'), 'machine scope')
        result.append([pid, birth(pid), net.stat().st_ino])
    require(len({m[2] for m in result}) == COUNT, 'shared namespace')
    if live:
        for index, uuid, _, pid, ticks in rows[CRASHES:]:
            group = Path(f'/proc/{pid}/cgroup').read_text()
            require(group.endswith(f'/prodigy-vdc-{owner}/machine{index}/containers.slice/{uuid}.slice/leaf\n')
                    and birth(pid) == ticks, 'stale survivor')
    return result

def read_file(path, limit, prior=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit, 'log shape')
        data = f.read(info.st_size)
        require(len(data) == info.st_size and os.path.samestat(info, path.lstat()), 'log replaced')
    stamp = [info.st_dev, info.st_ino, len(data), hashlib.sha256(data).hexdigest()]
    if prior:
        require(stamp[:2] == prior[:2] and len(data) >= prior[2] and
                hashlib.sha256(memoryview(data)[:prior[2]]).hexdigest() == prior[3], 'log discontinuity')
    return data, stamp

def records(data, index, rows, found, start, watermark):
    for token in re.finditer(TOKEN, data):
        pos = token.start()
        require(pos == 0 or data[pos-1] == 10, 'partial receipt')
        end = data.find(b'\n', pos, pos + 512)
        require(end != -1, 'torn receipt')
        line = data[pos:end+1]
        scope = re.match(rb'PRODIGY_FINAL_LOGS uuid=[1-9][0-9]{0,38} deployment=([1-9][0-9]{0,19}) ', line)
        require(scope, 'unscoped receipt')
        if int(scope[1]) != DEPLOYMENT:
            require(not PULSE, 'unexpected deployment exit')
            continue
        match = LINE.fullmatch(line)
        require(match and max(int(match[7]), int(match[9])) <= FIRST, 'failed or invalid receipt')
        uuid, _, pid, ticks, code, status = map(int, match.groups()[:6])
        key = next((i for i, row in enumerate(rows) if [row[0], row[1], *row[3:]] ==
                    [index, uuid, pid, ticks]), None)
        require(key is not None and found[key] is None, 'unknown or duplicate receipt')
        require((code, status) == ((2, 9) if key < CRASHES else (1, 0)), 'unexpected exit')
        require(key < CRASHES or (watermark is not None and start + pos >= watermark), 'premature survivor')
        found[key] = [start + pos, line.decode('ascii')]

# The probe remains live. Its launch, ACK and final-copy observations bracket
# the measurement. Only the three Pulse members have terminal receipts.
ASSIGN = b'PRODIGY_PULSE_ASSIGNMENT'
ASSIGN_LINE = re.compile(
    rb'PRODIGY_PULSE_ASSIGNMENT_V1 phase=(launch|exit) uuid=([1-9][0-9]{0,38}) '
    rb'deployment=([1-9][0-9]{0,19}) pid=([1-9][0-9]{0,9}) birth=([1-9][0-9]{0,19}) ok=1 '
    rb'group=([1-9][0-9]{0,19}:[1-9][0-9]{0,19}) slice=([1-9][0-9]{0,19}:[1-9][0-9]{0,19}) '
    rb'cpus=([^ ]+) configured=([^ ]+) effective=([^ ]+) affinity=([^ ]+) '
    rb'boot=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}) timens=([1-9][0-9]{0,19}:[1-9][0-9]{0,19}) '
    rb'offset=((?:0|-?[1-9][0-9]{0,18}):(?:0|[1-9][0-9]{0,8})) '
    rb'begin=([1-9][0-9]{0,18}) end=([1-9][0-9]{0,18})')

def assignment_lines(data, index, start, mark, entries):
    for token in re.finditer(ASSIGN, data):
        pos = token.start()
        end = data.find(b'\n', pos, pos + 4608)
        require((not pos or data[pos-1] == 10) and end > pos and len(entries) < 7, 'assignment framing')
        line = ASSIGN_LINE.fullmatch(data[pos:end])
        require(line and (line[1] == b'launch') == (mark is None or start + pos < mark),
                'invalid or mistimed assignment')
        entries.append([index, start + pos, *[x.decode('ascii') for x in line.groups()]])

def identity(path):
    info = path.stat()
    return f'{info.st_dev}:{info.st_ino}'

def clock_domain(proc):
    namespace = identity(proc / 'ns/time')
    require(identity(proc / 'ns/time_for_children') == namespace, 'split time domain')
    offset, = re.findall(r'^monotonic\s+(-?\d+)\s+(\d+)$', (proc / 'timens_offsets').read_text(), re.M)
    return namespace, ':'.join(offset)

def pulse_trial(tmp, rows, deadline):
    ack_path, parent, plan = sys.argv[7:]
    directory = Path(ack_path).parent
    require(directory.resolve(strict=True) == directory and identity(directory) == parent and
            Path(ack_path).name == 'compact.ack' and Path(plan) == directory / 'pulse.database.plan.json',
            'unbound compact trial')
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), 'duplicate trial field')
        return dict(pairs)
    def private(name):
        path = directory / name
        info = path.lstat()
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600, 'trial mode')
        return read_file(path, 2 << 20)
    raw, metrics = private('metrics')
    result = json.loads(raw, object_pairs_hook=unique)
    for name, key in (('first', 'envelope_sha256'), ('second', 'witness_sha256')):
        data, stamp = private(name)
        header = (f"container={result['container']} machine={result['machine']} state=running capturedAtMs=").encode()
        require(stamp[3] == result[key] and data.startswith(header), 'compact witness changed')
    require(identity(directory) == parent, 'changed compact trial')
    raw, plan_id = read_file(Path(plan), 1 << 20)
    config = json.loads(raw, object_pairs_hook=unique)['config']
    width = config['nLogicalCores']
    require(config['isolateCPUs'] is True and type(width) is int and 1 <= width <= 256, 'Pulse width')
    raw, second = read_file(tmp / 'deploy-second.log', 1 << 20)
    assigned = re.findall(rb'deploy assigned applicationID=([1-9][0-9]*) versionID=1 deploymentID=([1-9][0-9]*) newVersion=1\n', raw)
    require(len(assigned) == 1, 'probe deployment count')
    app, dep = assigned[0]
    require(raw.count(b'deploy assigned ') == 1 and 0 < int(app) < 2**16 and
            int(dep) == (int(app) << 48) + 1 != DEPLOYMENT and dep.decode() == result['deployment'],
            'probe deployment')
    for name in ('machine', 'container'):
        require(re.fullmatch(r'0x(?:[0-9a-f]{2}){1,16}', result[name]) and
                not result[name].startswith('0x00'), 'invalid probe identity')
    machine, = (i for i, _, m, _, _ in rows if m == int(result['machine'], 16))
    container = int(result['container'], 16)
    begin, end, elapsed = (result[k] for k in ('first_begin_ns', 'last_return_ns', 'elapsed_us'))
    require(all(type(t) is int for t in (begin, end, elapsed)) and
            0 < begin < end <= deadline - 60_000_000_000 < 2**63 and (end-begin)//1000 <= elapsed and
            0 < container < 2**128 and all(r[1] != container for r in rows), 'probe interval or identity')
    process = result.get('probe_process')
    require(type(process) is list and len(process) == 2 and all(type(n) is int for n in process) and
            1 < process[0] < 2**31 and 0 < process[1] < 2**64, 'invalid probe process')
    return dict(metrics=metrics, plan=plan_id, second=second, width=width, begin=begin, end=end,
                probe=[machine, container, int(dep)], probe_process=process)

def live_assignment(root, index, uuid, pid, ticks, group, slice_id, domain):
    proc = Path(f'/proc/{pid}')
    require(birth(pid) == ticks and clock_domain(proc) == domain, 'clock or birth changed')
    require(resources['pulse_assignment_matches'](root, index, uuid, pid, group, slice_id, identity) and
            birth(pid) == ticks, 'live assignment changed')

def assignments(entries, manifest, rows, trial, terminal=None):
    domain = clock_domain(Path('/proc/self'))
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    root = resources['pulse_assignment_root'](manifest)
    require(root is not None, 'wrong assignment owner')
    members = {(i, u, DEPLOYMENT): (p, b) for i, u, _, p, b in rows}
    launches, exits, groups = {}, set(), set()
    for entry in entries:
        i, pos, phase, uid, dep, process, birth_id, group, sl, mask, configured, effective, affinity, epoch, ns, offset, lo, hi = entry
        key = i, int(uid), int(dep)
        pid, ticks = int(process), int(birth_id)
        probe = list(key) == trial['probe']
        require((probe or members.get(key) == (pid, ticks)) and epoch == boot and (ns, offset) == domain and
                1 < pid < 2**31 and 0 < ticks < 2**64 and 0 < int(lo) <= int(hi) < 2**63,
                'unbound assignment')
        if phase == 'launch':
            require(key not in launches and int(hi) <= trial['begin'] and group != sl and
                    not groups.intersection((group, sl)) and configured == effective == affinity == mask,
                    'duplicate, inconsistent or late assignment')
            if probe:
                require(trial['probe_process'] == [pid, ticks], 'changed probe process')
                require(mask == '-' and all(pid != p for p, _ in members.values()), 'wrong probe')
            else:
                require(re.fullmatch(r'[0-9]{1,3}(?:,[0-9]{1,3}){0,255}', mask), 'invalid CPU list')
                cpus = list(map(int, mask.split(',')))
                require(len(cpus) == trial['width'] and 0 <= min(cpus) <= max(cpus) < 256 and
                        mask == ','.join(map(str, sorted(set(cpus)))), 'invalid CPU assignment')
            if probe or terminal is None:
                live_assignment(root, i, key[1], pid, ticks, group, sl, domain)
            groups.update((group, sl))
            launches[key] = entry
        else:
            require(terminal and not probe and key in launches and key not in exits and
                    entry[3:12] == launches[key][3:12] and affinity == '-' and
                    terminal['start_ns'] <= terminal['captured'][str(i)] <= int(lo) <= int(hi) <= terminal['seen_ns'] and
                    pos < terminal['lines'][i-1][0], 'changed or premature assignment exit')
            exits.add(key)
    require(len(launches) == 4 and len(exits) == (3 if terminal else 0), 'missing assignment')


# The bounded relay retains two full segments and a prefix alongside the
# current segment. A prefix gap or dropped inode invalidates the entire run.
def scan(root, rows, before=None, copies=None, history=None, entries=None):
    logs, found = [], [None] * COUNT
    for i in range(1, COUNT + 1):
        path = root / f'machine{i}.log'
        prev = before[i-1] if before else []
        mark = None if before is None else sum(s[2] for s in (history or before)[i-1])
        stamps, carry, offset = [], b'', 0
        for suffix in ('.2', '.1', ''):
            part = Path(str(path) + suffix)
            if suffix and not os.path.lexists(part):
                require(not stamps, 'missing segment')
                continue
            old = prev[len(stamps)] if len(stamps) < len(prev) else None
            block, stamp = read_file(part, SEGMENT, old)
            require(not suffix or len(block) == SEGMENT, 'short rotated segment')
            if not stamps:
                head = read_file(Path(str(path) + '.first'), FIRST)[0]
                require(head == block[:FIRST], 'lost prefix')
            stamps.append(stamp)
            if copies and not suffix:
                role = 'brain' if i <= 3 else 'neuron'
                copied = read_file(copies / f'machine{i}.{role}.stdout.log', SEGMENT)[0]
                require(old and len(copied) >= old[2] and block.startswith(copied), 'copy discontinuity')
                del copied
            joined = carry + block
            cut = joined.rfind(b'\n') + 1
            records(joined[:cut], i, rows, found, offset - len(carry), mark)
            if PULSE:
                assignment_lines(joined[:cut], i, offset - len(carry), mark, entries)
            carry = joined[cut:]
            require(len(carry) <= 1 << 20, 'unbounded line')
            offset += len(block)
            del block, joined
        require(len(stamps) >= len(prev) and TOKEN not in carry and (not PULSE or ASSIGN not in carry), 'incomplete log')
        require(not copies or len(stamps) == len(prev), 'rotated during copy')
        logs.append(stamps)
    return logs, found

def pulse_source(info, inode, *, exited=False):
    # Teardown may unlink a verified writer's log after its exit digest.
    # Only the original held descriptor can prove the bytes in that case.
    require((info.st_dev, info.st_ino) == inode and stat.S_ISREG(info.st_mode) and
            (info.st_mode & 0o077) == 0 and (info.st_nlink == 1 or (exited and info.st_nlink == 0)),
            'changed or shared output')

# Machine logs contain the exit digests, not the private Pulse traces.
# Pin just the two regular output descriptors while each birth is live.
def pulse_outputs(rows):
    streams = {}
    inodes = set()
    for index, _, _, pid, ticks in rows:
        require(birth(pid) == ticks, 'changed writer')
        for fd, name in enumerate(('stdout', 'stderr'), 1):
            source = Path(f'/proc/{pid}/fd/{fd}')
            prior = source.stat()
            inode = prior.st_dev, prior.st_ino
            pulse_source(prior, inode)
            require(inode not in inodes, 'shared output')
            handle = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
            pulse_source(os.fstat(handle), inode)
            pulse_source(source.stat(), inode)
            streams[index, name] = handle, inode
            inodes.add(inode)
        require(birth(pid) == ticks, 'changed writer')
    return streams

def pulse_frame(data):
    token = b'PULSE_PARTICIPATION_V1'
    start = data.find(token)
    require(start > 0 and data[start-1] == 10 and data.count(token) == 1 and
            len(data) - start + 1 <= 427408, 'missing or repeated Pulse trace')
    frame = re.fullmatch(rb'PULSE_PARTICIPATION_V1 ([1-9][0-9]{0,19}) (0|[1-9][0-9]{0,4}) (\S+) END\n',
                         data[start:])
    require(frame and int(frame[1]) < 2**64 and int(frame[2]) <= 10016, 'invalid Pulse trace')
    count, encoded = int(frame[2]), frame[3]
    if not count:
        require(encoded == b'-', 'nonempty zero trace')
    else:
        raw = base64.b64decode(encoded, validate=True)
        require(len(raw) == 32 * count and base64.b64encode(raw) == encoded, 'invalid Pulse event bytes')

    return int(frame[1])

def pulse_copies(tmp, found, streams=None):
    captured = {}
    folder = tmp / 'pulse-final'
    if streams is not None:
        folder.mkdir(mode=0o700)
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and
            info.st_uid == os.geteuid(), 'unsafe trace directory')
    expected = set()
    for index, (_, receipt) in enumerate(found, 1):
        match = LINE.fullmatch(receipt.encode('ascii'))
        for name, field in (('stdout', 7), ('stderr', 9)):
            path = folder / f'machine{index}.{name}.log'
            expected.add(path)
            size, digest = int(match[field]), match[field+1].decode()
            if streams is not None:
                handle, inode = streams[index, name]
                before = os.fstat(handle)
                pulse_source(before, inode, exited=True)
                data = os.pread(handle, size + 1, 0)
                after = os.fstat(handle)
                pulse_source(after, inode, exited=True)
                require(before.st_size == after.st_size == len(data) == size and
                        before.st_nlink == after.st_nlink and
                        before.st_ctime_ns == after.st_ctime_ns and before.st_mtime_ns == after.st_mtime_ns and
                        hashlib.sha256(data).hexdigest() == digest, 'output digest mismatch')
                os.close(handle)
                with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
                    out.write(data)
            data, stamp = read_file(path, FIRST)
            meta = path.lstat()
            require(stamp == [meta.st_dev, meta.st_ino, size, digest] and
                    meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == 0o600 and
                    meta.st_uid == os.geteuid(), 'invalid trace copy')
            if name == 'stdout':
                captured[str(index)] = pulse_frame(data)
            else:
                require(b'PULSE_PARTICIPATION_V1' not in data, 'unexpected stderr trace')
    require(set(folder.iterdir()) == expected and os.path.samestat(info, folder.lstat()), 'changed trace set')

    return captured

def qualify(mode, tmp, cluster, manifest, cli):
    deadline, payload = read_file(tmp / 'final-logs.ack', 2048)[0].split(b'\n', 1)
    deadline, ack = map(int, deadline.split())
    def remaining():
        seconds = (deadline - time.monotonic_ns()) / 1e9
        require(0 < seconds <= 60, 'receipt deadline')
        return seconds
    remaining()
    rows = roster(payload, cluster)
    report = tmp / 'final-logs.json'
    deployment = read_file(tmp / 'deploy-primary.log', 1 << 20)[0]
    assigned = re.findall(rb'deploy assigned applicationID=(\d+) versionID=(\d+) deploymentID=(\d+) newVersion=\d+\n', deployment)
    require(assigned == [(str(APPLICATION).encode(), b'1', str(DEPLOYMENT).encode())], 'primary assignment')
    runtime = machines(manifest, rows, False)
    binding = dict(cluster=cluster, deployment=DEPLOYMENT, roster=rows, machines=runtime, ack_ns=ack,
                   manifest=read_file(manifest, 1 << 20)[1], pid_namespace=os.stat('/proc/self/ns/pid').st_ino)
    entries = []
    if PULSE:
        binding['trial'] = pulse_trial(tmp, rows, deadline)
    if mode == 'stop':
        first, previous = scan(manifest.parent, rows, entries=entries)
        require(all(previous[:CRASHES]) and not any(previous[CRASHES:]), 'missing crash or early stop')
        if PULSE:
            require(deadline - 60_000_000_000 < ack <= time.monotonic_ns(), 'Pulse acknowledgement time')
            require(machines(manifest, rows, True) == runtime, 'machine changed')
            assignments(entries, manifest, rows, binding['trial'])
            streams = pulse_outputs(rows)
        require(machines(manifest, rows, True) == runtime, 'machine changed')
        command = [cli, 'qualifyFinalLogs', cluster, str(DEPLOYMENT)]
        command.extend(':'.join(map(str, row[1:])) for row in rows[CRASHES:])
        if PULSE:
            command.append('pulse')
        start = time.monotonic_ns()
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=remaining())
        dispatched = time.monotonic_ns()
        require(done.returncode == 0 and done.stdout == (
                b'QUALIFY_FINAL_LOGS dispatched=1 members=3 mode=pulse\n' if PULSE else
                b'QUALIFY_FINAL_LOGS dispatched=1 members=3\n')
                and not done.stderr, 'dispatch refused')
        last = first
        while True:
            remaining()
            entries = []
            last, found = scan(manifest.parent, rows, last, history=first, entries=entries)
            require(found[:CRASHES] == previous[:CRASHES], 'crash changed')
            if all(found):
                break
            time.sleep(min(0.1, remaining()))
        seen = time.monotonic_ns()
        proof = dict(binding=binding, first=first, last=last, lines=found,
                     start_ns=start, dispatched_ns=dispatched, seen_ns=seen)
        if PULSE:
            proof['assignments'] = entries
            proof['captured'] = pulse_copies(tmp, found, streams)
            assignments(entries, manifest, rows, binding['trial'], proof)
        evidence = json.dumps(proof, separators=(',', ':')).encode() + b'\n'
        require(len(evidence) <= 16384, 'receipt budget')
        with os.fdopen(os.open(report, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(evidence)
        remaining()
        return
    proof = json.loads(read_file(report, 16384)[0])
    require(mode == 'verify' and binding == proof['binding'] and
            read_file(tmp / manifest.name, 1 << 20)[1][3] == binding['manifest'][3], 'changed copy scope')
    _, found = scan(manifest.parent, rows, proof['last'], tmp / 'logs', proof['first'], entries)
    require(found == proof['lines'], 'receipt changed during copy')
    if PULSE:
        remaining()
        require(entries == proof['assignments'] and pulse_copies(tmp, found) == proof['captured'],
                'assignment or capture changed')
        assignments(entries, manifest, rows, binding['trial'], proof)
        copied = time.monotonic_ns()
        require(deadline - 60_000_000_000 < ack <= proof['start_ns'] < proof['dispatched_ns'] <
                proof['seen_ns'] <= copied < deadline, 'Pulse timing')
        print('PRODIGY_PULSE_LOGS_VERIFIED receipts=3 dispatch_ns=%d collect_ns=%d ack_to_copy_ns=%d marker_to_ack_ns=%d' %
              (proof['dispatched_ns'] - proof['start_ns'], proof['seen_ns'] - proof['dispatched_ns'],
               copied - ack, ack + 60_000_000_000 - deadline))
        return
    remaining()
    print('PRODIGY_FINAL_LOGS_VERIFIED receipts=4 dispatch_ns=%d collect_ns=%d ack_to_copy_ns=%d' %
          (proof['dispatched_ns'] - proof['start_ns'], proof['seen_ns'] - proof['dispatched_ns'],
           time.monotonic_ns() - ack))

mode, tmp, cluster, manifest, cli = sys.argv[1:6]
qualify(mode, Path(tmp), cluster, Path(manifest), cli)
FINAL_LOGS
}

if [[ "$deploy_final_logs" != 0 ]]
then
   [[ "$owned_mothership_state" == 1 && "$deploy_assigned_version_primary" == 1 ]] ||
      fail "unowned or unexpected final log deployment"
   final_log_qualification stop
   copy_observation_logs
   final_log_qualification verify
   final_logs_copied=1
fi
echo "PRODIGY_DEV_HARNESS_PASS cluster=${cluster_name} masterIndex=${final_master:-0}"
