# Sourced by the test-cluster harness after it has created the guest's cluster.

management_report_master()
{
   local addresses
   addresses="$(jq -er '[.nodes[] | "\(.ipv4)=\(.index)"] | join(",")' "${provider_manifest}")" || return 1
   awk -v addresses="${addresses}" '
      BEGIN {
         count = split(addresses, nodes, ",")
         for (i = 1; i <= count; ++i) {
            split(nodes[i], node, "=")
            indexByAddress[node[1]] = node[2]
         }
         count = 0
      }
      /^[[:space:]]*Machine:/ {
         indexNumber = 0
         uuid = ""
         privateAddresses = $0
         sub(/^.* privateAddresses=/, "", privateAddresses)
         n = split(privateAddresses, address, ",")
         for (i = 1; i <= n; ++i) {
            sub(/^[[:space:]]+/, "", address[i])
            split(address[i], network, "/")
            if (network[1] in indexByAddress)
               indexNumber = indexByAddress[network[1]]
         }
      }
      /^[[:space:]]*identity uuid=/ {
         uuid = $2
         sub(/^uuid=/, "", uuid)
      }
      /^[[:space:]]*lifecycle .* currentMaster=1 / {
         count++
         if ($2 == "controlPlaneReachable=1" && $3 == "runtimeReady=1")
            master = indexNumber " " uuid
      }
      END {
         if (count != 1 || master !~ /^[1-3] 0x[0-9a-fA-F]+$/) exit 1
         print master
      }
   ' "$1"
}

management_endpoint_tcp_probe()
{
   python3 - "${management_endpoint_address}" "${management_endpoint_port}" <<'PY'
import errno
import socket
import sys
from time import CLOCK_BOOTTIME, clock_gettime_ns

address, port = sys.argv[1], int(sys.argv[2])
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as connection:
    connection.settimeout(0.35)
    try:
        connection.connect((address, port))
    except OSError as error:
        print(f"endpoint=[{address}]:{port} monotonicMs={clock_gettime_ns(CLOCK_BOOTTIME) // 1_000_000} error={error}")
        unreachable = {errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT}
        sys.exit(1 if isinstance(error, TimeoutError) or error.errno in unreachable else 2)
    print(f"endpoint=[{address}]:{port} monotonicMs={clock_gettime_ns(CLOCK_BOOTTIME) // 1_000_000} tcp=reachable")
PY
}

management_boottime_ms()
{
   python3 -c 'from time import CLOCK_BOOTTIME, clock_gettime_ns; print(clock_gettime_ns(CLOCK_BOOTTIME) // 1_000_000)'
}

management_provider_machine_pid()
{
   awk -v indexNumber="$1" 'NR == indexNumber && /^[1-9][0-9]*$/ {print; found=1} END {exit !found}' \
      "${workspace_root}/virtual-datacenter.runtime"
}

management_wait_endpoint_report()
{
   local endpoint="$1" report="$2" excluded_index="${3:-}" require_full_health="${4:-0}"
   local deadline=$((SECONDS + 45)) master
   while (( SECONDS < deadline ))
   do
      if cluster_report "${report}" &&
         rg -qF "mothership control connected mode=managementEndpoint target=${cluster_name} endpoint=${endpoint}" "${report}" &&
         rg -q 'mothership control recv-topic mode=managementEndpoint .*topic=pullClusterReport' "${report}" &&
         ! rg -qF 'falling back to' "${report}" &&
         master="$(management_report_master "${report}")" && [[ "${master%% *}" != "${excluded_index}" ]] &&
         [[ "${require_full_health}" == 0 || ( "$(report_ready_count "${report}")" == "${machines}" &&
            "$(report_healthy_count "${report}")" == "${machines}" ) ]]
      then
         management_endpoint_tcp_probe >>"${tmpdir}/endpoint-tcp-probes.log" || return 1
         printf '%s\n' "${master}"
         return 0
      fi
      sleep 0.2
   done
   return 1
}

qualify_management_endpoint_fallback()
{
   local endpoint="$1" elected_master="$2"
   local event_log="${workspace_root}/fault-events.log"
   local fallback_report="${tmpdir}/endpoint-fallback.log"
   local deadline witness_start start_ms end_ms witness_end before_probe after_probe report_status
   local down_at up_at down_prefix up_prefix unix_socket

   down_prefix="fault-management-endpoint runtime=${runtime_identity} endpoint=${endpoint} state=down"
   up_prefix="fault-management-endpoint runtime=${runtime_identity} endpoint=${endpoint} state=up"
   timeout 30s "${mothership_bin}" faultTestCluster "${cluster_name}" management-endpoint 12000 \
      >"${tmpdir}/endpoint-ingress-fault.log" 2>&1 &
   management_fault_pid=$!
   deadline=$((SECONDS + 5))
   until [[ -r "${event_log}" ]] && rg -qF "${down_prefix} " "${event_log}"
   do
      (( SECONDS < deadline )) && prodigy_test_signal 0 "${management_fault_pid}" 2>/dev/null ||
         fail "the provider did not observe the endpoint ingress fault"
      sleep 0.05
   done

   witness_start="$(management_boottime_ms)"
   before_probe=0
   management_endpoint_tcp_probe >>"${tmpdir}/endpoint-tcp-probes.log" || before_probe=$?
   start_ms="$(management_boottime_ms)"
   report_status=0
   cluster_report "${fallback_report}" || report_status=$?
   end_ms="$(management_boottime_ms)"
   after_probe=0
   management_endpoint_tcp_probe >>"${tmpdir}/endpoint-tcp-probes.log" || after_probe=$?
   witness_end="$(management_boottime_ms)"
   printf 'clock=boottime blockedEndpoint=%s servingMaster=%s witnessStartMs=%s requestStartMs=%s requestEndMs=%s witnessEndMs=%s status=%s beforeProbe=%s afterProbe=%s\n' \
      "${endpoint}" "${elected_master}" "${witness_start}" "${start_ms}" "${end_ms}" "${witness_end}" "${report_status}" "${before_probe}" "${after_probe}" \
      >"${tmpdir}/endpoint-fallback-observation.txt"

   wait "${management_fault_pid}" || fail "Mothership endpoint ingress fault failed"
   management_fault_pid=
   cp "${event_log}" "${tmpdir}/endpoint-fault-events.log"
   down_at="$(awk -v event="${down_prefix}" 'index($0, event " atMs=") == 1 {split($6, field, "="); if (field[1] != "monotonicMs") exit 1; print field[2]}' "${event_log}")"
   up_at="$(awk -v event="${up_prefix}" 'index($0, event " atMs=") == 1 {split($6, field, "="); if (field[1] != "monotonicMs") exit 1; print field[2]}' "${event_log}")"
   [[ "${down_at}" =~ ^[0-9]+$ && "${up_at}" =~ ^[0-9]+$ ]] || fail "missing exact ingress fault bounds"
   if [[ "${before_probe}" != 1 || "${after_probe}" != 1 || "${report_status}" != 0 ||
         "${witness_start}" -lt "${down_at}" || "${witness_end}" -ge "${up_at}" ]]
   then
      echo "FAIL: ingress fault did not bracket a successful report with an unreachable endpoint" >&2
      return 1
   fi
   unix_socket="$(jq -er .controlSocketPath "${provider_manifest}")"
   [[ -S "${unix_socket}" ]] &&
      rg -q 'mothership control management endpoint .* unavailable: .*falling back to localUnix' "${fallback_report}" &&
      rg -qF "mothership control connect mode=localUnix target=${cluster_name} path=${unix_socket} fd=" "${fallback_report}" &&
      rg -q 'mothership control recv-topic mode=localUnix .*topic=pullClusterReport' "${fallback_report}" &&
      ! rg -qF 'mothership control connect-fallback mode=localUnix' "${fallback_report}" &&
      ! rg -qF 'mothership control connected mode=managementEndpoint ' "${fallback_report}" &&
      [[ "$(management_report_master "${fallback_report}")" == "${elected_master}" ]] || {
         echo "FAIL: fresh Unix fallback did not report the same serving master" >&2
         return 1
      }
   printf 'MANAGEMENT_ENDPOINT_FALLBACK scenario=%s brains=%s endpoint=%s master=%s transport=localUnix socket=%s\n' \
      "${runtime_qualification}" "${brains}" "${endpoint}" "${elected_master}" "${unix_socket}"
   [[ "$(management_wait_endpoint_report "${endpoint}" "${tmpdir}/endpoint-restored.log")" == "${elected_master}" ]] ||
      fail "the same elected master did not resume authenticated IPv6 service after the fault"
}

qualify_management_endpoint()
{
   local endpoint="[${management_endpoint_address}]:${management_endpoint_port}"
   local event_log="${workspace_root}/fault-events.log"
   local primary_report="${tmpdir}/endpoint-primary.log"
   local successor_report="${tmpdir}/endpoint-successor.log"
   local ingress_index=1 deploy_status=0 fallback_status=0
   local seed primary successor ingress_pid original_ingress_pid master_index master_pid request_start request_end

   sha256sum "${deploy_plan_json}" "${deploy_container_zstd}" >"${tmpdir}/endpoint-deployment.sha256"
   timeout 60s "${mothership_bin}" deploy "${cluster_name}" "@${deploy_plan_json}" "${deploy_container_zstd}" \
      --submit-only >"${tmpdir}/endpoint-deploy.log" 2>&1 || deploy_status=$?
   if [[ "${deploy_status}" == 0 ]] && rg -q 'deploy accepted=1 ' "${tmpdir}/endpoint-deploy.log"
   then
      rg 'deploy (assigned |accepted=1 )' "${tmpdir}/endpoint-deploy.log"
   else
      deploy_status=1
      echo "FAIL: resolver deployment did not report acceptance" >&2
   fi

   # The VDC's synthetic /88 uses machine 1 as its fixed ingress. If it is
   # also the master, use the existing timed crash/rejoin to move the election
   # before measuring a permanent crash on a different machine.
   seed="$(management_wait_endpoint_report "${endpoint}" "${tmpdir}/endpoint-seed.log" "" 1)" ||
      fail "could not establish the initial authenticated endpoint baseline"
   if [[ "${brains}" == 1 ]]
   then
      [[ "${seed%% *}" == "${ingress_index}" ]] || fail "single-Brain baseline did not identify the only machine"
      printf 'MANAGEMENT_ENDPOINT_FALLBACK_BASELINE brains=1 endpoint=%s master=%s\n' "${endpoint}" "${seed}"
      qualify_management_endpoint_fallback "${endpoint}" "${seed}" ||
         fail "single-Brain guest-local Unix fallback remains unproved"
      [[ "${deploy_status}" == 0 ]] || fail "resolver deployment acceptance remains unproved"
      return
   fi
   original_ingress_pid="$(management_provider_machine_pid "${ingress_index}")" || fail "missing ingress runtime process"
   if [[ "${seed%% *}" == "${ingress_index}" ]]
   then
      timeout 50s "${mothership_bin}" faultTestCluster "${cluster_name}" crash "${ingress_index}" 10000 0 0 0 \
         >"${tmpdir}/endpoint-warmup-crash.log" 2>&1 || fail "Mothership timed warmup crash/rejoin failed"
      rg -q 'faultTestCluster success=1 .*mode=crash ' "${tmpdir}/endpoint-warmup-crash.log" &&
         rg -qF "fault-crash runtime=${runtime_identity} machine=${ingress_index} " "${event_log}" ||
         fail "the provider did not record the timed ingress crash"
      cp "${event_log}" "${tmpdir}/endpoint-warmup-fault-events.log"
      rg -F "MOTHERSHIP_RUNTIME_FAULT_EXPIRED" "${workspace_root}/machine-exits.log" >"${tmpdir}/endpoint-warmup-expiry.log"
      ingress_pid="$(management_provider_machine_pid "${ingress_index}")" || fail "missing restarted ingress process"
      [[ "${ingress_pid}" != "${original_ingress_pid}" && ! -e "${workspace_root}/fault-machine-${ingress_index}" ]] &&
         prodigy_test_signal 0 "${ingress_pid}" 2>/dev/null || fail "ingress did not restart and leave fault state"
      printf 'MANAGEMENT_ENDPOINT_WARMUP seed=%s ingress=%s formerPid=%s newPid=%s monotonicMs=%s\n' \
         "${seed}" "${ingress_index}" "${original_ingress_pid}" "${ingress_pid}" "$(management_boottime_ms)"
   else
      ingress_pid="${original_ingress_pid}"
   fi
   primary="$(management_wait_endpoint_report "${endpoint}" "${primary_report}" "${ingress_index}" 1)" ||
      fail "fresh authenticated endpoint did not reach a non-ingress master after ingress rejoin: ${primary_report}"
   printf 'MANAGEMENT_ENDPOINT_PRIMARY endpoint=%s master=%s ingress=%s ingressPid=%s\n' \
      "${endpoint}" "${primary}" "${ingress_index}" "${ingress_pid}"

   if [[ "${runtime_qualification}" == management-endpoint-fallback ]]
   then
      qualify_management_endpoint_fallback "${endpoint}" "${primary}" ||
         fail "guest-local Unix fallback remains unproved"
      [[ "${deploy_status}" == 0 ]] || fail "resolver deployment acceptance remains unproved"
      return
   fi

   master_index="${primary%% *}"
   master_pid="$(management_provider_machine_pid "${master_index}")" || fail "missing measured master runtime process"
   prodigy_test_signal 0 "${master_pid}" 2>/dev/null || fail "measured master was not alive before the permanent crash"
   timeout 20s "${mothership_bin}" faultTestCluster "${cluster_name}" crash "${master_index}" 0 0 0 0 \
      >"${tmpdir}/endpoint-master-crash.log" 2>&1 || fail "Mothership permanent master crash failed"
   cp "${event_log}" "${tmpdir}/endpoint-fault-events.log"
   rg -q 'faultTestCluster success=1 .*mode=crash ' "${tmpdir}/endpoint-master-crash.log" &&
      rg -qF "fault-crash runtime=${runtime_identity} machine=${master_index} " "${event_log}" &&
      [[ "$(<"${workspace_root}/fault-machine-${master_index}")" == "${master_pid}" ]] ||
      fail "Mothership did not record the exact permanent master crash"

   request_start="$(management_boottime_ms)"
   successor="$(management_wait_endpoint_report "${endpoint}" "${successor_report}" "${master_index}")" ||
      fail "fresh authenticated endpoint report failed after the permanent master crash: ${successor_report}"
   request_end="$(management_boottime_ms)"
   [[ "${successor#* }" != "${primary#* }" && "$(management_provider_machine_pid "${master_index}")" == "${master_pid}" &&
      "$(<"${workspace_root}/fault-machine-${master_index}")" == "${master_pid}" &&
      "$(management_provider_machine_pid "${ingress_index}")" == "${ingress_pid}" ]] &&
      ! prodigy_test_signal_group 0 "${master_pid}" 2>/dev/null && prodigy_test_signal 0 "${ingress_pid}" 2>/dev/null ||
      fail "the successor witness did not leave the former master down and ingress alive"
   printf 'MANAGEMENT_ENDPOINT_SUCCESSOR endpoint=%s master=%s former=%s formerPid=%s formerGroup=absent ingressPid=%s requestStartMs=%s requestEndMs=%s\n' \
      "${endpoint}" "${successor}" "${primary}" "${master_pid}" "${ingress_pid}" "${request_start}" "${request_end}"

   qualify_management_endpoint_fallback "${endpoint}" "${successor}" || fallback_status=$?
   [[ "$(management_provider_machine_pid "${master_index}")" == "${master_pid}" &&
      "$(<"${workspace_root}/fault-machine-${master_index}")" == "${master_pid}" ]] &&
      ! prodigy_test_signal_group 0 "${master_pid}" 2>/dev/null || fail "the former master did not remain down through the fallback fault"
   printf 'MANAGEMENT_ENDPOINT_POST_FAULT former=%s formerPid=%s formerGroup=absent monotonicMs=%s\n' \
      "${primary}" "${master_pid}" "$(management_boottime_ms)"
   [[ "${fallback_status}" == 0 ]] || fail "guest-local Unix fallback remains unproved"
   [[ "${deploy_status}" == 0 ]] || fail "resolver deployment acceptance remains unproved"
}
