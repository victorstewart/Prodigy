#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
WHITEHOLE_BIN="${3:-}"
whitehole_transport="${PRODIGY_DEV_WHITEHOLE_TRANSPORT:-quic}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_WHITEHOLE_HOST_IPV4_SMOKE_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${WHITEHOLE_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_whitehole_probe_container"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for isolated whitehole host-source smoke"
   exit 77
fi

for path in "${PRODIGY_BIN}" "${MOTHERSHIP_BIN}" "${WHITEHOLE_BIN}"
do
   if [[ ! -e "${path}" ]]
   then
      echo "FAIL: required path missing: ${path}"
      exit 1
   fi
done

deps=(awk btrfs cargo mount zstd timeout ip nsenter python3 rg)
for cmd in "${deps[@]}"
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

if [[ "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != "1" ]]
then
   echo "SKIP: whitehole host IPv4 smoke requires fake IPv4 boundary BPF attach; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM"
   exit 77
fi

case "${whitehole_transport}" in
   quic|tcp) ;;
   *)
      echo "FAIL: PRODIGY_DEV_WHITEHOLE_TRANSPORT must be quic or tcp"
      exit 2
      ;;
esac

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
WHITEHOLE_BIN="$(readlink -f "${WHITEHOLE_BIN}" 2>/dev/null || printf '%s' "${WHITEHOLE_BIN}")"
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
# Mothership derives and owns the test workspace; read it back after createCluster.
workspace_root=""
manifest_path=""
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
cluster_name="whitehole-host-ipv4-$(date -u +%Y%m%d-%H%M%S)"
mothership_db_path="${tmpdir}/mothership-whitehole-host.tidesdb"
create_log="${tmpdir}/create_cluster.log"
deploy_log="${tmpdir}/deploy.log"
application_log="${tmpdir}/application_report.log"
cluster_report_log="${tmpdir}/cluster_report.log"
remove_log="${tmpdir}/remove_cluster.log"
responder_log="${tmpdir}/whitehole_responder.log"

responder_pid=""
cluster_created=0
archive_workspace=0

cleanup()
{
   set +e

   if [[ -n "${responder_pid}" ]]
   then
      prodigy_test_signal TERM "${responder_pid}" >/dev/null 2>&1 || true
      wait "${responder_pid}" 2>/dev/null || true
   fi

   if [[ "${archive_workspace}" -eq 1 && -d "${workspace_root}" ]]
   then
      rm -rf "${tmpdir:?}/workspace-archive" >/dev/null 2>&1 || true
      cp -a "${workspace_root}" "${tmpdir}/workspace-archive" >/dev/null 2>&1 || true
   fi

   if [[ "${cluster_created}" -eq 1 ]]
   then
      env \
         PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" removeCluster "${cluster_name}" \
         >"${remove_log}" 2>&1 || true
   fi

   if [[ "${keep_tmp}" -eq 1 ]]
   then
      echo "KEEP_TMP: ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
}
trap cleanup EXIT


application_id="$(prodigy_dev_harness_application_id)"
application_name="$(prodigy_dev_harness_application_name "${application_id}")"

read -r -d '' CREATE_REQUEST <<EOF || true
{
  "name": "${cluster_name}",
  "deploymentMode": "test",
  "nBrains": 1,
  "machineSchemas": [
    {
      "schema": "bootstrap",
      "kind": "vm",
      "vmImageURI": "test://netns-local"
    }
  ],
  "test": {
    "machineCount": 2,
    "brainBootstrapFamily": "ipv4",
    "enableFakeIpv4Boundary": true,
    "storageDeviceCount": 1,
    "storageDeviceMB": 512
  }
}
EOF

if ! env \
   PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" createCluster "${CREATE_REQUEST}" \
   >"${create_log}" 2>&1
then
   echo "FAIL: createCluster test cluster failed"
   sed -n '1,200p' "${create_log}" || true
   exit 1
fi
cluster_created=1

if ! workspace_root="$(prodigy_dev_resolve_managed_test_workspace "${create_log}")"
then
   echo "FAIL: createCluster did not report its Mothership-managed test workspace"
   sed -n '1,200p' "${create_log}" || true
   exit 1
fi
manifest_path="${workspace_root}/test-cluster-manifest.json"

for _ in $(seq 1 300)
do
   if [[ -s "${manifest_path}" ]]
   then
      break
   fi
   sleep 0.2
done

if [[ ! -s "${manifest_path}" ]]
then
   echo "FAIL: test cluster manifest did not become ready"
   sed -n '1,200p' "${create_log}" || true
   exit 1
fi

read -r control_socket_path <<EOF
$(python3 - "${manifest_path}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
print(manifest["controlSocketPath"])
PY
)
EOF

if [[ -z "${control_socket_path}" || ! -S "${control_socket_path}" ]]
then
   echo "FAIL: unable to parse persistent harness manifest or control socket path"
   exit 1
fi

# Public-side clients run in the virtual datacenter's parent namespace.
if ! prodigy_dev_vdc_parent_netns "${workspace_root}"
then
   echo "FAIL: unable to enter the virtual datacenter parent namespace"
   exit 1
fi

parent_edge_ip="$(
   "${PRODIGY_DEV_VDC_PARENT_NET[@]}" ip -4 -o addr show | python3 -c '
import sys

for line in sys.stdin:
   fields = line.split()
   if len(fields) < 4 or fields[1] == "lo":
      continue

   address = fields[3].split("/", 1)[0]
   if address == "10.0.0.1":
      continue

   print(address)
   break
'
)"
if [[ -z "${parent_edge_ip}" ]]
then
   echo "FAIL: unable to resolve the virtual datacenter parent edge IPv4"
   exit 1
fi

target_context="${tmpdir}/whitehole-target"
artifact_project_dir="${tmpdir}/whitehole-host-artifact"
discombobulator_file="${artifact_project_dir}/WhiteholeProbe.DiscombobuFile"
container_blob="${tmpdir}/whitehole.container.zst"
mkdir -p "${target_context}" "${artifact_project_dir}"
cat > "${target_context}/target-ip" <<EOF
${parent_edge_ip}
EOF

cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${WHITEHOLE_BIN}") /root/whitehole_probe_container
COPY {target} ./target-ip /whitehole-target-ip
SURVIVE /root/whitehole_probe_container
SURVIVE /whitehole-target-ip
EOF
prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/whitehole_probe_container"]
EOF

if ! prodigy_dev_run_discombobulator_build \
   "${artifact_project_dir}" \
   "${discombobulator_file}" \
   "${container_blob}" \
   "bin=$(dirname "${WHITEHOLE_BIN}")" \
   "target=${target_context}" \
   "ebpf=$(dirname "${PRODIGY_BIN}")"
then
   archive_workspace=1
   echo "FAIL: unable to build whitehole host artifact"
   exit 1
fi

plan_json="${tmpdir}/whitehole.plan.json"
cat > "${plan_json}" <<EOF
{
  "name": "${application_name}",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 128,
    "memoryMB": 256,
    "nLogicalCores": 1,
    "msTilHealthy": 10000,
    "sTilHealthcheck": 15,
    "sTilKillable": 30
  },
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
  "whiteholes": [
    {
      "transport": "${whitehole_transport}",
      "family": "ipv4",
      "source": "hostPublicAddress"
    }
  ],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF

"${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
   env WHITEHOLE_TARGET_IP="${parent_edge_ip}" \
   WHITEHOLE_TARGET_PORT=32101 \
   WHITEHOLE_SPOOF_PORT=32102 \
   WHITEHOLE_TRANSPORT="${whitehole_transport}" \
   WHITEHOLE_RESPONDER_LOG="${responder_log}" \
   python3 - <<'PY' &
import os
import socket
import time

bind_ip = os.environ["WHITEHOLE_TARGET_IP"]
target_port = int(os.environ["WHITEHOLE_TARGET_PORT"])
spoof_port = int(os.environ["WHITEHOLE_SPOOF_PORT"])
transport = os.environ["WHITEHOLE_TRANSPORT"]
log_path = os.environ["WHITEHOLE_RESPONDER_LOG"]

with open(log_path, "w", encoding="utf-8") as log:
   if transport == "tcp":
      listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      listener.bind((bind_ip, target_port))
      listener.listen(2)
      listener.settimeout(30.0)
      log.write(f"ready tcp bind={bind_ip}:{target_port}\n")
      log.flush()
      for _ in range(2):
         connection, addr = listener.accept()
         with connection:
            payload = connection.recv(2048)
            log.write(f"recv addr={addr[0]}:{addr[1]} payload={payload.decode(errors='replace')}\n")
            log.flush()
            connection.sendall(b"whitehole-ok")
      log.write("sent tcp reply count=2\n")
      log.flush()
      raise SystemExit(0)

   legit = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
   spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
   legit.bind((bind_ip, target_port))
   spoof.bind((bind_ip, spoof_port))
   legit.settimeout(30.0)
   log.write(f"ready bind={bind_ip}:{target_port} spoof={bind_ip}:{spoof_port}\n")
   log.flush()
   peers = []
   for _ in range(2):
      payload, addr = legit.recvfrom(2048)
      peers.append(addr)
      log.write(f"recv addr={addr[0]}:{addr[1]} payload={payload.decode(errors='replace')}\n")
      log.flush()
      legit.sendto(b"whitehole-ok", addr)
   time.sleep(0.2)
   for addr in peers:
      spoof.sendto(b"whitehole-spoof", addr)
   log.write("sent legit+spoof count=2\n")
   log.flush()
PY
responder_pid=$!

reserve_log="${tmpdir}/reserve-application.log"
if ! prodigy_dev_reserve_harness_application "${mothership_db_path}" "${MOTHERSHIP_BIN}" "${cluster_name}" "${application_id}" "${reserve_log}"
then
   archive_workspace=1
   echo "FAIL: harness application ID reservation failed"
   sed -n '1,160p' "${reserve_log}" || true
   exit 1
fi

if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" deploy "${cluster_name}" "$(cat "${plan_json}")" "${container_blob}" \
   >"${deploy_log}" 2>&1
then
   archive_workspace=1
   echo "FAIL: whitehole host-source deployment failed"
   sed -n '1,200p' "${deploy_log}" || true
   exit 1
fi

healthy=0
for _ in $(seq 1 120)
do
   if env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" applicationReport "${cluster_name}" "${application_name}" \
      >"${application_log}" 2>&1
   then
      if rg -q '^[[:space:]]*nHealthy:[[:space:]]*2$' "${application_log}"
      then
         healthy=1
         break
      fi
      if rg -q '^[[:space:]]*nCrashes:[[:space:]]*[1-9]' "${application_log}"
      then
         break
      fi
   fi

   sleep 0.5
done

if [[ "${healthy}" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: whitehole host-source deployment never became healthy"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" clusterReport "${cluster_name}" \
      >"${cluster_report_log}" 2>&1 || true
   sed -n '1,240p' "${cluster_report_log}" || true
   sed -n '1,200p' "${application_log}" || true
   sed -n '1,200p' "${deploy_log}" || true
   machine_pid="$(head -n 1 "${workspace_root}/virtual-datacenter.runtime" 2>/dev/null || true)"
   if [[ "${machine_pid}" =~ ^[0-9]+$ ]]
   then
      trace_path="$(find "/proc/${machine_pid}/root/containers" -name whitehole_probe_trace.log -print -quit 2>/dev/null || true)"
      [[ -z "${trace_path}" ]] || sed -n '1,160p' "${trace_path}" || true
   fi
   exit 1
fi

wait "${responder_pid}"
responder_pid=""

if [[ "${whitehole_transport}" == tcp ]]
then
   responder_completion='sent tcp reply count=2'
else
   responder_completion='sent legit\+spoof count=2'
fi

if ! rg -q "${responder_completion}" "${responder_log}" ||
   [[ "$(rg -c '^recv addr=' "${responder_log}")" -ne 2 ]]
then
   archive_workspace=1
   echo "FAIL: responder did not complete the legit+spoof sequence"
   sed -n '1,120p' "${responder_log}" || true
   exit 1
fi

bound_ip="$(python3 - "${responder_log}" <<'PY'
import re
import sys

text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
match = re.search(r"recv addr=([0-9.]+):", text)
if not match:
    raise SystemExit(1)
print(match.group(1))
PY
)"

if [[ -z "${bound_ip}" ]]
then
   archive_workspace=1
   echo "FAIL: unable to parse bound host-source address from responder log"
   sed -n '1,160p' "${responder_log}" || true
   exit 1
fi

python3 - "${bound_ip}" <<'PY'
import ipaddress
import sys

ip = ipaddress.ip_address(sys.argv[1])
if not isinstance(ip, ipaddress.IPv4Address) or not ip.is_private:
    raise SystemExit(1)
PY

echo "PASS: whitehole host-source IPv4 smoke transport=${whitehole_transport} bound=${bound_ip}"
