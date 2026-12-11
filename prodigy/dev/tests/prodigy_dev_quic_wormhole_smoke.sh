#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
QUIC_PROBE_BIN="${3:-}"
routable_upload="${4:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_QUIC_WORMHOLE_SMOKE_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${QUIC_PROBE_BIN}" ||
      ( -n "${routable_upload}" && "${routable_upload}" != "--routable-upload" ) || $# -gt 4 ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_quic_wormhole_probe_container [--routable-upload]"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for isolated QUIC wormhole smoke"
   exit 77
fi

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
   echo "SKIP: QUIC wormhole smoke requires fake IPv4 boundary BPF attach; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM"
   exit 77
fi

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
QUIC_PROBE_BIN="$(readlink -f "${QUIC_PROBE_BIN}" 2>/dev/null || printf '%s' "${QUIC_PROBE_BIN}")"
target_arch="$(prodigy_dev_detect_target_arch)"
machine_count=1
if [[ -n "${routable_upload}" ]]
then
   "${SCRIPT_DIR}/prodigy_dev_test_cluster.sh" --check-boundary
   machine_count=3
fi

tmpdir="$(mktemp -d)"
# Mothership derives and owns the test workspace; read it back after createCluster.
workspace_root=""
manifest_path=""
cluster_name="quic-wormhole-$(date -u +%Y%m%d-%H%M%S)"
mothership_db_path="${tmpdir}/mothership-quic.tidesdb"
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
create_log="${tmpdir}/create_cluster.log"
register_log="${tmpdir}/register.log"
deploy_log="${tmpdir}/deploy.log"
application_log="${tmpdir}/application_report.log"
cluster_report_log="${tmpdir}/cluster_report.log"
sender_log="${tmpdir}/sender.log"
remove_log="${tmpdir}/remove_cluster.log"

cluster_created=0
archive_workspace=0

cleanup()
{
   local status=$?
   trap - EXIT
   set +e

   if [[ -z "${routable_upload}" && "${archive_workspace}" -eq 1 && -d "${workspace_root}" ]]
   then
      rm -rf "${tmpdir}/workspace-archive" >/dev/null 2>&1 || true
      cp -a "${workspace_root}" "${tmpdir}/workspace-archive" >/dev/null 2>&1 || true
   fi

   if [[ "${cluster_created}" -eq 1 ]]
   then
      if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" removeCluster "${cluster_name}" >"${remove_log}" 2>&1 ||
         ! rg -q '^removeCluster success=1 ' "${remove_log}" || [[ -e "${manifest_path}" ]]
      then
         echo "FAIL: managed QUIC cluster removal did not complete" >&2
         status=1
      fi
      if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" stop >"${tmpdir}/mothership-stop.log" 2>&1 ||
         ! rg -q '^stop success=1 ' "${tmpdir}/mothership-stop.log"
      then
         echo "FAIL: managed QUIC Mothership daemon did not stop" >&2
         status=1
      fi
   fi

   if [[ "${keep_tmp}" -eq 1 ]]
   then
      echo "KEEP_TMP: ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
   exit "${status}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM


application_id="$(prodigy_dev_harness_application_id)"
application_name="$(prodigy_dev_harness_application_name "${application_id}")"
external_quic_port=443
container_quic_port=18443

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
    "machineCount": ${machine_count},
    "brainBootstrapFamily": "ipv4",
    "enableFakeIpv4Boundary": true
  }
}
EOF

if [[ -n "${routable_upload}" ]]
then
   # Removal by owned name also covers interrupted createCluster.
   cluster_created=1
fi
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

read -r parent_pid <<EOF
$(python3 - "${manifest_path}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
print(manifest["parentPid"])
PY
)
EOF

if [[ -z "${parent_pid}" || "${parent_pid}" == "0" ]]
then
   echo "FAIL: unable to parse persistent harness parent pid"
   exit 1
fi

register_request='{"name":"quic-test-ipv4","kind":"BGP","prefix":"198.18.0.1/32","usage":"wormholes","ingressScope":"singleMachine"}'
if [[ -n "${routable_upload}" ]]
then
   expected_bundle="$(sha256sum "$(dirname "${PRODIGY_BIN}")/prodigy.${target_arch}.bundle.tar.zst" | cut -d ' ' -f 1)"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" clusterReport "${cluster_name}" >"${cluster_report_log}"
   python3 - "${manifest_path}" "${cluster_report_log}" "${expected_bundle}" >"${tmpdir}/machine-identities.tsv" <<'PY'
import json
import pathlib
import re
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
nodes = {node["ipv4"]: int(node["index"]) for node in manifest["nodes"]}
identities = {}
for block in re.split(r"(?m)(?=^[ \t]*Machine:)", pathlib.Path(sys.argv[2]).read_text()):
    match = re.search(r"\bidentity uuid=(\S+) .*sshAddress=(\S+)", block)
    if match and match[2] in nodes and f"approvedBundleSHA256={sys.argv[3]} " in block:
        uuid = int(match[1], 16)
        identities[nodes[match[2]]] = f"0x{uuid.to_bytes(max(1, (uuid.bit_length() + 7) // 8), 'big').hex()}"
if len(identities) != 3 or len(set(identities.values())) != 3:
    raise SystemExit("could not witness three distinct approved machines")
for index, uuid in sorted(identities.items()):
    print(index, uuid, sep="\t")
PY
   read -r _ initial_owner <"${tmpdir}/machine-identities.tsv"
   register_request="$(printf '{"name":"quic-test-ipv6","kind":"BGP","prefix":"2602:fac0:0:12ab:34cd::3/128","usage":"wormholes","ingressScope":"singleMachine","machineUUID":"%s"}' "${initial_owner}")"
fi
if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" registerRoutableSubnet "${cluster_name}" "${register_request}" \
   >"${register_log}" 2>&1
then
   echo "FAIL: registerRoutableSubnet failed"
   sed -n '1,160p' "${register_log}" || true
   exit 1
fi

read -r routable_uuid routable_address <<EOF
$(python3 - "${register_log}" <<'PY'
import re, sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
uuid = re.search(r"\buuid=([0-9a-fA-Fx]+)", text)
prefix = re.search(r"\bprefix=([^\s]+)", text)
if not uuid or not prefix:
    raise SystemExit(1)
print(uuid.group(1), prefix.group(1).split("/", 1)[0])
PY
)
EOF

if [[ -z "${routable_uuid}" || -z "${routable_address}" ]]
then
   echo "FAIL: unable to parse registered QUIC routable prefix"
   sed -n '1,120p' "${register_log}" || true
   exit 1
fi

artifact_project_dir="${tmpdir}/quic-artifact"
discombobulator_file="${artifact_project_dir}/QuicWormholeProbe.DiscombobuFile"
container_blob="${tmpdir}/quic.container.zst"
mkdir -p "${artifact_project_dir}"
cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${QUIC_PROBE_BIN}") /root/quic_wormhole_probe_container
SURVIVE /root/quic_wormhole_probe_container
EOF
prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/quic_wormhole_probe_container"]
EOF

if ! prodigy_dev_run_discombobulator_build \
   "${artifact_project_dir}" \
   "${discombobulator_file}" \
   "${container_blob}" \
   "bin=$(dirname "${QUIC_PROBE_BIN}")" \
   "ebpf=$(dirname "${PRODIGY_BIN}")"
then
   archive_workspace=1
   echo "FAIL: unable to build QUIC wormhole artifact"
   exit 1
fi

plan_json="${tmpdir}/quic.plan.json"
cat > "${plan_json}" <<EOF
{
  "name": "${application_name}",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "nLogicalCores": 1,
    "msTilHealthy": 5000,
    "sTilHealthcheck": 5,
    "sTilKillable": 30
  },
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "stateless": {
    "nBase": 1,
    "maxPerRackRatio": 1.0,
    "maxPerMachineRatio": 1.0,
    "moveableDuringCompaction": true
  },
  "wormholes": [
    {
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "${routable_uuid}",
      "externalPort": ${external_quic_port},
      "containerPort": ${container_quic_port},
      "layer4": "UDP",
      "isQuic": true,
      "quicCidKeyRotationHours": 24
    }
  ],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF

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
   echo "FAIL: QUIC wormhole deployment failed"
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
      if rg -q '^[[:space:]]*nHealthy:[[:space:]]*1$' "${application_log}"
      then
         healthy=1
         break
      fi
   fi

   sleep 0.5
done

if [[ "${healthy}" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: QUIC wormhole deployment never became healthy"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" clusterReport "${cluster_name}" \
      >"${cluster_report_log}" 2>&1 || true
   sed -n '1,240p' "${cluster_report_log}" || true
   sed -n '1,200p' "${application_log}" || true
   exit 1
fi

probe_log="${tmpdir}/probe-container-logs.txt"
read_probe_logs()
{
   timeout 10s env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" containerLogs "${cluster_name}" "${application_name}" 65536 >"${probe_log}" 2>&1
}
for _ in $(seq 1 30)
do
   if read_probe_logs && rg -q 'probe\.cid ' "${probe_log}"
   then
      break
   fi
   sleep 0.2
done
if ! rg -q 'probe\.cid ' "${probe_log}"
then
   archive_workspace=1
   echo "FAIL: Mothership did not capture the ready QUIC probe's CID"
   exit 1
fi
if [[ -n "${routable_upload}" ]]
then
   probe_machine="$(python3 - "${tmpdir}/machine-identities.tsv" "${probe_log}" <<'PY'
import pathlib
import re
import sys

machines = {int(uuid, 16): index for index, uuid in (
    line.split() for line in pathlib.Path(sys.argv[1]).read_text().splitlines()
)}
entries = re.findall(
    r"(?m)^container=\S+ machine=(\S+) state=running capturedAtMs=\d+ truncated=0$",
    pathlib.Path(sys.argv[2]).read_text(),
)
if len(entries) != 1 or int(entries[0], 16) not in machines:
    raise SystemExit("could not witness the single running QUIC container on an approved machine")
print(machines[int(entries[0], 16)])
PY
   )"
fi

cid_hex="$(python3 - "${probe_log}" <<'PY'
import re
import sys
text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
match = re.search(r"probe\.cid ([0-9a-f]+)", text)
if not match:
    raise SystemExit(1)
print(match.group(1))
PY
)"

if [[ -z "${cid_hex}" ]]
then
   archive_workspace=1
   echo "FAIL: unable to parse QUIC CID from probe log"
   sed -n '1,160p' "${probe_log}" || true
   exit 1
fi

if [[ -n "${routable_upload}" ]]
then
   read -r owner_machine owner_uuid sender_machine < <(python3 - "${tmpdir}/machine-identities.tsv" "${probe_machine}" <<'PY'
import pathlib
import sys

identities = dict(tuple(row.split()) for row in pathlib.Path(sys.argv[1]).read_text().splitlines())
server = sys.argv[2]
if server not in identities:
    raise SystemExit("the QUIC probe is not on one of the three approved machines")
owner, sender = sorted(set(identities) - {server})
print(owner, identities[owner], sender)
PY
   )
   [[ "${owner_machine}" != "${sender_machine}" && "${owner_machine}" != "${probe_machine}" &&
      "${sender_machine}" != "${probe_machine}" ]]
   rebind_request="$(python3 - "${register_request}" "${routable_uuid}" "${owner_uuid}" <<'PY'
import json, sys
request = json.loads(sys.argv[1])
request.update(uuid=sys.argv[2], machineUUID=sys.argv[3])
print(json.dumps(request))
PY
   )"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" registerRoutableSubnet "${cluster_name}" "${rebind_request}" \
      >"${tmpdir}/routable-owner.log"
   rg -q "^registerRoutableSubnet success=1 .*machineUUID=${owner_uuid}( |$)" "${tmpdir}/routable-owner.log"

   provider_pid="$(<"${workspace_root}/virtual-datacenter.pid")"
   runtime_identity="$(<"${workspace_root}/virtual-datacenter.identity")"
   [[ "${provider_pid}" =~ ^[1-9][0-9]*$ && "${runtime_identity}" =~ ^[0-9]+$ ]]
   observe_machine()
   {
      local index=$1
      shift
      nsenter -t "${provider_pid}" -m -- ip netns exec "pvd-m${index}-${runtime_identity}" "$@"
   }

   sender_netns="$(observe_machine "${sender_machine}" readlink /proc/self/ns/net)"
   owner_netns="$(observe_machine "${owner_machine}" readlink /proc/self/ns/net)"
   server_netns="$(observe_machine "${probe_machine}" readlink /proc/self/ns/net)"
   [[ "${sender_netns}" != "${owner_netns}" && "${sender_netns}" != "${server_netns}" &&
      "${owner_netns}" != "${server_netns}" && "${sender_netns}" != "$(readlink /proc/self/ns/net)" ]]
   printf 'ROUTABLE_UPLOAD source=%s(%s) owner=%s(%s) server=%s(%s)\n' \
      "${sender_machine}" "${sender_netns}" "${owner_machine}" "${owner_netns}" "${probe_machine}" "${server_netns}" \
      | tee "${tmpdir}/upload-topology.log"
   observe_machine "${sender_machine}" ip -j -6 route get "${routable_address}" >"${tmpdir}/upload-route.json"
   for index in "${sender_machine}" "${owner_machine}" "${probe_machine}"
   do
      observe_machine "${index}" ip -j -s link show dev bond0 >"${tmpdir}/upload-bond0-${index}-before.json"
   done
   observe_machine "${sender_machine}" timeout 150s python3 - \
      "${routable_address}" "${external_quic_port}" "${cid_hex}" <<'PY' | tee "${sender_log}"
import hashlib
import socket
import struct
import sys
import time

address, port, encoded_cid = sys.argv[1:]
cid = bytes.fromhex(encoded_cid)
if len(cid) != 16:
    raise SystemExit("invalid CID length")

# IPv6 (40), UDP (8) and the 52-byte wormhole envelope leave 1400
# UDP payload bytes on even the 1500-byte public underlay.
datagram_bytes = 1400
datagrams_per_upload = 112
upload_count = 20
header = b"\x40" + cid
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sender:
    sender.settimeout(2.0)
    sender.connect((address, int(port)))
    start = time.monotonic()
    for upload in range(upload_count):
        for ordinal in range(datagrams_per_upload):
            sequence = struct.pack("!II", upload, ordinal)
            packet = header + sequence + hashlib.shake_256(sequence).digest(datagram_bytes - len(header) - len(sequence))
            if sender.send(packet) != len(packet) or sender.recv(2048) != packet:
                raise SystemExit(f"payload mismatch at upload {upload + 1}, datagram {ordinal + 1}")
        print(f"upload={upload + 1} verified_bytes={datagrams_per_upload * datagram_bytes}", flush=True)
    print(f"verified_uploads={upload_count} bytes_per_upload={datagrams_per_upload * datagram_bytes} elapsed_s={time.monotonic() - start:.3f}")
PY
   rg -q '^verified_uploads=20 bytes_per_upload=156800 ' "${sender_log}"
   for index in "${sender_machine}" "${owner_machine}" "${probe_machine}"
   do
      observe_machine "${index}" ip -j -s link show dev bond0 >"${tmpdir}/upload-bond0-${index}-after.json"
   done
   python3 - "${tmpdir}" "${sender_machine}" "${owner_machine}" "${probe_machine}" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
for index in sys.argv[2:]:
    before, after = (
        json.loads((root / f"upload-bond0-{index}-{phase}.json").read_text())[0]
        for phase in ("before", "after")
    )
    if before["mtu"] < 1500 or after["mtu"] != before["mtu"]:
        raise SystemExit(f"machine {index} lacks the 1500-byte encapsulated packet budget")
    if before["stats64"]["tx"]["dropped"] != after["stats64"]["tx"]["dropped"]:
        raise SystemExit(f"machine {index} reported a transmit drop during the upload")
    print(f"machine={index} mtu={after['mtu']} new_tx_drops=0")
PY
   read_probe_logs
   rg -q 'probe.success' "${probe_log}"
   echo "PASS: 20 byte-exact UDP uploads through the off-owner IPv6 wormhole"
   exit 0
fi

if ! nsenter -t "${parent_pid}" -n \
   env QUIC_WORMHOLE_TARGET="${routable_address}" \
   QUIC_WORMHOLE_PORT="${external_quic_port}" \
   QUIC_WORMHOLE_CID="${cid_hex}" \
   python3 - <<'PY' >"${sender_log}" 2>&1
import os
import socket

target = (os.environ["QUIC_WORMHOLE_TARGET"], int(os.environ["QUIC_WORMHOLE_PORT"]))
cid = bytes.fromhex(os.environ["QUIC_WORMHOLE_CID"])
if len(cid) != 16:
    raise SystemExit("invalid cid length")

packet = bytearray()
packet.append(0x80)
packet += (1).to_bytes(4, "little")
packet.append(len(cid))
packet += cid
packet += b"\x00"

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5.0)
sock.sendto(packet, target)
reply, addr = sock.recvfrom(256)
print(f"reply={reply.decode(errors='replace')} from={addr[0]}:{addr[1]}")
PY
then
   archive_workspace=1
   echo "FAIL: QUIC wormhole sender command failed"
   sed -n '1,120p' "${sender_log}" || true
   exit 1
fi

if ! rg -q 'reply=wormhole-ok' "${sender_log}"
then
   archive_workspace=1
   echo "FAIL: QUIC wormhole sender did not receive reply"
   sed -n '1,120p' "${sender_log}" || true
   exit 1
fi

for _ in $(seq 1 60)
do
   if read_probe_logs && rg -q 'probe.success' "${probe_log}"
   then
      break
   fi
   sleep 0.2
done

if ! rg -q 'probe.success' "${probe_log}"
then
   archive_workspace=1
   echo "FAIL: QUIC wormhole container never reported success"
   sed -n '1,200p' "${probe_log}" || true
   exit 1
fi

echo "PASS: QUIC wormhole smoke address=${routable_address}:${external_quic_port} container_port=${container_quic_port} cid=${cid_hex}"
