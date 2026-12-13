#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
WORMHOLE_PROBE_BIN="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_WORMHOLE_MATRIX_SMOKE_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${WORMHOLE_PROBE_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_wormhole_matrix_probe_container"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for isolated wormhole matrix smoke"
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
   echo "SKIP: wormhole matrix smoke requires fake boundary BPF attach; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM"
   exit 77
fi

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
WORMHOLE_PROBE_BIN="$(readlink -f "${WORMHOLE_PROBE_BIN}" 2>/dev/null || printf '%s' "${WORMHOLE_PROBE_BIN}")"
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
# Mothership derives and owns the test workspace; read it back after createCluster.
workspace_root=""
manifest_path=""
cluster_name="wormhole-matrix-$(date -u +%Y%m%d-%H%M%S)"
mothership_db_path="${tmpdir}/mothership-wormhole-matrix.tidesdb"
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
create_log="${tmpdir}/create_cluster.log"
register4_log="${tmpdir}/register_v4.log"
register6_log="${tmpdir}/register_v6.log"
deploy_log="${tmpdir}/deploy.log"
application_log="${tmpdir}/application_report.log"
cluster_report_log="${tmpdir}/cluster_report.log"
sender_log="${tmpdir}/sender.log"
remove_log="${tmpdir}/remove_cluster.log"

cluster_created=0
archive_workspace=0

cleanup()
{
   set +e

   if [[ "${archive_workspace}" -eq 1 && -d "${workspace_root}" ]]
   then
      rm -rf "${tmpdir}/workspace-archive" >/dev/null 2>&1 || true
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
    "machineCount": 1,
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

# Public-side clients run in the virtual datacenter's parent namespace.
if ! prodigy_dev_vdc_parent_netns "${workspace_root}"
then
   echo "FAIL: unable to enter the virtual datacenter parent namespace"
   exit 1
fi

register_address()
{
   local family="$1"
   local log_path="$2"
   local prefix="198.18.0.1/32"
   if [[ "${family}" == "ipv6" ]]
   then
      prefix="2602:fac0:0:12ab:34cd::1/128"
   fi
   local request
   request="$(printf '{"name":"wormhole-%s","kind":"BGP","prefix":"%s","usage":"wormholes","ingressScope":"singleMachine"}' "${family}" "${prefix}")"

   if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" registerRoutableSubnet "${cluster_name}" "${request}" \
      >"${log_path}" 2>&1
   then
      echo "FAIL: registerRoutableSubnet ${family} failed"
      sed -n '1,160p' "${log_path}" || true
      exit 1
   fi
}

parse_registered_address()
{
   local log_path="$1"
   python3 - "${log_path}" <<'PY'
import re, sys
text = open(sys.argv[1], "r", encoding="utf-8").read()
uuid = re.search(r"\buuid=([0-9a-fA-Fx]+)", text)
prefix = re.search(r"\bprefix=([^\s]+)", text)
if not uuid or not prefix:
    raise SystemExit(1)
print(uuid.group(1), prefix.group(1).split("/", 1)[0])
PY
}

register_address ipv4 "${register4_log}"
register_address ipv6 "${register6_log}"

read -r routable4_uuid routable4_address <<EOF
$(parse_registered_address "${register4_log}")
EOF
read -r routable6_uuid routable6_address <<EOF
$(parse_registered_address "${register6_log}")
EOF

if [[ -z "${routable4_uuid}" || -z "${routable4_address}" || -z "${routable6_uuid}" || -z "${routable6_address}" ]]
then
   echo "FAIL: unable to parse registered routable prefixes"
   sed -n '1,120p' "${register4_log}" || true
   sed -n '1,120p' "${register6_log}" || true
   exit 1
fi

artifact_project_dir="${tmpdir}/wormhole-matrix-artifact"
discombobulator_file="${artifact_project_dir}/WormholeMatrixProbe.DiscombobuFile"
container_blob="${tmpdir}/wormhole-matrix.container.zst"
mkdir -p "${artifact_project_dir}"
cat > "${discombobulator_file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${WORMHOLE_PROBE_BIN}") /root/wormhole_matrix_probe_container
SURVIVE /root/wormhole_matrix_probe_container
EOF
prodigy_dev_write_common_prodigy_assets "${discombobulator_file}"
cat >> "${discombobulator_file}" <<'EOF'
EXECUTE ["/root/wormhole_matrix_probe_container"]
EOF

if ! prodigy_dev_run_discombobulator_build \
   "${artifact_project_dir}" \
   "${discombobulator_file}" \
   "${container_blob}" \
   "bin=$(dirname "${WORMHOLE_PROBE_BIN}")" \
   "ebpf=$(dirname "${PRODIGY_BIN}")"
then
   archive_workspace=1
   echo "FAIL: unable to build wormhole matrix artifact"
   exit 1
fi

plan_json="${tmpdir}/wormhole-matrix.plan.json"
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
      "routablePrefixUUID": "${routable4_uuid}",
      "externalPort": 42401,
      "containerPort": 18401,
      "layer4": "UDP",
      "isQuic": false
    },
    {
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "${routable4_uuid}",
      "externalPort": 42402,
      "containerPort": 18402,
      "layer4": "TCP",
      "isQuic": false
    },
    {
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "${routable6_uuid}",
      "externalPort": 42403,
      "containerPort": 18403,
      "layer4": "UDP",
      "isQuic": false
    },
    {
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "${routable6_uuid}",
      "externalPort": 42404,
      "containerPort": 18404,
      "layer4": "TCP",
      "isQuic": false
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
   echo "FAIL: wormhole matrix deployment failed"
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
   echo "FAIL: wormhole matrix deployment never became healthy"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" clusterReport "${cluster_name}" \
      >"${cluster_report_log}" 2>&1 || true
   sed -n '1,240p' "${cluster_report_log}" || true
   sed -n '1,200p' "${application_log}" || true
   exit 1
fi

probe_log=""
probe_trace_log="${tmpdir}/wormhole_matrix_probe_trace.log"
for _ in $(seq 1 120)
do
   for stdout_log in $(python3 - "${manifest_path}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
for node in manifest["nodes"]:
    print(node["stdoutLog"])
PY
)
   do
      if [[ -f "${stdout_log}" ]] && rg -q 'probe\.listen ' "${stdout_log}"
      then
         probe_log="${stdout_log}"
         break
      fi

      container_pid="$(
         rg -o "spinContainer start ok deploymentID=[0-9]+ appID=${application_id} .* pid=[0-9]+" "${stdout_log}" 2>/dev/null \
            | tail -n 1 \
            | sed -E 's/.* pid=([0-9]+).*/\1/'
      )"
      if [[ -n "${container_pid}" ]] && kill -0 "${container_pid}" >/dev/null 2>&1
      then
         container_trace_path="/proc/${container_pid}/root/wormhole_matrix_probe_trace.log"
         if [[ -r "${container_trace_path}" ]] && rg -q 'probe\.listen ' "${container_trace_path}"
         then
            probe_log="${container_trace_path}"
            break
         fi

         cat "${container_trace_path}" >"${probe_trace_log}" 2>/dev/null || true
      fi
   done

   if [[ -n "${probe_log}" ]]
   then
      break
   fi
   sleep 0.5
done

if [[ -z "${probe_log}" ]]
then
   archive_workspace=1
   echo "FAIL: unable to locate wormhole matrix probe log"
   exit 1
fi

if ! "${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
   env WORMHOLE_V4="${routable4_address}" WORMHOLE_V6="${routable6_address}" \
   python3 - <<'PY' >"${sender_log}" 2>&1
import os
import socket

payload = b"wormhole-open"
cases = [
    ("ipv4-udp", socket.AF_INET, socket.SOCK_DGRAM, os.environ["WORMHOLE_V4"], 42401),
    ("ipv4-tcp", socket.AF_INET, socket.SOCK_STREAM, os.environ["WORMHOLE_V4"], 42402),
    ("ipv6-udp", socket.AF_INET6, socket.SOCK_DGRAM, os.environ["WORMHOLE_V6"], 42403),
    ("ipv6-tcp", socket.AF_INET6, socket.SOCK_STREAM, os.environ["WORMHOLE_V6"], 42404),
]

for label, family, sock_type, address, port in cases:
    expected = f"wormhole-ok:{label}".encode("ascii")
    sock = socket.socket(family, sock_type)
    sock.settimeout(8.0)
    target = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
    try:
        if sock_type == socket.SOCK_DGRAM:
            sock.sendto(payload, target)
            reply, source = sock.recvfrom(512)
        else:
            sock.connect(target)
            sock.sendall(payload)
            reply = sock.recv(512)
            source = target
    finally:
        sock.close()

    print(f"{label} reply={reply.decode(errors='replace')} source={source}")
    if reply != expected:
        raise SystemExit(f"{label} unexpected reply: {reply!r}")
PY
then
   archive_workspace=1
   echo "FAIL: wormhole matrix sender command failed"
   sed -n '1,160p' "${sender_log}" || true
   exit 1
fi

for label in ipv4-udp ipv4-tcp ipv6-udp ipv6-tcp
do
   if ! rg -q "${label} reply=wormhole-ok:${label}" "${sender_log}"
   then
      archive_workspace=1
      echo "FAIL: missing sender success for ${label}"
      sed -n '1,160p' "${sender_log}" || true
      exit 1
   fi
done

for _ in $(seq 1 60)
do
   if rg -q 'probe.all_ok' "${probe_log}"
   then
      break
   fi
   sleep 0.2
done

if ! rg -q 'probe.all_ok' "${probe_log}"
then
   archive_workspace=1
   echo "FAIL: wormhole matrix container never reported all_ok"
   sed -n '1,200p' "${probe_log}" || true
   sed -n '1,160p' "${sender_log}" || true
   exit 1
fi

echo "PASS: wormhole matrix smoke ipv4=${routable4_address} ipv6=${routable6_address}"
