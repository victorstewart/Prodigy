#!/usr/bin/env bash
set -euo pipefail

# A single-instance stateless deployment with an external UDP wormhole is
# updated while a public client sends an echo datagram every 20 ms. The
# predecessor may leave only after its successor's wormhole routes are
# applied on every machine, so no datagram may go unanswered during the
# hand-over, and both containers must have answered.

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
WORMHOLE_PROBE_BIN="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_WORMHOLE_HANDOVER_SMOKE_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${WORMHOLE_PROBE_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_wormhole_matrix_probe_container"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for isolated wormhole hand-over smoke"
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
   echo "SKIP: wormhole hand-over smoke requires fake boundary BPF attach; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM"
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
cluster_name="wormhole-handover-$(date -u +%Y%m%d-%H%M%S)"
mothership_db_path="${tmpdir}/mothership-wormhole-handover.tidesdb"
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
create_log="${tmpdir}/create_cluster.log"
register4_log="${tmpdir}/register_v4.log"
register6_log="${tmpdir}/register_v6.log"
deploy_log="${tmpdir}/deploy.log"
application_log="${tmpdir}/application_report.log"
cluster_report_log="${tmpdir}/cluster_report.log"
sender_log="${tmpdir}/sender.log"
fresh_log="${tmpdir}/fresh-flow.log"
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
      archive_workspace=1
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
container_blob="${tmpdir}/wormhole-handover.v1.container.zst"
successor_blob="${tmpdir}/wormhole-handover.v2.container.zst"

build_probe_artifact()
{
   local generation="$1"
   local blob="$2"
   local project_dir="${artifact_project_dir}-${generation}"
   local file="${project_dir}/WormholeMatrixProbe.DiscombobuFile"
   mkdir -p "${project_dir}"
   cat > "${file}" <<EOF
FROM scratch for ${target_arch}
COPY {bin} ./$(basename "${WORMHOLE_PROBE_BIN}") /root/wormhole_matrix_probe_container
SURVIVE /root/wormhole_matrix_probe_container
ENV WORMHOLE_HANDOVER_GENERATION=${generation}
EOF
   prodigy_dev_write_common_prodigy_assets "${file}"
   cat >> "${file}" <<'EOF'
EXECUTE ["/root/wormhole_matrix_probe_container"]
EOF
   prodigy_dev_run_discombobulator_build \
      "${project_dir}" \
      "${file}" \
      "${blob}" \
      "bin=$(dirname "${WORMHOLE_PROBE_BIN}")" \
      "ebpf=$(dirname "${PRODIGY_BIN}")"
}

if ! build_probe_artifact 1 "${container_blob}" || ! build_probe_artifact 2 "${successor_blob}"
then
   archive_workspace=1
   echo "FAIL: unable to build wormhole hand-over artifacts"
   exit 1
fi

plan_json="${tmpdir}/wormhole-handover.plan.json"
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
   echo "FAIL: wormhole hand-over deployment failed"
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
      # Health is reported before the Brain sends the wormhole opening; the
      # external routes are open once every Switchboard applied them.
      if rg -q '^[[:space:]]*nHealthy:[[:space:]]*1$' "${application_log}" &&
         rg -q '^[[:space:]]*wormholeRoutes expected=1 applied=1$' "${application_log}"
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
   echo "FAIL: wormhole matrix deployment never became healthy with applied wormhole routes"
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" clusterReport "${cluster_name}" \
      >"${cluster_report_log}" 2>&1 || true
   sed -n '1,240p' "${cluster_report_log}" || true
   sed -n '1,200p' "${application_log}" || true
   exit 1
fi

# The probe mirrors its trace to stdout, which Mothership returns through
# containerLogs; the harness never reads a container's filesystem.
probe_log="${tmpdir}/wormhole_handover_probe_logs.txt"
successor_deploy_log="${tmpdir}/deploy-successor.log"
handover_log="${tmpdir}/handover_report.log"
stop_file="${tmpdir}/sender.stop"
summary_json="${tmpdir}/sender-summary.json"

deployment_versions()
{
   rg -o '^[[:space:]]*versionID: [0-9]+' "$1" | awk '{ print $2 }' | sort -u
}

first_version="$(deployment_versions "${application_log}")"
if [[ "$(printf '%s\n' "${first_version}" | grep -c .)" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: expected exactly one deployment version before the update"
   sed -n '1,200p' "${application_log}" || true
   exit 1
fi

# Continuous public client: one socket, one echo datagram every 20 ms. Every
# datagram is retried by nobody; a reply arriving later than 2 s counts as lost.
"${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
   env WORMHOLE_V4="${routable4_address}" STOP_FILE="${stop_file}" SUMMARY="${summary_json}" \
   python3 - <<'PY' >"${sender_log}" 2>&1 &
import json
import os
import select
import socket
import time

address = (os.environ["WORMHOLE_V4"], 42401)
stop_file = os.environ["STOP_FILE"]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setblocking(False)
sent = {}
answered = {}
instances = {}
interval = 0.02
deadline = time.time() + 600
next_send = time.time()
seq = 0
stopping_at = None
while time.time() < deadline:
    now = time.time()
    if stopping_at is None and os.path.exists(stop_file):
        stopping_at = now
    if stopping_at is not None and now - stopping_at > 2.0:
        break
    if stopping_at is None and now >= next_send:
        payload = b"wormhole-echo:%d" % seq
        try:
            sock.sendto(payload, address)
        except OSError as error:
            print(f"{now:.6f} send_error seq={seq} {error}", flush=True)
        sent[seq] = now
        seq += 1
        next_send += interval
    ready, _, _ = select.select([sock], [], [], max(0.0, min(0.005, next_send - time.time())))
    while ready:
        try:
            data, _ = sock.recvfrom(512)
        except BlockingIOError:
            break
        parts = data.decode("ascii", "replace").split(":")
        if len(parts) >= 3 and parts[0] == "wormhole-echo":
            number = int(parts[1])
            instance = parts[2]
            if number in sent and number not in answered:
                answered[number] = time.time()
                if instance not in instances:
                    print(f"{answered[number]:.6f} first_reply seq={number} instance={instance}", flush=True)
                instances[instance] = instances.get(instance, 0) + 1
lost = sorted(number for number, at in sent.items() if number not in answered or answered[number] - at > 2.0)
spans = []
for number in lost:
    if spans and spans[-1][1] == number - 1:
        spans[-1][1] = number
    else:
        spans.append([number, number])
summary = {
    "sent": len(sent),
    "answered": len(answered),
    "lost": len(lost),
    "lostSpans": [[a, b, round(sent[a], 6), round(sent[b], 6)] for a, b in spans],
    "instances": instances,
}
with open(os.environ["SUMMARY"], "w") as handle:
    json.dump(summary, handle)
print(json.dumps(summary), flush=True)
PY
sender_pid=$!

# The client must be answered steadily before the update starts.
steady=0
for _ in $(seq 1 100)
do
   if rg -q 'first_reply' "${sender_log}" 2>/dev/null
   then
      steady=1
      break
   fi
   sleep 0.1
done
if [[ "${steady}" -ne 1 ]]
then
   archive_workspace=1
   touch "${stop_file}"
   wait "${sender_pid}" || true
   echo "FAIL: the first container never answered the echo client"
   sed -n '1,80p' "${sender_log}" || true
   exit 1
fi
sleep 1

echo "HANDOVER update_start=$(date +%s.%N)"
if ! env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" deploy "${cluster_name}" "$(cat "${plan_json}")" "${successor_blob}" \
   >"${successor_deploy_log}" 2>&1
then
   archive_workspace=1
   touch "${stop_file}"
   wait "${sender_pid}" || true
   echo "FAIL: wormhole hand-over successor deployment failed"
   sed -n '1,200p' "${successor_deploy_log}" || true
   exit 1
fi

# The hand-over is complete when one version remains, it is not the first,
# and its single container is healthy with its wormhole routes applied.
handed_over=0
for _ in $(seq 1 600)
do
   if env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" applicationReport "${cluster_name}" "${application_name}" \
      >"${handover_log}" 2>&1
   then
      versions="$(deployment_versions "${handover_log}")"
      if [[ "$(printf '%s\n' "${versions}" | grep -c .)" -eq 1 && "${versions}" != "${first_version}" ]] &&
         rg -q '^[[:space:]]*nHealthy:[[:space:]]*1$' "${handover_log}" &&
         rg -q '^[[:space:]]*wormholeRoutes expected=1 applied=1$' "${handover_log}"
      then
         handed_over=1
         break
      fi
   fi
   sleep 0.2
done
echo "HANDOVER update_done=$(date +%s.%N) handedOver=${handed_over}"

# Keep probing the successor alone for a while.
sleep 3

# A new client flow tells a successor that cannot answer anyone apart from a
# continuing flow that is still bound to its retired owner.
"${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
   env WORMHOLE_V4="${routable4_address}" \
   python3 - <<'PY' >"${fresh_log}" 2>&1 || true
import os
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.5)
answers = []
for attempt in range(5):
    sock.sendto(b"wormhole-echo:%d" % (900000 + attempt), (os.environ["WORMHOLE_V4"], 42401))
    try:
        answers.append(sock.recvfrom(512)[0].decode("ascii", "replace"))
    except socket.timeout:
        pass
print(f"fresh_flow answered={len(answers)}/5 replies={answers[:2]}")
PY
echo "HANDOVER $(cat "${fresh_log}")"
touch "${stop_file}"
wait "${sender_pid}" || true

timeout 10s env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" containerLogs "${cluster_name}" "${application_name}" 65536 >"${probe_log}" 2>&1 || true

if [[ "${handed_over}" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: the update never completed with a single healthy successor and applied routes"
   sed -n '1,200p' "${handover_log}" || true
   exit 1
fi

if [[ ! -s "${summary_json}" ]]
then
   archive_workspace=1
   echo "FAIL: the echo client wrote no summary"
   sed -n '1,80p' "${sender_log}" || true
   exit 1
fi

read -r sent answered lost instances <<EOF
$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(s["sent"], s["answered"], s["lost"], len(s["instances"]))' "${summary_json}")
EOF

if [[ "${instances}" -lt 2 ]]
then
   archive_workspace=1
   echo "FAIL: only ${instances} container answered; the update did not hand over while the client ran"
   cat "${summary_json}"
   exit 1
fi

if [[ "${lost}" -ne 0 ]]
then
   archive_workspace=1
   echo "FAIL: wormhole hand-over lost ${lost} of ${sent} echo datagrams"
   cat "${summary_json}"
   echo
   sed -n '1,40p' "${sender_log}" || true
   exit 1
fi

echo "PASS: wormhole hand-over smoke sent=${sent} answered=${answered} lost=0 instances=${instances} address=${routable4_address}:42401"
