#!/usr/bin/env bash
set -euo pipefail

# A single-instance stateless deployment with an external wormhole changes
# hands while public clients keep using it. Modes:
#
#   udp    An update while one client sends an echo datagram every 20 ms. The
#          predecessor may leave only after its successor's wormhole routes
#          are applied on every machine, so no datagram may go unanswered,
#          both containers must have answered the one continuing flow, and a
#          new flow reaches the successor.
#   tcp    An update while TCP connections opened before it carry an echo
#          line every 50 ms. Drained connections close after the successor
#          answers and must see no reset and no unanswered line; a laggard
#          held past the predecessor's exit must end (EOF or reset) instead
#          of hanging; new connections reach the successor.
#   tcpkill  The provider kills the only container while one TCP connection
#          from a fixed client port runs. Once the replacement settled, the
#          client resets that connection and reconnects from the same port:
#          it must be answered, reset or refused within 3 s, never left in
#          silence until the dead incarnation's flow row expires.
#   kill   The provider kills the only container while one UDP flow runs.
#          Loss is bounded by the replacement settling (healthy with routes
#          applied, whether restarted in place or replaced) plus 1 s: no
#          datagram of the same flow sent after that may be lost.
#   widereplace  A new version with nBase 2 replaces the only container
#          while 64 UDP flows (one source port each) run, so the flows spread
#          over two successors. No flow may lose a datagram. Submitting a plan
#          always makes a new version: this is a replacement, not an in-place
#          change of the instance count.
#   scale  An in-place change of the instance count, made by the
#          deployment's own horizontal scalers on the probe's request rate
#          (wormhole-probe.requests, answered requests per second). 64 UDP
#          flows at 40/s scale the deployment out to a surge member; at 4/s
#          the surge member is removed again (2 to 1). At scale-out every
#          flow continues from a new source port, so about half are placed
#          on the surge member and the scale-in stops a member that owns
#          live flows. From then on every flow also sends an uncounted ping
#          every 50 ms, so the stop of the surge member is crossed by
#          traffic without moving the scalers. No datagram may be lost.
#          Surge scalers are used because a base member is demoted only
#          after the promotion window (24 h by default).

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
WORMHOLE_PROBE_BIN="${3:-}"
HANDOVER_MODE="${4:-udp}"

case "${HANDOVER_MODE}" in
   udp|tcp|kill|tcpkill|widereplace|scale) ;;
   *)
      echo "usage: $0 prodigy mothership probe [udp|tcp|kill|tcpkill|widereplace|scale]"
      exit 2
      ;;
esac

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
cluster_name="wormhole-handover-${HANDOVER_MODE}-$(date -u +%Y%m%d-%H%M%S)"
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

autoscale_json=""
if [[ "${HANDOVER_MODE}" == "scale" ]]
then
   autoscale_json='"autoscaleIntervalSeconds": 3,'
fi

read -r -d '' CREATE_REQUEST <<EOF || true
{
  "name": "${cluster_name}",
  "deploymentMode": "test",
  ${autoscale_json}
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

plan_layer4="UDP"
plan_killable=30
if [[ "${HANDOVER_MODE}" == "tcpkill" ]]
then
   plan_layer4="TCP"
fi
if [[ "${HANDOVER_MODE}" == "tcp" ]]
then
   plan_layer4="TCP"
   # The laggard is held until the kill deadline ends the predecessor.
   plan_killable=20
fi

# Scale mode: one surge member while every member answers at least 30
# requests per second (percentile 1, so a member still without flows holds
# it back), and none while every member answers at most 8 (percentile 100).
# A 30 s evaluation interval keeps samples from before a change from
# changing it again.
scalers_json=""
if [[ "${HANDOVER_MODE}" == "scale" ]]
then
   read -r -d '' scalers_json <<'EOF' || true
  "horizontalScalers": [
    {
      "name": "wormhole-probe.requests",
      "percentile": 1,
      "lookbackSeconds": 10,
      "minEvaluationIntervalSeconds": 30,
      "threshold": 30.0,
      "direction": "upscale",
      "lifetime": "ApplicationLifetime::surge"
    },
    {
      "name": "wormhole-probe.requests",
      "percentile": 100,
      "lookbackSeconds": 10,
      "minEvaluationIntervalSeconds": 30,
      "threshold": 8.0,
      "direction": "downscale",
      "lifetime": "ApplicationLifetime::surge"
    }
  ],
EOF
fi

write_plan()
{
   local path="$1"
   local n_base="$2"
   cat > "${path}" <<EOF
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
    "sTilKillable": ${plan_killable}
  },
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "stateless": {
    "nBase": ${n_base},
    "maxPerRackRatio": 1.0,
    "maxPerMachineRatio": 1.0,
    "moveableDuringCompaction": true
  },
${scalers_json}
  "wormholes": [
    {
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "${routable4_uuid}",
      "externalPort": 42401,
      "containerPort": 18401,
      "layer4": "${plan_layer4}",
      "isQuic": false
    }
  ],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
}

plan_json="${tmpdir}/wormhole-handover.plan.json"
write_plan "${plan_json}" 1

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

application_report()
{
   env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" applicationReport "${cluster_name}" "${application_name}" \
      >"$1" 2>&1
}

# Health is reported before the Brain sends the wormhole opening; the
# external routes are open once every Switchboard applied them.
report_settled()
{
   local path="$1"
   local count="$2"
   rg -q "^[[:space:]]*nHealthy:[[:space:]]*${count}\$" "${path}" &&
      rg -q "^[[:space:]]*wormholeRoutes expected=${count} applied=${count}\$" "${path}"
}

container_uuids()
{
   rg -o 'containerRuntime: .* uuid=[0-9]+' "$1" | sed 's/.*uuid=//' | sort -u
}

healthy=0
for _ in $(seq 1 120)
do
   if application_report "${application_log}"
   then
      if report_settled "${application_log}" 1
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
   echo "FAIL: wormhole hand-over deployment never became healthy with applied wormhole routes"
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
ready_file="${tmpdir}/successor.ready"
complete_file="${tmpdir}/handover.complete"
summary_json="${tmpdir}/sender-summary.json"
client_py="${tmpdir}/handover_client.py"
fault_log="${tmpdir}/fault.log"

deployment_versions()
{
   rg -o '^[[:space:]]*versionID: [0-9]+' "$1" | awk '{ print $2 }' | sort -u
}

first_version="$(deployment_versions "${application_log}")"
first_uuids="$(container_uuids "${application_log}")"
if [[ "$(printf '%s\n' "${first_version}" | grep -c .)" -ne 1 || "$(printf '%s\n' "${first_uuids}" | grep -c .)" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: expected exactly one deployment version and one container before the change"
   sed -n '1,200p' "${application_log}" || true
   exit 1
fi

cat > "${client_py}" <<'CLIENT_PY'
import json
import os
import select
import socket
import struct
import time

mode = os.environ["MODE"]
address = (os.environ["WORMHOLE_V4"], 42401)
stop_file = os.environ["STOP_FILE"]
summary_path = os.environ["SUMMARY"]


def log(message):
    print(f"{time.time():.6f} {message}", flush=True)


def parse(line):
    parts = line.split(":")
    if len(parts) >= 3 and parts[0] == "wormhole-echo":
        return int(parts[1]), parts[2]
    return None, None


def parse_ping(line):
    parts = line.split(":")
    if len(parts) >= 3 and parts[0] == "wormhole-ping":
        return int(parts[1]), parts[2]
    return None, None


def udp_client():
    # One socket per flow, so every flow has its own source port. Flows send
    # in turn; a reply later than 2 s counts as lost.
    flows = int(os.environ.get("FLOWS", "1"))
    interval = float(os.environ.get("INTERVAL", "0.02"))
    # The scale mode lowers the rate by writing a new interval here.
    rate_file = os.environ.get("RATE_FILE", "")
    rate_checked = 0.0
    # Once this file exists, every flow continues from a new source port, so
    # about half of them are placed on a member that joined. The old sockets
    # stay open for replies already in flight.
    rotate_file = os.environ.get("ROTATE_FILE", "")
    rotated = False
    retired_socks = []
    # After rotation each flow also sends an uncounted ping every
    # PING_INTERVAL seconds (0 disables).
    ping_interval = float(os.environ.get("PING_INTERVAL", "0"))
    ping_slot = 0.0
    next_ping = 0.0
    ping_seq = 0
    ping_sent = {}
    ping_answered = {}
    ping_instances = {}
    socks = []
    for _ in range(flows):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        socks.append(sock)
    sent = {}
    answered = {}
    instances = {}
    flow_instances = [dict() for _ in range(flows)]
    slot = interval / flows
    deadline = time.time() + 900
    next_send = time.time()
    seq = 0
    stopping_at = None
    while time.time() < deadline:
        now = time.time()
        if stopping_at is None and os.path.exists(stop_file):
            stopping_at = now
        if rate_file and now - rate_checked > 0.5:
            rate_checked = now
            try:
                with open(rate_file) as handle:
                    wanted = float(handle.read().strip())
                if wanted > 0 and wanted != interval:
                    log(f"rate interval={wanted}")
                    interval = wanted
                    slot = interval / flows
            except (OSError, ValueError):
                pass
        if stopping_at is not None and now - stopping_at > 2.0:
            break
        if rotate_file and not rotated and os.path.exists(rotate_file):
            rotated = True
            retired_socks.extend(socks)
            socks = []
            for _ in range(flows):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setblocking(False)
                socks.append(sock)
            log("rotated source ports")
            if ping_interval > 0:
                ping_slot = ping_interval / flows
                next_ping = time.time()
        if stopping_at is None and now >= next_send:
            flow = seq % flows
            try:
                socks[flow].sendto(b"wormhole-echo:%d" % seq, address)
            except OSError as error:
                log(f"send_error seq={seq} {error}")
            sent[seq] = (flow, now)
            seq += 1
            next_send += slot
        while ping_slot > 0 and stopping_at is None and time.time() >= next_ping:
            flow = ping_seq % flows
            try:
                socks[flow].sendto(b"wormhole-ping:%d" % ping_seq, address)
            except OSError as error:
                log(f"ping_send_error seq={ping_seq} {error}")
            ping_sent[ping_seq] = (flow, time.time())
            ping_seq += 1
            next_ping += ping_slot
        wake = min(next_send, next_ping) if ping_slot > 0 else next_send
        ready, _, _ = select.select(socks + retired_socks, [], [], max(0.0, min(0.005, wake - time.time())))
        for sock in ready:
            while True:
                try:
                    data = sock.recv(512)
                except BlockingIOError:
                    break
                text = data.decode("ascii", "replace")
                number, instance = parse_ping(text)
                if number is not None:
                    if number in ping_sent and number not in ping_answered:
                        ping_answered[number] = time.time()
                        ping_instances[instance] = ping_instances.get(instance, 0) + 1
                    continue
                number, instance = parse(text)
                if number is None or number not in sent or number in answered:
                    continue
                answered[number] = time.time()
                if instance not in instances:
                    log(f"first_reply seq={number} instance={instance}")
                instances[instance] = instances.get(instance, 0) + 1
                flow = sent[number][0]
                flow_instances[flow][instance] = flow_instances[flow].get(instance, 0) + 1
    lost = sorted(number for number, (_, at) in sent.items() if number not in answered or answered[number] - at > 2.0)
    ping_lost = sorted(number for number, (_, at) in ping_sent.items()
                       if number not in ping_answered or ping_answered[number] - at > 2.0)
    ping_spans = []
    for number in ping_lost:
        if ping_spans and ping_spans[-1][1] == number - 1:
            ping_spans[-1][1] = number
        else:
            ping_spans.append([number, number])
    ping_spans = [[a, b, round(ping_sent[a][1], 6), round(ping_sent[b][1], 6)] for a, b in ping_spans]
    spans = []
    for number in lost:
        if spans and spans[-1][1] == number - 1:
            spans[-1][1] = number
        else:
            spans.append([number, number])
    per_flow = {}
    for number in lost:
        flow, at = sent[number]
        entry = per_flow.setdefault(flow, [0, at, at])
        entry[0] += 1
        entry[2] = at
    summary = {
        "mode": mode,
        "flows": flows,
        "sent": len(sent),
        "answered": len(answered),
        "lost": len(lost),
        "lostSpans": [[a, b, round(sent[a][1], 6), round(sent[b][1], 6)] for a, b in spans],
        "lastLostSentAt": round(max((sent[n][1] for n in lost), default=0.0), 6),
        "instances": instances,
        "flowsWithLoss": len(per_flow),
        "perFlowLoss": [[flow, count, round(first, 6), round(last, 6)] for flow, (count, first, last) in sorted(per_flow.items())],
        "flowsAnsweredByMoreThanOne": sum(1 for counts in flow_instances if len(counts) > 1),
        "rotated": rotated,
        "pingSent": len(ping_sent),
        "pingLost": len(ping_lost),
        "pingInstances": ping_instances,
        "pingLostSpans": ping_spans[:20],
    }
    return summary


class Held:
    def __init__(self, index, laggard):
        self.index = index
        self.laggard = laggard
        self.sock = socket.create_connection(address, timeout=5)
        self.sock.setblocking(False)
        self.buffer = b""
        self.sent = {}
        self.answered = {}
        self.instances = {}
        self.error = None
        self.ended = None
        self.closed = False
        self.sending = True

    def send(self, seq):
        try:
            self.sock.send(b"wormhole-echo:%d\n" % seq)
            self.sent[seq] = time.time()
        except (BrokenPipeError, ConnectionResetError) as error:
            self.end("reset", error)
        except BlockingIOError:
            pass

    def end(self, how, detail=""):
        if self.ended is None:
            self.ended = how
            self.error = how if how != "eof" else None
            log(f"held_end index={self.index} laggard={int(self.laggard)} how={how} {detail}")

    def read(self):
        while True:
            try:
                data = self.sock.recv(4096)
            except BlockingIOError:
                return
            except ConnectionResetError as error:
                self.end("reset", error)
                return
            if data == b"":
                self.end("eof")
                return
            self.buffer += data
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                number, instance = parse(line.decode("ascii", "replace"))
                if number is not None and number in self.sent and number not in self.answered:
                    self.answered[number] = time.time()
                    if not self.instances:
                        log(f"first_reply held={self.index} seq={number} instance={instance}")
                    self.instances[instance] = self.instances.get(instance, 0) + 1


def tcp_client():
    # Connections opened before the update stay open with data flowing. The
    # drained ones close when the successor has answered for 2 s; the
    # laggard is held past the predecessor's exit.
    held_count = int(os.environ.get("HELD", "4"))
    ready_file = os.environ["READY_FILE"]
    complete_file = os.environ["COMPLETE_FILE"]
    held = [Held(index, False) for index in range(held_count)]
    laggard = Held(held_count, True)
    everyone = held + [laggard]
    seq = 0
    next_send = time.time()
    ready_at = None
    laggard_probe_at = None
    laggard_probe = None
    deadline = time.time() + 900
    while time.time() < deadline:
        now = time.time()
        if os.path.exists(stop_file):
            break
        if ready_at is None and os.path.exists(ready_file):
            ready_at = now
            log("successor_ready")
        if ready_at is not None and now - ready_at > 2.0:
            for connection in held:
                connection.sending = False
        if ready_at is not None and now - ready_at > 3.0:
            for connection in held:
                if not connection.closed:
                    connection.closed = True
                    connection.sock.close()
                    log(f"held_closed index={connection.index} sent={len(connection.sent)} answered={len(connection.answered)}")
        if os.path.exists(complete_file) and laggard_probe is None and laggard_probe_at is None:
            laggard_probe_at = now
            if laggard.ended is None:
                seq += 1
                laggard.send(seq)
                laggard_probe = seq
                log(f"laggard_probe seq={seq}")
            else:
                laggard_probe = -1
        if laggard_probe_at is not None and laggard.ended is None and now - laggard_probe_at > 5.0:
            laggard.end("timeout")
        if laggard_probe_at is not None and laggard.ended is not None:
            break
        if now >= next_send:
            for connection in everyone:
                if connection.sending and connection.ended is None and not connection.closed and laggard_probe_at is None:
                    seq += 1
                    connection.send(seq)
            next_send += 0.05
        sockets = [c.sock for c in everyone if not c.closed and c.ended is None]
        ready, _, _ = select.select(sockets, [], [], 0.01)
        for connection in everyone:
            if connection.sock in ready:
                connection.read()
    for connection in everyone:
        if not connection.closed:
            connection.sock.close()

    def describe(connection):
        unanswered = [n for n in connection.sent if n not in connection.answered]
        return {
            "index": connection.index,
            "sent": len(connection.sent),
            "answered": len(connection.answered),
            "unanswered": len(unanswered),
            "instances": connection.instances,
            "ended": connection.ended,
        }

    return {
        "mode": mode,
        "held": [describe(c) for c in held],
        "laggard": describe(laggard),
        "laggardProbe": laggard_probe,
        "laggardProbeAnswered": laggard_probe is not None and laggard_probe in laggard.answered,
    }


def tcp_reuse_client():
    # One connection from a fixed client port, answered steadily until the
    # container is killed. After the replacement settled (COMPLETE_FILE), the
    # client resets it and connects again from the same port.
    port = int(os.environ.get("REUSE_PORT", "47123"))
    complete_file = os.environ["COMPLETE_FILE"]

    def connect():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(3.0)
        sock.connect(address)
        return sock

    sock = connect()
    sock.settimeout(0.5)
    seq = 0
    answered = 0
    first = None
    broken = None
    pending = b""
    deadline = time.time() + 900
    while time.time() < deadline and not os.path.exists(stop_file) and not os.path.exists(complete_file):
        if broken is None:
            seq += 1
            try:
                sock.sendall(b"wormhole-echo:%d\n" % seq)
                data = sock.recv(512)
                if not data:
                    broken = "eof"
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    _, instance = parse(line.decode("ascii", "replace"))
                    if instance is not None:
                        answered += 1
                        if first is None:
                            first = instance
                            log(f"first_reply instance={instance}")
            except socket.timeout:
                pass
            except OSError as error:
                broken = type(error).__name__
                log(f"connection_broken {broken}")
        time.sleep(0.02)

    outcome = {"outcome": "not_run"}
    if os.path.exists(complete_file):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        started = time.time()
        instance = None
        try:
            again = connect()
            again.sendall(b"wormhole-echo:990001\n")
            reply = again.recv(512).decode("ascii", "replace").strip()
            _, instance = parse(reply)
            result = "answered" if instance is not None else ("eof" if not reply else "garbled")
            again.close()
        except socket.timeout:
            result = "timeout"
        except ConnectionRefusedError:
            result = "refused"
        except ConnectionResetError:
            result = "reset"
        except OSError as error:
            result = f"error:{type(error).__name__}:{error.errno}"
        outcome = {"outcome": result, "instance": instance, "seconds": round(time.time() - started, 3)}
        log(f"reuse {outcome}")
    else:
        sock.close()
    return {"mode": mode, "port": port, "sent": seq, "answered": answered, "firstInstance": first,
            "broken": broken, "reuse": outcome}


if mode == "tcp":
    summary = tcp_client()
elif mode == "tcpkill":
    summary = tcp_reuse_client()
else:
    summary = udp_client()
with open(summary_path, "w") as handle:
    json.dump(summary, handle)
print(json.dumps(summary), flush=True)
CLIENT_PY

client_flows=1
client_interval=0.02
rate_file="${tmpdir}/client-rate"
rotate_file="${tmpdir}/client-rotate"
client_ping_interval=0
if [[ "${HANDOVER_MODE}" == "widereplace" ]]
then
   client_flows=64
   client_interval=0.1
fi
if [[ "${HANDOVER_MODE}" == "scale" ]]
then
   # INTERVAL is each flow's period: 64 flows every 1.6 s is 40/s in all,
   # and every 16 s (written to the rate file once scaled out) is 4/s.
   client_flows=64
   client_interval=1.6
   client_ping_interval=0.05
fi

"${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
   env MODE="${HANDOVER_MODE}" WORMHOLE_V4="${routable4_address}" STOP_FILE="${stop_file}" SUMMARY="${summary_json}" \
      FLOWS="${client_flows}" INTERVAL="${client_interval}" RATE_FILE="${rate_file}" ROTATE_FILE="${rotate_file}" \
      PING_INTERVAL="${client_ping_interval}" HELD=4 \
      READY_FILE="${ready_file}" COMPLETE_FILE="${complete_file}" \
   python3 "${client_py}" >"${sender_log}" 2>&1 &
sender_pid=$!

stop_sender()
{
   touch "${stop_file}"
   wait "${sender_pid}" || true
}

# The clients must be answered steadily before the change starts.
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
   stop_sender
   echo "FAIL: the first container never answered the client"
   sed -n '1,80p' "${sender_log}" || true
   exit 1
fi
sleep 1

# A fresh TCP connection answered by a container other than the first shows
# the successor's routes serve new flows; the predecessor is then draining.
tcp_fresh_instance()
{
   "${PRODIGY_DEV_VDC_PARENT_NET[@]}" \
      env WORMHOLE_V4="${routable4_address}" \
      python3 - <<'PY' 2>/dev/null || true
import os
import socket
try:
    sock = socket.create_connection((os.environ["WORMHOLE_V4"], 42401), timeout=1)
    sock.settimeout(1)
    sock.sendall(b"wormhole-echo:990000\n")
    reply = sock.recv(512).decode("ascii", "replace").strip().split(":")
    sock.close()
    print(reply[2] if len(reply) >= 3 else "")
except OSError:
    print("")
PY
}

first_instance="$(rg -o -m1 'instance=[0-9a-fx]+' "${sender_log}" | head -1 | sed 's/instance=//')"
echo "HANDOVER change_start=$(date +%s.%N) mode=${HANDOVER_MODE} firstInstance=${first_instance}"
change_failed=0
case "${HANDOVER_MODE}" in
   udp|tcp)
      env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" deploy "${cluster_name}" "$(cat "${plan_json}")" "${successor_blob}" \
         >"${successor_deploy_log}" 2>&1 || change_failed=1
      ;;
   widereplace)
      wide_plan_json="${tmpdir}/wormhole-handover.wide.plan.json"
      write_plan "${wide_plan_json}" 2
      env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" deploy "${cluster_name}" "$(cat "${wide_plan_json}")" "${successor_blob}" \
         >"${successor_deploy_log}" 2>&1 || change_failed=1
      ;;
   scale)
      # Nothing is submitted: the request rate drives the scalers.
      ;;
   kill|tcpkill)
      first_uuid_hex="$(python3 -c 'import sys; print(hex(int(sys.argv[1])))' "${first_uuids}")"
      echo "HANDOVER kill_at=$(date +%s.%N) container=${first_uuid_hex}"
      timeout 60s env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" faultTestCluster "${cluster_name}" kill 1 "${first_uuid_hex}" KILL \
         >"${fault_log}" 2>&1 || change_failed=1
      ;;
esac
if [[ "${change_failed}" -ne 0 ]]
then
   archive_workspace=1
   stop_sender
   echo "FAIL: the ${HANDOVER_MODE} change was refused"
   sed -n '1,200p' "${successor_deploy_log}" "${fault_log}" 2>/dev/null || true
   exit 1
fi

# Read-only evidence: the flow-owner and target rows and the ingress drop
# counters Prodigy's programs hold once the change settled, again when the
# clients are done, and in scale mode while two members serve.
dump_wormhole_maps()
{
   local tag="$1"
   command -v bpftool >/dev/null 2>&1 || return 0
   local map
   for map in wh_targets wh_pending wh_flows wh_ingress_drop
   do
      timeout 20s bpftool -j map dump name "${map}" >"${tmpdir}/maps-${tag}-${map}.json" 2>&1 || true
   done
}

# The change is complete when the expected containers are healthy with their
# routes applied: for an update, one version that is not the first; for a
# kill, one healthy container after the crash; for a wide replacement, two.
handed_over=0
scaled_out=0
scaled_out_at=0
window_dumped=0
for _ in $(seq 1 1200)
do
   # One dump 17 s into the two-member window, after every flow has sent at
   # the lowered rate at least once.
   if [[ "${HANDOVER_MODE}" == "scale" && "${scaled_out}" -eq 1 && "${window_dumped}" -eq 0 ]] &&
      (( $(date +%s) >= scaled_out_at + 17 ))
   then
      window_dumped=1
      echo "HANDOVER window_dump=$(date +%s.%N)"
      dump_wormhole_maps window
   fi
   if [[ "${HANDOVER_MODE}" == "tcp" && ! -e "${ready_file}" ]]
   then
      fresh="$(tcp_fresh_instance)"
      if [[ -n "${fresh}" && "${fresh}" != "${first_instance}" ]]
      then
         echo "HANDOVER successor_ready=$(date +%s.%N) instance=${fresh}"
         touch "${ready_file}"
      fi
   fi
   if application_report "${handover_log}"
   then
      versions="$(deployment_versions "${handover_log}")"
      uuids="$(container_uuids "${handover_log}")"
      case "${HANDOVER_MODE}" in
         udp|tcp)
            if [[ "$(printf '%s\n' "${versions}" | grep -c .)" -eq 1 && "${versions}" != "${first_version}" ]] &&
               report_settled "${handover_log}" 1
            then
               handed_over=1
            fi
            ;;
         kill|tcpkill)
            # The Neuron may restart the killed container in place (same
            # identity, one crash recorded) or the Brain may replace it.
            if [[ "$(printf '%s\n' "${uuids}" | grep -c .)" -eq 1 ]] &&
               { [[ "${uuids}" != "${first_uuids}" ]] || rg -q '^[[:space:]]*nCrashes:[[:space:]]*[1-9]' "${handover_log}"; } &&
               report_settled "${handover_log}" 1
            then
               handed_over=1
            fi
            ;;
         scale)
            # Out to two members on the same version, then back to one.
            if [[ "${scaled_out}" -eq 0 ]]
            then
               if [[ "${versions}" == "${first_version}" && "$(printf '%s\n' "${uuids}" | grep -c .)" -eq 2 ]] &&
                  report_settled "${handover_log}" 2
               then
                  scaled_out=1
                  scaled_out_at="$(date +%s)"
                  echo "HANDOVER scaled_out=$(date +%s.%N) uuids=$(printf '%s\n' "${uuids}" | tr '\n' ',')"
                  # Place about half the flows on the surge member, so the
                  # scale-in stops a member that owns live flows.
                  touch "${rotate_file}"
                  echo 16 > "${rate_file}"
               fi
            elif [[ "${versions}" == "${first_version}" && "$(printf '%s\n' "${uuids}" | grep -c .)" -eq 1 ]] &&
                 report_settled "${handover_log}" 1
            then
               echo "HANDOVER scaled_in=$(date +%s.%N) uuid=${uuids}"
               handed_over=1
            fi
            ;;
         widereplace)
            if [[ "$(printf '%s\n' "${versions}" | grep -c .)" -eq 1 && "${versions}" != "${first_version}" ]] &&
               [[ "$(printf '%s\n' "${uuids}" | grep -c .)" -eq 2 ]] && report_settled "${handover_log}" 2
            then
               handed_over=1
            fi
            ;;
      esac
      [[ "${handed_over}" -eq 1 ]] && break
   fi
   sleep 0.2
done
settled_at="$(date +%s.%N)"
echo "HANDOVER change_done=${settled_at} handedOver=${handed_over}"
if [[ "${HANDOVER_MODE}" == "scale" ]]
then
   echo "HANDOVER scaled_out=${scaled_out} final: $(rg '^[[:space:]]*(nTarget|nTargetBase|nTargetSurge|nHealthy):' "${handover_log}" | tr -s '[:space:]' ' ')"
fi
if [[ "${HANDOVER_MODE}" == "widereplace" ]]
then
   echo "HANDOVER versions=$(deployment_versions "${handover_log}" | tr '\n' ',')"
fi

dump_wormhole_maps settled

# Keep the clients running against the settled state for a while.
sleep 3
touch "${complete_file}"

if [[ "${HANDOVER_MODE}" == "udp" || "${HANDOVER_MODE}" == "kill" ]]
then
   # A new client flow tells a successor that cannot answer anyone apart from
   # a continuing flow that is still bound to its retired owner.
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
fi

fresh_tcp_ok=1
if [[ "${HANDOVER_MODE}" == "tcp" ]]
then
   # The laggard's probe ends the client; new connections reach the successor.
   for _ in $(seq 1 100)
   do
      kill -0 "${sender_pid}" 2>/dev/null || break
      sleep 0.1
   done
   for attempt in 1 2 3 4 5
   do
      fresh="$(tcp_fresh_instance)"
      echo "HANDOVER fresh_tcp attempt=${attempt} instance=${fresh:-none}"
      if [[ -z "${fresh}" || "${fresh}" == "${first_instance}" ]]
      then
         fresh_tcp_ok=0
      fi
   done
fi
stop_sender
dump_wormhole_maps final

timeout 10s env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
   "${MOTHERSHIP_BIN}" containerLogs "${cluster_name}" "${application_name}" 65536 >"${probe_log}" 2>&1 || true

if [[ "${handed_over}" -ne 1 ]]
then
   archive_workspace=1
   echo "FAIL: the ${HANDOVER_MODE} change never settled with healthy containers and applied routes"
   sed -n '1,200p' "${handover_log}" || true
   exit 1
fi

if [[ ! -s "${summary_json}" ]]
then
   archive_workspace=1
   echo "FAIL: the client wrote no summary"
   sed -n '1,80p' "${sender_log}" || true
   exit 1
fi

verdict="$(python3 - "${summary_json}" "${HANDOVER_MODE}" "${first_instance}" "${settled_at}" "${fresh_tcp_ok}" <<'PY'
import json
import sys
summary = json.load(open(sys.argv[1]))
mode, first, settled, fresh_tcp_ok = sys.argv[2], sys.argv[3], float(sys.argv[4]), sys.argv[5] == "1"
problems = []
if mode == "tcpkill":
    reuse = summary["reuse"]
    if not summary["answered"]:
        problems.append("the connection was never answered before the kill")
    if reuse["outcome"] not in ("answered", "reset", "refused"):
        problems.append(f"the connection reopened from port {summary['port']} ended {reuse['outcome']} instead of an answer or a reset")
    elif reuse["seconds"] > 3.0:
        problems.append(f"the reopened connection took {reuse['seconds']} s to be answered or reset")
    shape = f"answeredBeforeKill={summary['answered']} broken={summary['broken']} reuse={reuse}"
elif mode == "tcp":
    for held in summary["held"]:
        if held["ended"] is not None:
            problems.append(f"drained connection {held['index']} ended {held['ended']}")
        if held["unanswered"] or held["sent"] == 0:
            problems.append(f"drained connection {held['index']} left {held['unanswered']} of {held['sent']} lines unanswered")
        if set(held["instances"]) - {first}:
            problems.append(f"drained connection {held['index']} was answered by {sorted(held['instances'])}")
    laggard = summary["laggard"]
    if laggard["ended"] not in ("eof", "reset"):
        problems.append(f"the laggard held past the predecessor's exit ended {laggard['ended']} instead of EOF or reset")
    if not fresh_tcp_ok:
        problems.append("a new connection after the update did not reach the successor")
    shape = f"held={[(h['sent'], h['answered'], h['ended']) for h in summary['held']]} laggard={laggard['ended']} sent={laggard['sent']} answered={laggard['answered']}"
else:
    if mode == "udp" and len(summary["instances"]) < 2:
        problems.append(f"only {len(summary['instances'])} container answered the continuing flow")
    if summary.get("pingLost"):
        problems.append(f"lost {summary['pingLost']} of {summary['pingSent']} pings, spans {summary['pingLostSpans']}")
    if mode == "scale" and (not summary.get("rotated") or len(summary["instances"]) < 2):
        problems.append(f"the scale-in stopped no member that owned flows (rotated={summary.get('rotated')}, "
                        f"instances={len(summary['instances'])})")
    if mode == "kill":
        # An unplanned kill loses what is sent while no live container owns
        # the flow; the bound is the settling of the replacement (healthy with
        # routes applied) plus 1 s. Nothing sent later may be lost.
        late = [span for span in summary["lostSpans"] if span[3] > settled + 1.0]
        if late:
            problems.append(f"the continuing flow lost datagrams sent after its replacement settled: {late[:4]}")
    elif summary["lost"]:
        problems.append(f"lost {summary['lost']} of {summary['sent']} datagrams across {summary['flowsWithLoss']} of {summary['flows']} flows")
    shape = (f"sent={summary['sent']} answered={summary['answered']} lost={summary['lost']} flowsWithLoss={summary['flowsWithLoss']}/{summary['flows']} "
             f"flowsMoved={summary['flowsAnsweredByMoreThanOne']} instances={len(summary['instances'])}")
    if summary.get("pingSent"):
        shape += f" pingSent={summary['pingSent']} pingLost={summary['pingLost']} pingInstances={len(summary['pingInstances'])}"
print(("FAIL " + "; ".join(problems) + " | " + shape) if problems else ("PASS " + shape))
PY
)"
echo "HANDOVER verdict ${verdict}"
if [[ "${verdict}" != PASS* ]]
then
   archive_workspace=1
   echo "FAIL: wormhole ${HANDOVER_MODE} hand-over: ${verdict#FAIL }"
   cat "${summary_json}"
   echo
   sed -n '1,60p' "${sender_log}" || true
   exit 1
fi

echo "PASS: wormhole ${HANDOVER_MODE} hand-over smoke ${verdict#PASS } address=${routable4_address}:42401"
