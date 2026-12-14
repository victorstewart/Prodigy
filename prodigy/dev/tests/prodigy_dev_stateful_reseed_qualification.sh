#!/usr/bin/env bash
# Opt-in Mothership-owned, single-cluster Cold member-reseed qualification.
#
# The selected donor and replacement are members of one deployment in one
# cluster. No cluster pairing, Cousin route, BGP, gateway, Relay, or MASQUE
# carrier participates in this scenario. The harness is an ordinary Mothership
# client: it requests createCluster/removeCluster and never stages machines.
set -Eeuo pipefail

if [[ ${1:-} == --validate-only && $# == 1 ]]; then bash -n "$0"; exit; fi
[[ ${PRODIGY_DEV_STATEFUL_RESEED_QUALIFICATION:-0} == 1 ]] || {
  echo 'SKIP: set PRODIGY_DEV_STATEFUL_RESEED_QUALIFICATION=1 to run the disposable reseed scenario' >&2
  exit 77
}
[[ $# == 3 && -x $1 && -x $2 && -x $3 ]] || {
  echo "usage: $0 PRODIGY MOTHERSHIP RESEED_ENCODER" >&2
  exit 2
}
[[ $EUID -eq 0 ]] || { echo "SKIP: Mothership test clusters require root" >&2; exit 77; }
for command in date jq mktemp python3 readlink rg sha256sum sleep timeout uname; do
  command -v "$command" >/dev/null || { echo "SKIP: missing $command" >&2; exit 77; }
done

ENCODER=$(readlink -f "$3")
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd -P)
source "$SCRIPT_DIR/prodigy_dev_discombobulator_artifact_helpers.sh"
prodigy_dev_reexec_in_private_mount_namespace_once \
  PRODIGY_DEV_STATEFUL_RESEED_MOUNT_NS_READY bash "$0" "$@"
"$SCRIPT_DIR/prodigy_dev_test_cluster.sh" --check-boundary

PRODIGY_BIN=$(readlink -f "$1")
MOTHERSHIP_BIN=$(readlink -f "$2")
[[ "$(dirname "$PRODIGY_BIN")" == "$(dirname "$MOTHERSHIP_BIN")" ]] || {
  echo "FAIL: release binaries are not siblings" >&2
  exit 1
}
case "$(uname -m)" in
  x86_64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  riscv64) ARCH=riscv64 ;;
  *) echo "SKIP: unsupported architecture" >&2; exit 77 ;;
esac
BUNDLE="$(dirname "$PRODIGY_BIN")/prodigy.$ARCH.bundle.tar.zst"
[[ -r "$BUNDLE" ]] || { echo "FAIL: missing sibling bundle" >&2; exit 1; }
EXPECTED_BUNDLE_SHA256=$(sha256sum "$BUNDLE" | cut -d' ' -f1)

ROOT=$(mktemp -d "$REPO_ROOT/.run/prodigy-stateful-reseed.XXXXXX")
DB="$ROOT/mothership.tidesdb"
mkdir -p "$ROOT/receipts"
FIRST="stateful-reseed-$$-$RANDOM"
# Mothership derives and owns the workspace; read it back from createCluster.
FIRST_WORKSPACE=
FIRST_MANIFEST=
FIRST_CREATED=0
FIRST_REMOVED=0
# The Nametag Cold reseed workload names its target cluster SECOND. In this
# single-cluster scenario that is the same cluster as FIRST, so the workload
# exercises only local sibling endpoints.
SECOND=$FIRST
SECOND_MANIFEST=

new_operation() {
  python3 - <<'PY'
import secrets
value = secrets.randbits(128) or 1
print("0x" + value.to_bytes(max(1, (value.bit_length()+7)//8), "big").hex())
PY
}
OPERATION=$(new_operation)

m() {
  local label=$1 seconds=$2 log=$3
  shift 3
  local started ended status
  started=$(date +%s%3N)
  if timeout "${seconds}s" env PRODIGY_MOTHERSHIP_TIDESDB_PATH="$DB" "$MOTHERSHIP_BIN" "$@" >"$log" 2>&1; then
    status=0
  else
    status=$?
  fi
  ended=$(date +%s%3N)
  jq -nc --arg label "$label" --arg operation "$1" --argjson status "$status" \
    --argjson startedMs "$started" --argjson endedMs "$ended" \
    '{label:$label,operation:$operation,status:$status,startedMs:$startedMs,endedMs:$endedMs}' \
    >"$ROOT/receipts/$label-$started.json"
  return "$status"
}

ok() { rg -q "(^|[[:space:]])$2[[:space:]].*success=1([[:space:]]|$)" "$1"; }

copy_cluster_logs() {
  local label=$1 manifest=$2 output="$ROOT/$1-logs"
  [[ -s "$manifest" ]] || return 0
  mkdir -p "$output"
  local workspace provider_evidence
  workspace=$(dirname "$manifest")
  for provider_evidence in virtual-datacenter.log virtual-datacenter.failure machine-exits.log fault-events.log; do
    [[ ! -r "$workspace/$provider_evidence" ]] || cp -p "$workspace/$provider_evidence" "$output/$provider_evidence"
  done
  cp -p "$manifest" "$output/test-cluster-manifest.json" 2>/dev/null || true
  while IFS=$'\t' read -r index role stdout stderr; do
    [[ -r "$stdout" ]] && cp -p "$stdout" "$output/machine${index}.${role}.stdout.log" 2>/dev/null || true
    [[ -r "$stderr" ]] && cp -p "$stderr" "$output/machine${index}.${role}.stderr.log" 2>/dev/null || true
  done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog, .stderrLog] | @tsv' "$manifest" 2>/dev/null)
}

remove_cluster() {
  local name=$1 log=$2
  if m "remove-$name" 180 "$log" removeCluster "$name"; then
    ok "$log" removeCluster
  else
    rg -q "removeCluster success=0 removed=0 identity=$name failure=record not found" "$log"
  fi
}

cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  set +e
  copy_cluster_logs cluster "$FIRST_MANIFEST" || status=1
  if (( FIRST_CREATED && !FIRST_REMOVED )); then
    remove_cluster "$FIRST" "$ROOT/remove-cleanup.log" || status=1
  fi
  [[ ! -e "$FIRST_MANIFEST" ]] || status=1
  jq -nc --argjson exitCode "$status" --arg operationUUID "$OPERATION" \
    '{exitCode:$exitCode,operationUUID:$operationUUID}' >"$ROOT/result.json"
  printf 'STATEFUL_RESEED_EVIDENCE=%s\n' "$ROOT"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

request() {
  local name=$1
  local machine_cores=${2:-4}
  jq -nc --arg name "$name" \
    --argjson machineCores "$machine_cores" \
    '{name:$name,deploymentMode:"test",internalTransportProfile:"aegis-x25519-v1",nBrains:3,autoscaleIntervalSeconds:180,machineSchemas:[{schema:"stateful-reseed-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],test:{machineCount:3,machineLogicalCores:$machineCores,machineMemoryMB:8192,machineStorageMB:8192,brainBootstrapFamily:"ipv4",enableFakeIpv4Boundary:false,interContainerMTU:9000}}'
}

create_cluster() {
  local name=$1 log=$2 request_json
  CREATED_CLUSTER_WORKSPACE=
  CREATED_CLUSTER_MANIFEST=
  request_json=$(request "$name" "${3:-}")
  printf '%s\n' "$request_json" >"$ROOT/$name-request.json"
  m "create-$name" 180 "$log" createCluster "$request_json"
  ok "$log" createCluster
  # Mothership derives and owns the workspace; read it back from its report.
  CREATED_CLUSTER_WORKSPACE=$(prodigy_dev_resolve_managed_test_workspace "$log") || {
    echo "FAIL: createCluster did not report its Mothership-managed test workspace: $log" >&2
    return 1
  }
  CREATED_CLUSTER_MANIFEST="$CREATED_CLUSTER_WORKSPACE/test-cluster-manifest.json"
}

ready() {
  local report=$1
  [[ $(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle .*currentMaster=1([[:space:]]|$)' "$report" || true) = 1 &&
     $(rg -c "approvedBundleSHA256=$EXPECTED_BUNDLE_SHA256 " "$report" || true) = 3 ]]
}

wait_ready() {
  local cluster=$1 label=$2
  local report="$ROOT/$label-cluster-report.log"
  local deadline=$(( $(date +%s%3N) + 120000 ))
  while (( $(date +%s%3N) < deadline )); do
    m "report-$label" 8 "$report" clusterReport "$cluster" && ready "$report" && return 0
    sleep .25
  done
  sed -n '1,220p' "$report" >&2
  return 1
}

printf 'STATEFUL_RESEED_EVIDENCE=%s\n' "$ROOT"

PROBE=${PRODIGY_RESEED_PROBE_BIN:-}
[[ -x $PROBE ]] || { echo 'FAIL: PRODIGY_RESEED_PROBE_BIN must name the Cold archive probe' >&2; exit 2; }
PROBE=$(readlink -f "$PROBE")
[[ -n ${NAMETAG_ROOT:-} ]] || { echo 'FAIL: NAMETAG_ROOT must name the checkout that provides the reseed helpers' >&2; exit 2; }
PACKAGING="$NAMETAG_ROOT/infrastructure/prodigy/dev/tests/discombobulator_container_packaging.sh"
RESEED_WORKLOAD="$NAMETAG_ROOT/infrastructure/prodigy/dev/tests/kv_cold_reseed_workload.sh"
[[ -r $PACKAGING && -r $RESEED_WORKLOAD ]] || { echo 'FAIL: Nametag reseed helpers are unavailable' >&2; exit 2; }
source "$PACKAGING"
source "$RESEED_WORKLOAD"
COLD_BIN=${PRODIGY_RESEED_COLD_BIN:-}
[[ -x $COLD_BIN ]] || { echo 'FAIL: PRODIGY_RESEED_COLD_BIN must name the normal Cold server binary' >&2; exit 2; }
COLD_BIN=$(readlink -f "$COLD_BIN")

make_plan() {
  local output=$1
  python3 - "$ARCH" "$output" <<'PY_PLAN'
import json,sys
arch,out=sys.argv[1],sys.argv[2]
# The plan names its own application; Mothership derives its ID and stateful
# role prefixes and assigns the version. Every stateful application is durable.
roles=dict(allowUpdateInPlace=True,neverShard=True,allMasters=True)
plan={
  'name':'Cold',
  'config':{'type':'ApplicationType::stateful',
            'architecture':arch,'filesystemMB':256,'storageMB':1024,'memoryMB':1024,
            'isolateCPUs':False,'nLogicalCores':1,'msTilHealthy':2000,
            'sTilHealthcheck':3,'sTilKillable':30},
  'apiCredentials':{'requiredCredentialNames':[]},
  'useHostNetworkNamespace':False,'minimumSubscriberCapacity':1024,'isStateful':True,
  'stateful':roles,'moveConstructively':False,'requiresDatacenterUniqueTag':False}
open(out,'w').write(json.dumps(plan)+'\n')
PY_PLAN
}

make_plan "$ROOT/cold-plan.json"
discombobulator_prepare "$ROOT"
cold_libraries=()
while read -r soname arrow path rest; do
  [[ $arrow == '=>' && $path == /* && $soname != */* ]] || continue
  [[ -f $path ]] || exit 1
  cold_libraries+=("$(readlink -f "$path")" "/usr/lib/$soname")
done < <(ldd "$COLD_BIN")
discombobulator_package_binary "$COLD_BIN" /root/cold 4 1 \
  "$ROOT/cold.container.zst" "${cold_libraries[@]}"

FIRST_CREATED=1
# Keep enough schedulable CPU on every machine for the predecessor,
# an overlapping probe, and the replacement admitted before retirement.
create_cluster "$FIRST" "$ROOT/create-cluster.log" 6
FIRST_WORKSPACE=$CREATED_CLUSTER_WORKSPACE FIRST_MANIFEST=$CREATED_CLUSTER_MANIFEST
SECOND_MANIFEST=$FIRST_MANIFEST
wait_ready "$FIRST" single
# This harness owns an empty registry and creates one VDC with BGP disabled.
jq -e '.deploymentMode == "test" and .nBrains == 3 and .test.machineCount == 3 and
       (.bgp.enabled // false) == false' "$ROOT/$FIRST-request.json" >"$ROOT/single-cluster-scope.log"
TARGET_CLUSTER_UUID=$(rg -m1 -o 'clusterUUID=0x[0-9a-f]+' "$ROOT/create-cluster.log" | cut -d= -f2)
[[ $TARGET_CLUSTER_UUID =~ ^0x[0-9a-f]+$ ]] || { echo 'FAIL: create receipt lacks cluster UUID' >&2; exit 1; }

# Cold's only submit in this fresh cluster is its first: Mothership assigns 1.
DONOR_DEPLOYMENT=$(( (4 << 48) | 1 ))
REPLACEMENT_DEPLOYMENT=$DONOR_DEPLOYMENT
m deploy-cold 120 "$ROOT/deploy-cold.log" deploy "$FIRST" \
  "@$ROOT/cold-plan.json" "$ROOT/cold.container.zst"
rg -q 'SpinApplicationResponseCode::okay' "$ROOT/deploy-cold.log"

wait_identity() {
  local label=$1 deadline=$(( $(date +%s%3N) + 120000 ))
  while (( $(date +%s%3N) < deadline )); do
    if m "identity-$label" 15 "$ROOT/identity-$label.log" deploymentIdentity \
        "$FIRST" "$DONOR_DEPLOYMENT" --seed-details &&
       rg -q 'deploymentIdentity success=1' "$ROOT/identity-$label.log" &&
       rg -q 'healthy=3' "$ROOT/identity-$label.log"; then return 0; fi
    sleep .25
  done
  return 1
}
wait_identity stale
m identity-donor 15 "$ROOT/identity-donor.log" deploymentIdentity \
  "$FIRST" "$DONOR_DEPLOYMENT" --seed-details
rg -q 'deploymentIdentity success=1' "$ROOT/identity-donor.log"
m member-placement 15 "$ROOT/member-placement-report.log" clusterReport "$FIRST"

read -r STALE_CONTAINER DONOR_CONTAINER < <(python3 - \
    "$ROOT/identity-stale.log" "$ROOT/member-placement-report.log" <<'PY_MEMBERS'
import pathlib,re,sys
identity=pathlib.Path(sys.argv[1]).read_text()
report=pathlib.Path(sys.argv[2]).read_text()
masters=set()
for block in re.findall(r'(?ms)^\s*Machine:.*?(?=^\s*Machine:|\Z)',report):
    machine=re.search(r'\bidentity uuid=(?:0x)?([0-9a-f]{32})\b',block,re.I)
    if machine and re.search(r'\bcurrentMaster=(?:1|true)\b',block,re.I):
        masters.add(machine.group(1).lower())
members=[]
for line in identity.splitlines():
    if not line.startswith('deploymentIdentityClient '): continue
    fields=dict(part.split('=',1) for part in line.split()[1:] if '=' in part)
    container=fields.get('containerUUID','').removeprefix('0x').lower()
    machine=fields.get('machineUUID','').removeprefix('0x').lower()
    if re.fullmatch(r'[0-9a-f]{32}',container) and re.fullmatch(r'[0-9a-f]{32}',machine):
        members.append((container,machine))
assert len(members)==3 and len({x[0] for x in members})==3, members
stale=next((x for x in members if x[1] not in masters),None)
assert stale, 'no non-master member is available for the stale-storage fault'
donor=next((x for x in members if x[0]!=stale[0]),None)
assert donor, 'no distinct local donor is available'
print('0x'+stale[0], '0x'+donor[0])
PY_MEMBERS
)
[[ $STALE_CONTAINER =~ ^0x[0-9a-f]{32}$ &&
   $DONOR_CONTAINER =~ ^0x[0-9a-f]{32}$ &&
   $STALE_CONTAINER != "$DONOR_CONTAINER" ]] || { echo 'FAIL: invalid local member selection' >&2; exit 1; }
printf 'cluster=%s\ndeployment=%s\nstaleContainer=%s\ndonorContainer=%s\ntransport=local-sibling\n' \
  "$TARGET_CLUSTER_UUID" "$DONOR_DEPLOYMENT" "$STALE_CONTAINER" "$DONOR_CONTAINER" \
  >"$ROOT/local-member-selection.txt"
printf 'coldReseed initialServing=3 cluster=%s deployment=%s stale=%s donor=%s\n' \
  "$TARGET_CLUSTER_UUID" "$DONOR_DEPLOYMENT" "$STALE_CONTAINER" "$DONOR_CONTAINER"

exercise_stale_replica
verify_donor_frontier
python3 - "$ROOT/cold-reseed-storage-restore.log" "$STALE_CONTAINER" <<'PY_RESTART'
import pathlib,re,sys
text=pathlib.Path(sys.argv[1]).read_text()
rows=[dict(re.findall(r'(\w+)=([^\s]+)',line)) for line in text.splitlines()
      if line.startswith('memberRestartVerified=1 ')]
assert len(rows)==1, rows
row=rows[0]
assert int(row['uuid'], 16 if row['uuid'].startswith('0x') else 10) == int(sys.argv[2], 16), (row['uuid'],sys.argv[2])
assert int(row['oldPID'])>0 and int(row['replacementPID'])>0
assert row['oldPID']!=row['replacementPID'], row
PY_RESTART
rg '^memberRestartVerified=1 ' "$ROOT/cold-reseed-storage-restore.log"
cat "$ROOT/donor-frontier.txt"

RETAIN_UNTIL=$(( $(date +%s%3N) + 900000 ))
UNBOUND="$ROOT/reseed-unbound.bin"
BOUND="$ROOT/reseed-bound.bin"
"$ENCODER" "$UNBOUND" "$TARGET_CLUSTER_UUID" "$DONOR_DEPLOYMENT" "$STALE_CONTAINER" \
  "$TARGET_CLUSTER_UUID" "$DONOR_DEPLOYMENT" "$DONOR_CONTAINER" 0 1 \
  "$OPERATION" "$OPERATION" "$RETAIN_UNTIL" "$REPLACEMENT_DEPLOYMENT" 0 '' 0 0 0 1

stage_deadline=$(( SECONDS + 60 ))
stage_timeout_retried=0
attempt=0
while true; do
  attempt=$((attempt+1))
  if m "stage-$attempt" 180 "$ROOT/stage-$attempt.log" \
      stageStatefulReseedReplacement "$UNBOUND" "$BOUND"; then
    cp "$ROOT/stage-$attempt.log" "$ROOT/stage.log"
    break
  else
    stage_status=$?
  fi
  identity_log="$ROOT/identity-post-fault-$attempt.log"
  m "post-fault-identity-$attempt" 15 "$identity_log" deploymentIdentity \
    "$FIRST" "$DONOR_DEPLOYMENT" --seed-details || true
  if (( !stage_timeout_retried )) &&
     { (( stage_status == 124 )) ||
       rg -Fq 'tidesdb_open failed: locked (-12)' "$ROOT/stage-$attempt.log"; } &&
     rg -q '^stageStatefulReseedReplacement quarantineAuthenticated=1 ' "$ROOT/stage-$attempt.log"; then
    stage_timeout_retried=1
    echo 'coldReseed retrying the same stage intent after a controller timeout or lock'
    continue
  fi
  if ! rg -q 'stale target has no authenticated reseed quarantine|verified donor is not a current healthy serving member of the shard' "$ROOT/stage-$attempt.log"; then
    tail -n 1 "$ROOT/stage-$attempt.log" >&2
    exit 1
  fi
  (( SECONDS < stage_deadline )) || {
    echo 'FAIL: donor serving and authenticated stale quarantine were not both observed before the stage deadline' >&2
    tail -n 1 "$ROOT/stage-$attempt.log" >&2
    exit 1
  }
  sleep 2
done
python3 - "$ROOT" "$STALE_CONTAINER" <<'PY_QUARANTINE'
import pathlib,re,sys
root=pathlib.Path(sys.argv[1]); stale=int(sys.argv[2],16)
rows=[line for path in root.glob('stage-[0-9]*.log') for line in path.read_text().splitlines()
      if 'quarantineAuthenticated=1 ' in line]
assert any((m:=re.search(r'staleContainerUUID=((?:0x)?[0-9a-f]+)',line)) and
           int(m.group(1),16)==stale for line in rows), rows
PY_QUARANTINE
rg -q 'stageStatefulReseedReplacement held container=' "$ROOT/stage.log"
REPLACEMENT_CONTAINER=$(sed -n \
  's/.*stageStatefulReseedReplacement held container=\([0-9a-f]\{32\}\).*/0x\1/p' \
  "$ROOT/stage.log" | head -1)
[[ $REPLACEMENT_CONTAINER =~ ^0x[0-9a-f]{32}$ &&
   $REPLACEMENT_CONTAINER != "$STALE_CONTAINER" ]] || { echo 'FAIL: invalid replacement UUID' >&2; exit 1; }

# A regular file in the parent position produces ENOTDIR even as root.
: > "$ROOT/reseed-output-parent"
BAD_BOUND="$ROOT/reseed-output-parent/bound.bin"
if m stage-unwritable-output 30 "$ROOT/stage-unwritable-output.log" \
    stageStatefulReseedReplacement "$UNBOUND" "$BAD_BOUND"; then
  echo 'FAIL: staging reported success without publishing the bound intent' >&2
  exit 1
fi
[[ ! -e $BAD_BOUND ]]
rg -Fq 'stageStatefulReseedReplacement failed:' "$ROOT/stage-unwritable-output.log"
rg -Fq "$BAD_BOUND" "$ROOT/stage-unwritable-output.log"
if rg -q 'stageStatefulReseedReplacement held container=' "$ROOT/stage-unwritable-output.log"; then
  echo 'FAIL: staging logged success after the handoff write failed' >&2
  exit 1
fi
m stage-retry-output 30 "$ROOT/stage-retry-output.log" \
  stageStatefulReseedReplacement "$UNBOUND" "$ROOT/reseed-bound-retry.bin"
cmp "$BOUND" "$ROOT/reseed-bound-retry.bin"

rg '^stageStatefulReseedReplacement (quarantineAuthenticated=1|held container=)' "$ROOT/stage.log"
if m reseed 180 "$ROOT/reseed.log" reseedStatefulStore "$BOUND"; then
  reseed_status=0
else
  reseed_status=$?
fi
# A client timeout can leave a durable cut, replacement receipt, or retirement
# request. Retry the same bound operation once while the original VDC is live.
if (( reseed_status == 124 )) || rg -Fq 'tidesdb_open failed: locked (-12)' "$ROOT/reseed.log"; then
  mv "$ROOT/reseed.log" "$ROOT/reseed-attempt-1.log"
  echo 'coldReseed retrying the same bound reseed after a controller timeout or lock'
  m reseed-retry 120 "$ROOT/reseed.log" reseedStatefulStore "$BOUND" && reseed_status=0 || reseed_status=$?
fi
if (( reseed_status != 0 )); then
  m reseed-failed-identity 15 "$ROOT/identity-reseed-failed.log" deploymentIdentity \
    "$FIRST" "$DONOR_DEPLOYMENT" --seed-details || true
  m reseed-failed-cold-logs 15 "$ROOT/cold-reseed-failed.log" containerLogs "$FIRST" Cold 65536 || true
  tail -n 1 "$ROOT/reseed.log" >&2
  exit 1
fi
rg '^reseedStatefulStore verified replacement is serving ' "$ROOT/reseed.log"
# Mothership has confirmed retirement. Check the live cohort counts here,
# then prove the exact surviving members, endpoints, and receipt below.
cohort_log="$ROOT/identity-replacement-after-reseed.log"
cohort_deadline=$((SECONDS + 90))
until m reseed-cohort 15 "$cohort_log" deploymentIdentity "$FIRST" "$DONOR_DEPLOYMENT" --seed-details &&
      rg -q '^deploymentIdentitySeedDetails .*target=3 deployed=3 healthy=3 .*runtimeMembers=3 ' "$cohort_log"; do
  (( SECONDS < cohort_deadline )) || { echo 'FAIL: Cold did not return to exactly three healthy deployed members' >&2; exit 1; }
  sleep 1
done
python3 - "$ROOT/identity-stale.log" "$cohort_log" "$ROOT/reseed.log" \
    "$STALE_CONTAINER" "$DONOR_CONTAINER" "$REPLACEMENT_CONTAINER" "$TARGET_CLUSTER_UUID" <<'PY_COHORT'
import pathlib,re,sys
before, after, reseed = (pathlib.Path(path).read_text() for path in sys.argv[1:4])
stale, donor, replacement, cluster = (f'{int(value, 16):032x}' for value in sys.argv[4:])

def rows(text, prefix):
    return [dict(re.findall(r'(\w+)=(\S+)', line)) for line in text.splitlines() if line.startswith(prefix)]

initial = rows(before, 'deploymentIdentityClient ')
clients = rows(after, 'deploymentIdentityClient ')
members = rows(after, 'deploymentIdentitySeedMember ')
expected = ({row['containerUUID'] for row in initial} - {stale}) | {replacement}
assert len(initial) == len(clients) == len(members) == len(expected) == 3
assert stale not in expected and donor in expected
assert {row['containerUUID'] for row in clients} == expected, clients
assert {row['containerUUID'] for row in members} == expected, members
assert len({row['ipv6'] for row in clients}) == 3, clients
assert all(row['clientServing'] == '1' for row in members), members

proof, = rows(reseed, 'reseedStatefulStore verified replacement is serving ')
receipt = next(row for row in members if row['containerUUID'] == replacement)
assert proof['target'] == proof['receipt'] == replacement and int(proof['cut'], 16) > 0 and int(proof['generation']) > 0, proof
assert receipt['seededFromClusterUUID'] == cluster and receipt['seededFromContainerUUID'] == donor, receipt
assert receipt['receiptProtocol'] == '5' and receipt['receiptValid'] == '1' and receipt['writable'] == '1', receipt
assert all(receipt[field] == '1' for field in ('receiptSiblingHealthy', 'receiptCutMaterialized', 'receiptHeadsDominateCut')), receipt
for key, field in (('content', 'receiptContentSHA256'), ('heads', 'receiptHeadsSHA256')):
    assert re.fullmatch(r'[0-9a-f]{64}', proof[key]) and proof[key] == receipt[field], (proof, receipt)
PY_COHORT
verify_replacement
printf 'coldReseed qualified cohort=3 replacement=%s donor=%s\n' "$REPLACEMENT_CONTAINER" "$DONOR_CONTAINER"
printf 'reseedIntent=%s\nreplacementContainer=%s\nsourceContainer=%s\ntransport=local-sibling\n' \
  "$BOUND" "$REPLACEMENT_CONTAINER" "$DONOR_CONTAINER" >"$ROOT/reseed-evidence.txt"

remove_cluster "$FIRST" "$ROOT/remove-first.log"
FIRST_REMOVED=1
[[ ! -e $FIRST_MANIFEST ]]
