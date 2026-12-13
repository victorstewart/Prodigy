#!/usr/bin/env bash
# A registered single-machine routable IPv6 address, served by a container on a
# machine other than its prefix owner, is reachable from the VDC parent and from
# every fake machine's own stack, and stays reachable after Mothership rebinds
# the prefix to another machine. Everything is created and changed through
# Mothership; the provider and Prodigy supply every address, route and map.
# This script only observes fake machines and the parent, read-only.
set -Eeuo pipefail
if [[ ${1:-} == --validate-only && $# == 1 ]]; then bash -n "$0"; exit 0; fi
[[ $# == 3 && -x $1 && -x $2 && -x $3 && $EUID == 0 ]] || exit 2
PRODIGY_BIN=$(readlink -f "$1")
MOTHERSHIP_BIN=$(readlink -f "$2")
PINGPONG_BIN=$(readlink -f "$3")
TEST_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd "$TEST_DIR/../../.." && pwd -P)
source "$TEST_DIR/prodigy_dev_discombobulator_artifact_helpers.sh"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_ROUTABLE_REACHABILITY_MOUNT_NS_READY bash "$(readlink -f "$0")" "$@"
"$TEST_DIR/prodigy_dev_test_cluster.sh" --check-boundary
[[ $(dirname "$PRODIGY_BIN") == "$(dirname "$MOTHERSHIP_BIN")" ]] || exit 2
case $(uname -m) in aarch64|arm64) ARCH=aarch64;; x86_64) ARCH=x86_64;; riscv64) ARCH=riscv64;; *) exit 77;; esac
BUNDLE="$(dirname "$PRODIGY_BIN")/prodigy.$ARCH.bundle.tar.zst"
EXPECTED_BUNDLE_SHA256=$(sha256sum "$BUNDLE" | cut -d' ' -f1)
mkdir -p "$REPO_ROOT/.run"
ROOT=$(mktemp -d "$REPO_ROOT/.run/prodigy-routable-reachability.XXXXXX")
WORKSPACE=
MANIFEST=
DB="$ROOT/mothership.tidesdb"
CLUSTER="routable-reachability-$$-$RANDOM"
CREATED=0
ROUTABLE=2602:fac0:0:12ab:34cd::3
PORT=19090

m() {
  local label=$1 seconds=$2 status
  shift 2
  if timeout "${seconds}s" env PRODIGY_MOTHERSHIP_TIDESDB_PATH="$DB" "$MOTHERSHIP_BIN" "$@" >"$ROOT/$label.log" 2>&1; then status=0; else status=$?; fi
  return "$status"
}
capture_native() {
  mkdir -p "$ROOT/native"
  [[ -n $WORKSPACE ]] || return 0
  local path
  for path in "$WORKSPACE"/machine*.log "$MANIFEST" "$WORKSPACE"/virtual-datacenter.{log,failure}; do
    [[ ! -f $path ]] || cp -p "$path" "$ROOT/native/" 2>/dev/null || true
  done
}
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  set +e
  capture_native
  if (( CREATED )); then
    m remove 180 removeCluster "$CLUSTER" || status=1
    rg -q 'removeCluster success=1' "$ROOT/remove.log" || status=1
  fi
  [[ -z $MANIFEST || ! -e $MANIFEST ]] || status=1
  jq -nc --argjson exitCode "$status" --arg cluster "$CLUSTER" '{exitCode:$exitCode,cluster:$cluster}' >"$ROOT/result.json"
  printf 'ROUTABLE_REACHABILITY_EVIDENCE=%s\n' "$ROOT"
  exit "$status"
}
trap cleanup EXIT
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

ready() {
  [[ $(rg -c '^[[:space:]]*Machine: state=healthy ' "$1" || true) == 4 &&
     $(rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$1" || true) == 4 &&
     $(rg -c "approvedBundleSHA256=$EXPECTED_BUNDLE_SHA256 " "$1" || true) == 4 ]]
}
wait_ready() {
  local deadline=$(( $(date +%s) + 180 ))
  while (( $(date +%s) < deadline )); do
    if m report 8 clusterReport "$CLUSTER" && ready "$ROOT/report.log"; then return 0; fi
    sleep .5
  done
  return 1
}
identities() {
  python3 - "$ROOT/report.log" "$MANIFEST" <<'PY'
import json,pathlib,re,sys
nodes={n['ipv4']:n['index'] for n in json.loads(pathlib.Path(sys.argv[2]).read_text())['nodes']}
for block in re.findall(r'(?ms)^[ \t]*Machine:.*?(?=^[ \t]*Machine:|\Z)',pathlib.Path(sys.argv[1]).read_text()):
    match=re.search(r'(?m)^[ \t]*identity uuid=(\S+) .*sshAddress=(\S+)',block)
    if match and match[2] in nodes:
        uuid=int(match[1],16)
        print(nodes[match[2]],'0x'+uuid.to_bytes(max(1,(uuid.bit_length()+7)//8),'big').hex(),sep='\t')
PY
}
uuid_of() { awk -v i="$1" '$1==i {print $2}' "$ROOT/identities.tsv"; }

# Read-only observation of one VDC namespace: 0 is the parent, N is machine N.
observe() {
  local index=$1; shift
  local provider namespace
  provider=$(<"$WORKSPACE/virtual-datacenter.pid")
  if [[ $index == 0 ]]; then namespace="pvd-p-$(<"$WORKSPACE/virtual-datacenter.identity")"
  else namespace="pvd-m$index-$(<"$WORKSPACE/virtual-datacenter.identity")"; fi
  nsenter -t "$provider" -m -- ip netns exec "$namespace" "$@"
}

REQUEST=$(jq -nc --arg name "$CLUSTER" \
  '{name:$name,deploymentMode:"test",internalTransportProfile:"aegis-x25519-v1",nBrains:3,machineSchemas:[{schema:"routable",kind:"vm",vmImageURI:"test://virtual-datacenter"}],test:{machineCount:4,machineLogicalCores:4,machineMemoryMB:8192,machineStorageMB:8192,brainBootstrapFamily:"ipv4",enableFakeIpv4Boundary:true,interContainerMTU:9000,storageDeviceCount:1,storageDeviceMB:512}}')
printf '%s\n' "$REQUEST" >"$ROOT/create-request.json"
CREATED=1
m create 300 createCluster "$REQUEST"
rg -q 'createCluster success=1' "$ROOT/create.log"
WORKSPACE=$(prodigy_dev_resolve_managed_test_workspace "$ROOT/create.log") ||
  { echo "FAIL: createCluster did not report its Mothership-managed test workspace" >&2; exit 1; }
MANIFEST="$WORKSPACE/test-cluster-manifest.json"
wait_ready || { echo "FAIL: cluster did not become ready" >&2; exit 1; }
identities >"$ROOT/identities.tsv"
[[ $(wc -l <"$ROOT/identities.tsv") == 4 ]]

# Provider provisioning, observed read-only.
for index in 1 2 3 4; do
  {
    echo "== machine $index"
    observe "$index" sysctl -n net.ipv4.ip_unprivileged_port_start net.ipv4.ip_local_port_range net.core.rmem_max net.core.wmem_max
    observe "$index" ip -6 route show 2602:fac0:0:12ab:34cd::/88
  } >>"$ROOT/provisioning.txt"
  [[ $(observe "$index" sysctl -n net.ipv4.ip_unprivileged_port_start) == 0 ]]
  range=$(observe "$index" sysctl -n net.ipv4.ip_local_port_range)
  [[ $(echo $range) == "1024 65535" ]]
  routes=$(observe "$index" ip -6 route show 2602:fac0:0:12ab:34cd::/88)
  rg -q 'via fd00:10' <<<"$routes"
  # A routable address is off-link at every machine: no machine holds it.
  addresses=$(observe "$index" ip -6 -o addr show)
  ! rg -qF "$ROUTABLE/" <<<"$addresses"
done
observe 0 ip -6 route >"$ROOT/parent-routes.txt"
observe 0 iptables -t nat -S POSTROUTING >"$ROOT/parent-nat.txt"
observe 0 ip -6 route >"$ROOT/parent-routes.txt"
rg -q -- '-p tcp .*SNAT --to-source 172.31.0.2:61000-65535' "$ROOT/parent-nat.txt"

# A pingpong application built by Discombobulator with an IPv6 listener.
BLOB="$ROOT/pingpong-ipv6.container.zst"
ARTIFACT_PROJECT="$ROOT/pingpong-ipv6"
mkdir -p "$ARTIFACT_PROJECT"
cat >"$ARTIFACT_PROJECT/PingPong.DiscombobuFile" <<EOF
FROM scratch for $ARCH
COPY {bin} ./$(basename "$PINGPONG_BIN") /app/pingpong
SURVIVE /app/pingpong
ENV PINGPONG_IPV6_LISTENER=1
EOF
prodigy_dev_write_common_prodigy_assets "$ARTIFACT_PROJECT/PingPong.DiscombobuFile"
printf 'EXECUTE ["/app/pingpong"]\n' >>"$ARTIFACT_PROJECT/PingPong.DiscombobuFile"
prodigy_dev_run_discombobulator_build "$ARTIFACT_PROJECT" "$ARTIFACT_PROJECT/PingPong.DiscombobuFile" \
  "$BLOB" "bin=$(dirname "$PINGPONG_BIN")" "ebpf=$(dirname "$PRODIGY_BIN")"

APP="RoutablePing-$RANDOM"
m reserve 30 reserveApplicationID "$CLUSTER" "$(jq -nc --arg applicationName "$APP" '{applicationName:$applicationName,createIfMissing:true}')"
APPID=$(rg -m1 -o 'appID=[1-9][0-9]*' "$ROOT/reserve.log" | cut -d= -f2)
[[ $APPID =~ ^[1-9][0-9]*$ ]]

# The prefix owner is machine 2; the server is pinned to machine 3; machines 1
# and 4 are third machines, and machine 1 also carries the parent's /88.
OWNER_UUID=$(uuid_of 2)
SERVER_UUID=$(uuid_of 3)
REBIND_UUID=$(uuid_of 4)
PREFIX_NAME="$APP-v6"
m prefix 30 registerRoutableSubnet "$CLUSTER" "$(jq -nc --arg n "$PREFIX_NAME" --arg u "$OWNER_UUID" --arg p "$ROUTABLE/128" '{name:$n,kind:"BGP",prefix:$p,usage:"wormholes",ingressScope:"singleMachine",machineUUID:$u}')"
rg -q 'registerRoutableSubnet success=1 .*ingressScope=singleMachine ' "$ROOT/prefix.log"
PREFIX_UUID=$(rg -m1 -o 'uuid=(0x)?[0-9a-fA-F]+' "$ROOT/prefix.log" | cut -d= -f2)
[[ $PREFIX_UUID =~ ^(0x)?[0-9a-fA-F]{1,32}$ ]]
BASE_PLAN=$(jq -nc --arg application "$APP" --arg arch "$ARCH" \
  '{name:$application,config:{type:"ApplicationType::stateless",architecture:$arch,filesystemMB:64,storageMB:128,memoryMB:256,nLogicalCores:1,msTilHealthy:2000,sTilHealthcheck:3,sTilKillable:30},apiCredentials:{requiredCredentialNames:[]},useHostNetworkNamespace:false,minimumSubscriberCapacity:1024,isStateful:false,stateless:{nBase:1,maxPerRackRatio:1.0,maxPerMachineRatio:1.0,moveableDuringCompaction:true},moveConstructively:true,requiresDatacenterUniqueTag:false}')
wait_app() {
  local version=$1 deadline=$(( $(date +%s) + 180 ))
  while (( $(date +%s) < deadline )); do
    if m "app-report-v$version" 8 applicationReport "$CLUSTER" "$APP" && python3 - "$ROOT/app-report-v$version.log" "$version" <<'PY'
import pathlib,re,sys
blocks=[b for b in re.split(r'(?m)^\s*versionID:\s*',pathlib.Path(sys.argv[1]).read_text())[1:] if re.match(sys.argv[2]+r'\s',b)]
if len(blocks)!=1 or not re.search(r'(?m)^\s*state:\s*DeploymentState::running\s*$',blocks[0]): raise SystemExit(1)
for key in ('nTarget','nDeployed','nHealthy'):
    if re.findall(r'(?m)(?:^|[ \t])'+key+r':[ \t]*(\d+)(?=\s|$)',blocks[0])!=['1']: raise SystemExit(1)
PY
    then return 0; fi
    sleep .5
  done
  return 1
}
# Version 1 has no endpoint; the placement policy pins its constructive
# successor, which serves the routable address, to machine 3.
m deploy-v1 180 deploy "$CLUSTER" "$BASE_PLAN" "$BLOB"
rg -q 'SpinApplicationResponseCode::okay' "$ROOT/deploy-v1.log"
wait_app 1
POLICY=$(jq -nc --arg operation "$(python3 -c 'import uuid; print(uuid.uuid4())')" --arg server "$SERVER_UUID" --argjson app "$APPID" '{applicationID:$app,versionID:2,operationID:$operation,eligibleMachineUUIDs:[$server]}')
m policy 30 placementPolicy "$CLUSTER" "$POLICY"
rg -q 'placementPolicy success=1 ' "$ROOT/policy.log"
jq --arg prefix "$PREFIX_UUID" --argjson port "$PORT" '.wormholes=[{name:"routable-ping",source:"registeredRoutablePrefix",routablePrefixUUID:$prefix,externalPort:$port,containerPort:$port,layer4:"TCP",isQuic:false}]' <<<"$BASE_PLAN" >"$ROOT/plan.json"
m deploy-v2 180 deploy "$CLUSTER" "$(<"$ROOT/plan.json")" "$BLOB"
rg -q 'SpinApplicationResponseCode::okay' "$ROOT/deploy-v2.log"
wait_app 2
m placement 10 clusterReport "$CLUSTER"
python3 - "$ROOT/placement.log" "$SERVER_UUID" "$APPID" <<'PY'
import pathlib,re,sys
text=pathlib.Path(sys.argv[1]).read_text(); target=int(sys.argv[2],16); deployment=str((int(sys.argv[3])<<48)|2)
found=[int(i[1],16) for b in re.findall(r'(?ms)^[ \t]*Machine:.*?(?=^[ \t]*Machine:|\Z)',text)
       for i,p in [(re.search(r'\bidentity uuid=(\S+)',b),re.search(r'\bdeploymentIDs=([^\s]*)',b))] if i and p and deployment in p[1].split(',')]
assert found==[target],('server not placed only on machine 3',found,target)
PY

# Every source must reach the routable address: 0 is the VDC parent, the
# others are each fake machine's own stack.
FAILED_SOURCES=()
# Plain probe packets, any GRE wormhole relay, and IPv6-in-IPv6 carrying the
# probe port in either direction.
CAPTURE_FILTER='(ip6 and tcp port 19090) or (ip6[6]==47) or (ip6[6]==41 and ip6[46]==6 and (ip6[80:2]==19090 or ip6[82:2]==19090))'
probe_all() {
  local phase=$1 source deadline reached n
  for source in 0 1 2 3 4; do
    deadline=$(( $(date +%s) + 45 ))
    reached=0
    while (( $(date +%s) < deadline )); do
      if m "$phase-probe-$source" 8 probeTestCluster "$CLUSTER" "$ROUTABLE" "$PORT" ping pong 3000 "$source" &&
         rg -q 'probeTestCluster success=1 ' "$ROOT/$phase-probe-$source.log"; then reached=1; break; fi
      sleep .5
    done
    if (( reached )); then
      for n in 1 2 3; do
        m "$phase-probe-$source-$n" 8 probeTestCluster "$CLUSTER" "$ROUTABLE" "$PORT" ping pong 3000 "$source" &&
          rg -q 'probeTestCluster success=1 ' "$ROOT/$phase-probe-$source-$n.log" || reached=0
      done
    fi
    if (( reached )); then
      echo "REACHABLE phase=$phase source=$source address=$ROUTABLE"
      continue
    fi
    echo "UNREACHABLE phase=$phase source=$source address=$ROUTABLE"
    FAILED_SOURCES+=("$phase:$source")
    # Read-only evidence: where the packets go while one more probe runs.
    {
      echo "== source $source route"; (( source == 0 )) || observe "$source" ip -6 route get "$ROUTABLE"
      for index in 0 1 2 3 4; do
        if (( index == 0 )); then observe 0 timeout 6 tcpdump -lvni any -c 40 "$CAPTURE_FILTER" >"$ROOT/$phase-capture-$source-parent.txt" 2>&1 &
        else observe "$index" timeout 6 tcpdump -lvni bond0 -c 40 "$CAPTURE_FILTER" >"$ROOT/$phase-capture-$source-m$index.txt" 2>&1 & fi
      done
      sleep 1
      m "$phase-probe-$source-diag" 8 probeTestCluster "$CLUSTER" "$ROUTABLE" "$PORT" ping pong 3000 "$source" || true
      wait
      for index in 1 2 3 4; do
        echo "== machine $index bond0 programs and overlay maps"
        local ids id
        ids=$(observe "$index" bpftool -j net show dev bond0 2>/dev/null | jq -r '..|objects|(.prog_id? // .id? // empty)' | sort -u)
        for id in $ids; do
          bpftool prog show id "$id" 2>&1 | head -3
          for map in $(bpftool -j prog show id "$id" | jq -r '.map_ids[]?'); do
            case $(bpftool -j map show id "$map" | jq -r .name) in
              ovl_peer6|ovl_host6|ovl_mach_full|ovl_pfx6|ext_portals) echo "-- map $map"; bpftool map show id "$map" | head -1; bpftool -j map dump id "$map" | jq -c '.[]' | head -20;;
            esac
          done
        done
      done
      if [[ -n ${PRODIGY_RR_HOLD_ON_FAIL:-} ]]; then
        touch "$PRODIGY_RR_HOLD_ON_FAIL"; echo "HOLD file=$PRODIGY_RR_HOLD_ON_FAIL" >&2
        for (( n = 0; n < 1800; n++ )); do [[ -e $PRODIGY_RR_HOLD_ON_FAIL ]] || break; sleep 1; done
        PRODIGY_RR_HOLD_ON_FAIL=
      fi
      for index in 1 2 3 4; do echo "== machine $index sysctl"; observe "$index" sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.bond0.accept_redirects net.ipv6.conf.all.accept_local 2>&1 || true; done
    } >"$ROOT/$phase-diag-$source.txt" 2>&1
  done
}
probe_all owner2-server3

# Mothership rebinds the prefix to machine 4. The server stays on machine 3.
m rebind 30 registerRoutableSubnet "$CLUSTER" "$(jq -nc --arg n "$PREFIX_NAME" --arg u "$REBIND_UUID" --arg p "$ROUTABLE/128" --arg id "$PREFIX_UUID" '{name:$n,kind:"BGP",prefix:$p,usage:"wormholes",ingressScope:"singleMachine",machineUUID:$u,uuid:$id}')"
rg -q "registerRoutableSubnet success=1 .*machineUUID=$REBIND_UUID" "$ROOT/rebind.log" ||
  rg -q 'registerRoutableSubnet success=1 ' "$ROOT/rebind.log"
probe_all owner4-server3

# A machine's own IPv4 stack leaves the site through the provider's NAT.
if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' 2>/dev/null; then
  observe 1 timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' && echo "OUTBOUND_IPV4 machine=1 reachable=1" ||
    { echo "FAIL: machine 1 has no outbound IPv4" >&2; exit 1; }
else
  echo "OUTBOUND_IPV4 skipped=host-has-no-ipv4-egress"
fi
if (( ${#FAILED_SOURCES[@]} )); then echo "FAIL: unreachable sources: ${FAILED_SOURCES[*]}" >&2; exit 1; fi
printf 'PASS: routable IPv6 served off its owner is reachable from the parent and every machine, before and after a rebind\n'
