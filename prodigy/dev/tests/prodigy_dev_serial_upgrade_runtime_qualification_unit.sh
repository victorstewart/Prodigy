#!/usr/bin/env bash
set -Eeuo pipefail

subject="${1:-}"
[[ -x "${subject}" ]] || { echo "usage: $0 /path/to/prodigy_dev_serial_upgrade_runtime_qualification.sh" >&2; exit 2; }
harness="$(dirname "${subject}")/prodigy_dev_netns_harness.sh"
[[ -r "${harness}" ]] || { echo "missing serial-upgrade harness: ${harness}" >&2; exit 2; }
work="$(mktemp -d /tmp/prodigy-serial-upgrade-driver-unit.XXXXXX)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/source"
for name in prodigy mothership
do
   cat > "${work}/source/${name}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
   chmod +x "${work}/source/${name}"
done
for name in source.bundle target.bundle app.container.zst
do
   : > "${work}/${name}"
done
printf '{"name":"SerialUpgradeApp","config":{},"wormholes":[{"routablePrefixUUID":"__UPGRADE_QUALIFICATION_ROUTABLE_PREFIX_UUID__"}]}\n' > "${work}/app.plan.json"
: > "${work}/host.plan.json"
export PRODIGY_DEV_ALLOW_BPF_ATTACH=1
cat > "${work}/launcher" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$MOCK_ARGS"
EOF
chmod +x "${work}/launcher"
args="${work}/args"
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 serial-normal
grep -Fx -- "--mothership-update-prodigy-input=${work}/target.bundle" "${args}"
grep -Fx -- "--mothership-plan-upgrade-source-bundle=${work}/source.bundle" "${args}"
grep -Fx -- '--mothership-plan-upgrade-operation-id=0x01' "${args}"
grep -Fx -- "--upgrade-qualification-case=serial-normal" "${args}"
grep -Fx -- '--enable-fake-ipv4-boundary=1' "${args}"
# Three Brains and two workers: worker transitions are part of the gate.
grep -Fx -- '--machines=5' "${args}"
grep -Fx -- '--brains=3' "${args}"
# The cluster's internal transport profile is tls unless the run names one.
grep -Fx -- '--internal-transport-profile=tls' "${args}"
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 serial-normal aegis-x25519-v1
grep -Fx -- '--internal-transport-profile=aegis-x25519-v1' "${args}"
[[ "$(grep -c -- '--internal-transport-profile=' "${args}")" == 1 ]]
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 serial-normal plaintext >"${work}/reject-profile.log" 2>&1
profile_status="$?"
set -e
[[ "${profile_status}" == 2 ]]
grep -Fq 'unsupported internal transport profile' "${work}/reject-profile.log"
rg -Fq 'brains=${brains} brainsReady=${brains} bundle=${target} workloadsHealthy=1' "${harness}"
# Every updateProdigy dispatch goes through update_prodigy, which retries the
# Mothership registry lock exactly like every other harness command.
[[ "$(rg -F -c -- '"${mothership_bin}" updateProdigy "${cluster_name}" "${mothership_update_prodigy_input}" "${mothership_plan_upgrade_operation_id}"' "${harness}")" == 1 ]]
[[ "$(rg -c -- '^\s*update_prodigy( &| \|\| \{)$' "${harness}")" == 3 ]]
rg -Fq 'mothership_locked_retry "${tmpdir}/update.log" timeout --preserve-status "${update_command_timeout}"s \' "${harness}"
rg -Fq 'fail "updateProdigy requires a nonzero lower-case 0x hex operation ID"' "${harness}"
for case_name in follower-link-flap controller-crash
do
   env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
      "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
      "${work}/app.plan.json" "${work}/app.container.zst" 0x01 "${case_name}"
   grep -Fx -- "--upgrade-qualification-case=${case_name}" "${args}"
done
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 follower-link-reconnect >"${work}/reject.log" 2>&1
status="$?"
set -e
[[ "${status}" == 2 ]]
grep -Fq 'unsupported scenario' "${work}/reject.log"
# A plan without the qualification wormhole, or a run without explicit BPF
# attachment authorization, is refused before any cluster exists.
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/host.plan.json" "${work}/app.container.zst" 0x01 serial-normal >"${work}/reject.log" 2>&1
status="$?"
env PRODIGY_DEV_ALLOW_BPF_ATTACH=0 PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 serial-normal >"${work}/reject-bpf.log" 2>&1
bpf_status="$?"
set -e
[[ "${status}" == 2 && "${bpf_status}" == 2 ]]
grep -Fq 'wormhole' "${work}/reject.log"
grep -Fq 'PRODIGY_DEV_ALLOW_BPF_ATTACH=1' "${work}/reject-bpf.log"
# Every qualification probe targets the Mothership-registered public endpoint.
rg -Fq '"${mothership_bin}" registerRoutableSubnet "${cluster_name}"' "${harness}"
rg -Fq '"${upgrade_public_address}" "${deploy_ping_port}"' "${harness}"
# A single-machine prefix in a five-machine cluster must name its ingress
# machine, or the master refuses it; Mothership then routes the /32 there.
rg -Fq '\"ingressScope\":\"singleMachine\",\"machineUUID\":\"${upgrade_ingress_uuid}\"' "${harness}"
rg -Fq '"${mothership_bin}" configureTestClusterPublicIngressSource "${cluster_name}"' "${harness}"
rg -Fq -- '--keep --bind "${upgrade_public_address}/32"' "${harness}"
awk '/^upgrade_ingress_machine_uuid\(\)$/ { copying=1 } copying { print } copying && /^}$/ { exit }' "${harness}" > "${work}/ingress.sh"
source "${work}/ingress.sh"
cat > "${work}/ingress-report" <<'EOF'
	Machine: state=healthy role=brain privateAddresses=10.0.0.10/24 via 10.0.0.1
		identity uuid=0xa1 source=local rackUUID=1 sshAddress=10.0.0.10 sshPort=22
	Machine: state=healthy role=worker privateAddresses=10.0.0.14/24 via 10.0.0.1
		identity uuid=0xb5 source=created rackUUID=5 sshAddress=10.0.0.14 sshPort=22
	Machine: state=healthy role=worker privateAddresses=10.0.0.13/24 via 10.0.0.1
		identity uuid=0xb4 source=created rackUUID=4 sshAddress=10.0.0.13 sshPort=22
	Machine: state=healthy role=brain privateAddresses=10.0.0.11/24 via 10.0.0.1
		identity uuid=0xa2 source=created rackUUID=2 sshAddress=10.0.0.11 sshPort=22
EOF
ingress_uuid="$(upgrade_ingress_machine_uuid "${work}/ingress-report")" || exit 1
[[ "${ingress_uuid}" == 0xb4 ]] || { echo "unexpected ingress worker: ${ingress_uuid}" >&2; exit 1; }
grep -v 'role=worker\|uuid=0xb' "${work}/ingress-report" > "${work}/brains-only-report"
ingress_status=0
upgrade_ingress_machine_uuid "${work}/brains-only-report" >/dev/null || ingress_status=$?
[[ "${ingress_status}" == 1 ]] || { echo "unexpected brains-only status: ${ingress_status}" >&2; exit 1; }
echo 'PASS: serial upgrade endpoint is a single-machine prefix bound to the lowest-rack worker'
# A successful stage ACK can precede the executable change on every worker.
# Exercise the same report predicate that ends the admission driver's probes.
check="$(dirname "${subject}")/prodigy_dev_serial_upgrade_observation.py"
printf 'old-prodigy\n' > "${work}/old-prodigy"
printf 'target-prodigy\n' > "${work}/target-prodigy"
old="$(sha256sum "${work}/old-prodigy" | cut -d' ' -f1)"
new="$(sha256sum "${work}/target-prodigy" | cut -d' ' -f1)"
report_member()
{
   printf 'Machine: state=healthy role=worker privateAddresses=10.0.0.%s/24 via 10.0.0.1\n  identity uuid=0x%s\n  lifecycle controlPlaneReachable=1 runtimeReady=1\n  maintenance runningProdigyVersion= approvedBundleSHA256=%s updateStage=idle\n' "$1" "$1" "$2"
}
report_member 10 "${old}" > "${work}/before"
report_member 11 "${old}" >> "${work}/before"
report_member 11 "${new}" > "${work}/after"
report_member 10 "${new}" >> "${work}/after"
# Mothership assigned version 1 to the application's only submit.
cat > "${work}/app" <<'EOF'
versionID: 1
state: DeploymentState::running
isStateful: false  nTarget: 2
nDeployed: 2
nHealthy: 2
containerRuntimes:
  containerRuntime: cores=1 memMB=256 storMB=128 uuid=123
  containerRuntime: cores=1 memMB=256 storMB=128 uuid=456
EOF
mkdir -p "${work}/proc/101/ns" "${work}/proc/201/ns" "${work}/proc/202/ns"
for pid in 101 201 202
do
   printf '%s (prodigy) S' "${pid}" > "${work}/proc/${pid}/stat"
   for _ in $(seq 1 18); do printf ' 0' >> "${work}/proc/${pid}/stat"; done
   printf ' 17\n' >> "${work}/proc/${pid}/stat"
done
for pid in 101 201 202
do
   ln -s "net:[${pid}]" "${work}/proc/${pid}/ns/net"
   ln -s "mnt:[${pid}]" "${work}/proc/${pid}/ns/mnt"
done
ln -s "${work}/old-prodigy" "${work}/proc/101/exe"
ln -s "${work}/old-prodigy" "${work}/proc/201/exe"
ln -s "${work}/old-prodigy" "${work}/proc/202/exe"
printf '9\n' > "${work}/virtual-datacenter.identity"
printf '101\n' > "${work}/virtual-datacenter.pid"
printf '201\n202\n' > "${work}/virtual-datacenter.runtime"
cat > "${work}/manifest.json" <<EOF
{"workspaceRoot":"${work}","parentPid":101,"nodes":[{"index":1,"pid":201,"namespace":"pvd-m1-9","ipv4":"10.0.0.10"},{"index":2,"pid":202,"namespace":"pvd-m2-9","ipv4":"10.0.0.11"}]}
EOF
python3 "${check}" capture "${work}" "${work}/manifest.json" "${work}/before" "${work}/runtime-before.json" "${work}/proc"
ln -sfn "${work}/target-prodigy" "${work}/proc/201/exe"
ln -sfn "${work}/target-prodigy" "${work}/proc/202/exe"
python3 "${check}" capture "${work}" "${work}/manifest.json" "${work}/after" "${work}/runtime-after.json" "${work}/proc"
observe()
{
   python3 "${check}" verify 2 "${new}" "${work}/before" "$1" "${work}/app" "$2" "${new}" \
      "${work}/runtime-before.json" "${work}/runtime-after.json" "${work}/proc"
}
observe "${work}/after" "${work}/app"
sed 's/uuid=456/uuid=457/' "${work}/app" > "${work}/replaced-app"
if observe "${work}/after" "${work}/replaced-app"; then exit 1; fi
report_member 10 "${new}" > "${work}/partial"
report_member 11 "${old}" >> "${work}/partial"
if observe "${work}/partial" "${work}/app"; then exit 1; fi
report_member 10 "${new}" > "${work}/duplicate"
report_member 10 "${new}" >> "${work}/duplicate"
if observe "${work}/duplicate" "${work}/app"; then exit 1; fi
sed 's/state: DeploymentState::running/state: DeploymentState::NONE/' "${work}/app" > "${work}/reconciling"
if observe "${work}/after" "${work}/reconciling"; then exit 1; fi
sed 's/"machineIndex": 2/"machineIndex": 3/' "${work}/runtime-after.json" > "${work}/runtime-reused-pid.json"
mv "${work}/runtime-reused-pid.json" "${work}/runtime-after.json"
if observe "${work}/after" "${work}/app"; then exit 1; fi
python3 "${check}" capture "${work}" "${work}/manifest.json" "${work}/after" "${work}/runtime-after.json" "${work}/proc"
ln -sfn "${work}/old-prodigy" "${work}/proc/202/exe"
if observe "${work}/after" "${work}/app"; then exit 1; fi
ln -sfn "${work}/target-prodigy" "${work}/proc/202/exe"
echo 'PASS: serial upgrade completion requires the original healthy cohort on target and the original running application'
echo 'PASS: serial upgrade completion hashes provider-owned Prodigy PIDs in stable machine namespaces'
# The harness schedules faults only on typed receipts and lets Mothership seal.
rg -Fq 'kind=followerReady ' "${harness}"
rg -Fq '"${mothership_bin}" sealUpgradeQualification "${cluster_name}"' "${harness}"
rg -Fq '"${mothership_bin}" upgradeRolloutReport "${cluster_name}"' "${harness}"
! rg -q 'upgrade-qualification/' "${harness}"
echo 'PASS: serial upgrade driver preserves Mothership-only admission and receipt-gated fault cases'
