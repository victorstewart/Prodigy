#!/usr/bin/env bash
# The netns harness reaches applications only through its public endpoint and
# asserts reported deployment states. Argument validation must fail closed
# before any cluster exists, and the ingress and fault-target selectors must
# work on a cluster of brains alone.
set -euo pipefail

harness="${1:?usage: $0 <prodigy_dev_netns_harness.sh>}"
[[ -r "${harness}" ]] || { echo "missing harness: ${harness}" >&2; exit 2; }
if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: the harness validates arguments only as root" >&2
   exit 77
fi

source "$(dirname "${BASH_SOURCE[0]}")/prodigy_dev_discombobulator_artifact_helpers.sh"
report_application="$(prodigy_dev_harness_application_name "$(prodigy_dev_harness_application_id)")"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
printf '{"wormholes":[{"routablePrefixUUID":"__HARNESS_PUBLIC_ROUTABLE_PREFIX_UUID__"}]}\n' > "${work}/public.plan.json"
printf '{}\n' > "${work}/plain.plan.json"
: > "${work}/app.container.zst"

expect_reject()
{
   local label="$1" message="$2" status
   shift 2
   set +e
   PRODIGY_DEV_ALLOW_BPF_ATTACH=1 timeout 20s bash "${harness}" /bin/true "$@" >"${work}/${label}.log" 2>&1
   status=$?
   set -e
   if [[ "${status}" -ne 1 ]] || ! grep '^FAIL: ' "${work}/${label}.log" | grep -Fq -- "${message}" ||
      grep -q 'createCluster' "${work}/${label}.log"
   then
      echo "FAIL: ${label} was not rejected before cluster creation (status=${status})" >&2
      sed -n '1,40p' "${work}/${label}.log" >&2
      exit 1
   fi
   echo "PASS: ${label}"
}

expect_reject machine-address-probe "application probes require --deploy-public-endpoint=1 or --deploy-skip-probe=1" \
   --deploy-plan-json="${work}/plain.plan.json" --deploy-container-zstd="${work}/app.container.zst" --deploy-ping-port=19090
expect_reject endpoint-without-flag "declares the harness public endpoint without --deploy-public-endpoint=1" \
   --deploy-plan-json="${work}/public.plan.json" --deploy-container-zstd="${work}/app.container.zst" --deploy-skip-probe=1
expect_reject endpoint-without-boundary "a public deployment endpoint is served through the fake IPv4 boundary and requires it" \
   --deploy-plan-json="${work}/public.plan.json" --deploy-container-zstd="${work}/app.container.zst" \
   --deploy-public-endpoint=1 --deploy-ping-port=19090
expect_reject endpoint-without-wormhole "a public deployment endpoint requires the primary plan to declare a wormhole" \
   --deploy-plan-json="${work}/plain.plan.json" --deploy-container-zstd="${work}/app.container.zst" \
   --enable-fake-ipv4-boundary=1 --deploy-public-endpoint=1 --deploy-ping-port=19090
# With a relay, the harness reaches the relay, so the relay must be public.
expect_reject relay-without-wormhole "a public deployment endpoint requires the relay plan to declare a wormhole" \
   --deploy-plan-json="${work}/public.plan.json" --deploy-container-zstd="${work}/app.container.zst" \
   --deploy-relay-plan-json="${work}/plain.plan.json" --deploy-relay-container-zstd="${work}/app.container.zst" \
   --enable-fake-ipv4-boundary=1 --deploy-public-endpoint=1 --deploy-ping-port=19090
expect_reject unknown-report-state "--deploy-report-state must name a live DeploymentState" \
   --deploy-report-application="${report_application}" --deploy-report-state=DeploymentState::failed
expect_reject report-state-without-application "--deploy-report-state requires --deploy-report-application" \
   --deploy-report-state=DeploymentState::running
expect_reject unknown-report-deployment "--deploy-report-deployment must be primary, second, third or fourth" \
   --deploy-report-application="${report_application}" --deploy-report-deployment=fifth
expect_reject report-deployment-and-version "--deploy-report-deployment requires --deploy-report-application and excludes --deploy-report-version-id" \
   --deploy-report-application="${report_application}" --deploy-report-deployment=second --deploy-report-version-id=7

for function in upgrade_ingress_machine_uuid public_ingress_machine_uuid machine_index_for_uuid deployed_indices_from_report
do
   awk -v name="${function}()" '$0 == name { copying=1 } copying { print } copying && /^}$/ { exit }' "${harness}" >> "${work}/functions.sh"
done
source "${work}/functions.sh"
cat > "${work}/brains.report" <<'EOF'
	Machine: state=healthy role=brain privateAddresses=10.0.0.12/24 via 10.0.0.1
		identity uuid=0xa3 source=created rackUUID=3 sshAddress=10.0.0.12 sshPort=22
		placement containers=c1 applications=HarnessApp.40 deploymentIDs=1 shardGroups=
	Machine: state=healthy role=brain privateAddresses=10.0.0.10/24 via 10.0.0.1
		identity uuid=0xa1 source=local rackUUID=2 sshAddress=10.0.0.10 sshPort=22
		placement containers=c2 applications=HarnessApp.40 deploymentIDs=1 shardGroups=
	Machine: state=healthy role=brain privateAddresses=10.0.0.11/24 via 10.0.0.1
		identity uuid=0xa2 source=created rackUUID=1 sshAddress=10.0.0.11 sshPort=22
		placement containers= applications= deploymentIDs= shardGroups=
EOF
[[ "$(public_ingress_machine_uuid "${work}/brains.report")" == 0xa2 ]]
[[ "$(machine_index_for_uuid "${work}/brains.report" 0xa2)" == 2 ]]
[[ "$(machine_index_for_uuid "${work}/brains.report" 0xa3)" == 3 ]]
! machine_index_for_uuid "${work}/brains.report" 0xff >/dev/null
[[ "$(deployed_indices_from_report "${work}/brains.report" | paste -sd, -)" == 1,3 ]]
echo 'PASS: a cluster of brains serves the public endpoint from its lowest-rack machine'

awk '/^      deployed-one\)$/ { copying=1 } copying { print } copying && /;;$/ { exit }' "${harness}" > "${work}/deployed-one.case"
grep -Fq 'public_ingress_index' "${work}/deployed-one.case"
report="${work}/brains.report"
for ingress in 1 3 2
do
   public_ingress_index="${ingress}"
   selected="$(deployed_indices_from_report "${report}" | awk -v ingress="${public_ingress_index}" '$1 != ingress { print; exit }')"
   case "${ingress}" in
      1) [[ "${selected}" == 3 ]] ;;
      3) [[ "${selected}" == 1 ]] ;;
      2) [[ "${selected}" == 1 ]] ;;
   esac
done
grep -Fq "awk -v ingress=\"\${public_ingress_index}\" '\$1 != ingress { print; exit }'" "${work}/deployed-one.case"
echo 'PASS: deployed-one crashes one deployed machine that does not serve the public endpoint'
