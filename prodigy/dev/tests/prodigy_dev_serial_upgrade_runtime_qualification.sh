#!/usr/bin/env bash
set -Eeuo pipefail

source_prodigy="${1:-}"
source_mothership="${2:-}"
target_bundle="${3:-}"
source_bundle="${4:-}"
application_plan="${5:-}"
application_artifact="${6:-}"
operation_id="${7:-}"
case_name="${8:-serial-normal}"
internal_transport_profile="${9:-tls}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
launcher="${PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER:-${script_dir}/prodigy_dev_test_cluster.sh}"
source "${script_dir}/prodigy_dev_discombobulator_artifact_helpers.sh"
application_name="$(prodigy_dev_harness_application_name "$(prodigy_dev_harness_application_id)")"

if [[ -z "${source_prodigy}" || -z "${source_mothership}" || -z "${target_bundle}" ||
      -z "${source_bundle}" || -z "${application_plan}" || -z "${application_artifact}" || -z "${operation_id}" ]]
then
   echo "usage: $0 SOURCE_PRODIGY SOURCE_MOTHERSHIP TARGET_BUNDLE SOURCE_BUNDLE APP_PLAN APP_ARTIFACT OPERATION_ID [serial-normal|follower-link-flap|controller-crash] [tls|aegis-x25519-v1]" >&2
   exit 2
fi

for path in "${source_prodigy}" "${source_mothership}" "${target_bundle}" "${source_bundle}" "${application_plan}" "${application_artifact}" "${launcher}"
do
   [[ -r "${path}" ]] || { echo "FAIL: required path is unreadable: ${path}" >&2; exit 2; }
done
[[ -x "${source_prodigy}" && -x "${source_mothership}" && -x "${launcher}" ]] ||
   { echo "FAIL: source executables and launcher must be executable" >&2; exit 2; }
[[ "$(readlink -f "$(dirname "${source_mothership}")/prodigy")" == "$(readlink -f "${source_prodigy}")" ]] ||
   { echo "FAIL: source Prodigy and Mothership must be a release pair" >&2; exit 2; }
# Mothership owns canonical encoding validation; the driver only checks shape.
[[ "${operation_id}" =~ ^0x[0-9a-f]{1,32}$ && ! "${operation_id}" =~ ^0x0+$ ]] ||
   { echo "FAIL: operation ID must be nonzero lower-case 0x hex" >&2; exit 2; }

case "${case_name}" in
   serial-normal|follower-link-flap|controller-crash)
      # Fault cases are scheduled on Mothership's typed followerReady receipt;
      # Mothership journals every probe, fault and receipt and seals the
      # release-gate receipt only on a zero-downtime pass.
      ;;
   *)
      echo "FAIL: unsupported scenario: ${case_name}" >&2
      exit 2
      ;;
esac

# The internal transport profile is a createCluster input. A qualification
# runs on the profile the qualified clusters use; the default stays tls.
case "${internal_transport_profile}" in
   tls|aegis-x25519-v1) ;;
   *)
      echo "FAIL: unsupported internal transport profile: ${internal_transport_profile}" >&2
      exit 2
      ;;
esac

# Clients reach the application only through a Mothership-registered wormhole
# address on the fake IPv4 boundary, so Prodigy attaches its balancer inside
# each fake machine. That attachment stays an explicit operator authorization.
[[ "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" == 1 ]] ||
   { echo "FAIL: serial-upgrade qualification requires PRODIGY_DEV_ALLOW_BPF_ATTACH=1 for the balancer-served endpoint" >&2; exit 2; }
grep -q '__UPGRADE_QUALIFICATION_ROUTABLE_PREFIX_UUID__' "${application_plan}" ||
   { echo "FAIL: application plan must expose a wormhole on __UPGRADE_QUALIFICATION_ROUTABLE_PREFIX_UUID__" >&2; exit 2; }
# The report below follows the harness application; Mothership derives its
# numeric ID.
python3 -c 'import json, sys; raise SystemExit(json.load(open(sys.argv[1])).get("name") != sys.argv[2])' "${application_plan}" "${application_name}" 2>/dev/null ||
   { echo "FAIL: application plan must name itself \"name\": \"${application_name}\"" >&2; exit 2; }

exec "${launcher}" "${source_prodigy}" \
   "--mothership-bin=${source_mothership}" \
   --machines=5 --brains=3 --enable-fake-ipv4-boundary=1 \
   "--internal-transport-profile=${internal_transport_profile}" \
   "--deploy-plan-json=${application_plan}" \
   "--deploy-container-zstd=${application_artifact}" \
   "--deploy-report-application=${application_name}" \
   --deploy-report-min-healthy=1 --deploy-report-min-target=1 --deploy-report-min-deployed=1 \
   --deploy-ping-port=19090 --deploy-ping-payload=ping --deploy-ping-expect=pong \
   "--mothership-plan-upgrade-target-bundle=${target_bundle}" \
   "--mothership-plan-upgrade-source-bundle=${source_bundle}" \
   "--mothership-plan-upgrade-operation-id=${operation_id}" \
   "--mothership-update-prodigy-input=${target_bundle}" \
   "--upgrade-qualification-case=${case_name}" --update-command-timeout=240 \
   --expect-master-available=1 --expect-full-brain-registration=1
