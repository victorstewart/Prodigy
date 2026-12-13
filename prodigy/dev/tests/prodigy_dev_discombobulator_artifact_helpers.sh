#!/usr/bin/env bash

prodigy_dev_test_helpers_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRODIGY_DEV_TESTS_DIR="${PRODIGY_DEV_TESTS_DIR:-${prodigy_dev_test_helpers_dir}}"
PRODIGY_DEV_REPO_ROOT="${PRODIGY_DEV_REPO_ROOT:-$(cd "${PRODIGY_DEV_TESTS_DIR}/../../.." && pwd)}"
PRODIGY_DEV_DISCOMBOBULATOR_MANIFEST="${PRODIGY_DEV_DISCOMBOBULATOR_MANIFEST:-${PRODIGY_DEV_REPO_ROOT}/prodigy/discombobulator/Cargo.toml}"
PRODIGY_DEV_DISCOMBOBULATOR_BIN="${PRODIGY_DEV_DISCOMBOBULATOR_BIN:-${PRODIGY_DEV_REPO_ROOT}/prodigy/discombobulator/target/debug/discombobulator}"

prodigy_dev_detect_target_arch()
{
   local machine_arch=""

   machine_arch="$(uname -m)"
   case "${machine_arch}" in
      x86_64|amd64)
         echo "x86_64"
         ;;
      aarch64|arm64)
         echo "aarch64"
         ;;
      riscv64|riscv)
         echo "riscv64"
         ;;
      *)
         echo "FAIL: unsupported host architecture for discombobulator build: ${machine_arch}" >&2
         return 1
         ;;
   esac
}

prodigy_dev_ensure_discombobulator()
{
   if [[ ! -f "${PRODIGY_DEV_DISCOMBOBULATOR_MANIFEST}" ]]
   then
      echo "FAIL: discombobulator manifest not found: ${PRODIGY_DEV_DISCOMBOBULATOR_MANIFEST}" >&2
      return 1
   fi

   cargo build --quiet --manifest-path "${PRODIGY_DEV_DISCOMBOBULATOR_MANIFEST}" >&2

   if [[ ! -x "${PRODIGY_DEV_DISCOMBOBULATOR_BIN}" ]]
   then
      echo "FAIL: discombobulator binary is not executable: ${PRODIGY_DEV_DISCOMBOBULATOR_BIN}" >&2
      return 1
   fi

   echo "${PRODIGY_DEV_DISCOMBOBULATOR_BIN}"
}

prodigy_dev_reexec_in_private_mount_namespace_once()
{
   local guard_name="$1"
   shift

   if [[ -z "${guard_name}" || "$#" -eq 0 ]]
   then
      echo "FAIL: private mount namespace reexec requires a guard name and command" >&2
      return 1
   fi

   if [[ "${!guard_name:-0}" == "1" ]]
   then
      mount --make-rprivate /
      if [[ "$(readlink /proc/self/ns/mnt 2>/dev/null || true)" == "$(readlink /proc/1/ns/mnt 2>/dev/null || true)" ]]
      then
         echo "FAIL: private mount namespace guard is set but mount namespace isolation is not proven" >&2
         exit 1
      fi
      return 0
   fi

   if ! command -v unshare >/dev/null 2>&1
   then
      echo "SKIP: missing required command: unshare"
      exit 77
   fi

   exec env "${guard_name}=1" PRODIGY_DEV_PRIVATE_MOUNT_NS_READY=1 unshare -m -- bash -lc '
      set -euo pipefail
      mount --make-rprivate /
      exec "$@"
   ' _ "$@"
}

prodigy_dev_write_common_prodigy_assets()
{
   local file="$1"
   local ebpf_context="${2:-ebpf}"

   cat >> "${file}" <<EOF
COPY {${ebpf_context}} ./container.egress.router.ebpf.o /root/prodigy/container.egress.router.ebpf.o
COPY {${ebpf_context}} ./container.ingress.router.ebpf.o /root/prodigy/container.ingress.router.ebpf.o
SURVIVE /root/prodigy
EOF
}

prodigy_dev_run_discombobulator_build()
{
   local project_dir="$1"
   local discombobulator_file="$2"
   local output_blob="$3"
   local build_log="${project_dir}/discombobulator-build.log"
   local discombobulator_bin=""
   shift 3

   discombobulator_bin="$(prodigy_dev_ensure_discombobulator)" || return 1

   # Discombobulator resolves a scratch app's loader and libraries inside the
   # build workspace only, so stage the host runtime closure of each native
   # executable the recipe COPYs and build from a recipe that also COPYs it.
   local closure_recipe="${project_dir}/.runtime-closure.DiscombobuFile"
   local closure_root="${project_dir}/.runtime-closure"
   local closure_args=(--recipe "${discombobulator_file}" --output-recipe "${closure_recipe}" --closure-root "${closure_root}")
   local context=""
   for context in "$@"
   do
      closure_args+=(--context "${context}")
   done
   rm -rf "${closure_root}" "${closure_recipe}"
   local closure_context=""
   closure_context="$(python3 "${PRODIGY_DEV_TESTS_DIR}/stage_scratch_runtime_closure.py" "${closure_args[@]}")" || return 1
   if [[ -n "${closure_context}" ]]
   then
      discombobulator_file="${closure_recipe}"
      set -- "$@" "${closure_context}"
   fi

   local args=(build --file "${discombobulator_file}" --output "${output_blob}" --kind app)
   while [[ "$#" -gt 0 ]]
   do
      args+=(--context "$1")
      shift
   done

   if ! (
      cd "${project_dir}"
      "${discombobulator_bin}" "${args[@]}"
   ) >"${build_log}" 2>&1
   then
      sed -n '1,240p' "${build_log}" >&2 || true
      return 1
   fi
}

# Harness fixtures deploy generic test workloads. Application IDs 1-10 are
# production MeshRegistry applications whose plans pass production admission
# contracts (Nametag, app 6, is one), so a fixture takes a harness ID and the
# HarnessApp.<id> name the netns harness reserves for it.
PRODIGY_DEV_HARNESS_APPLICATION_ID_BASE=40

# Usage: prodigy_dev_harness_application_id [offset]
prodigy_dev_harness_application_id()
{
   echo $(( PRODIGY_DEV_HARNESS_APPLICATION_ID_BASE + ${1:-0} ))
}

# Usage: prodigy_dev_harness_application_name <application-id>
prodigy_dev_harness_application_name()
{
   echo "HarnessApp.$1"
}

# Usage: prodigy_dev_reserve_harness_application <mothership-db> <mothership-bin> <cluster> <application-id> <log>
# A script that deploys directly through Mothership, rather than through the
# netns harness, reserves its harness ID under that HarnessApp name first. Its
# plan names itself "name": "HarnessApp.<id>"; without the reservation
# Mothership would reserve that name itself and assign the next free ID.
prodigy_dev_reserve_harness_application()
{
   local db="$1" bin="$2" cluster="$3" application_id="$4" log="$5"
   local request attempt
   request="$(printf '{"applicationName":"%s","requestedApplicationID":%s}' \
      "$(prodigy_dev_harness_application_name "${application_id}")" "${application_id}")"
   for attempt in 1 2 3 4 5 6 7 8
   do
      if env PRODIGY_MOTHERSHIP_TIDESDB_PATH="${db}" "${bin}" reserveApplicationID "${cluster}" "${request}" >"${log}" 2>&1 &&
         grep -q 'reserveApplicationID success=1' "${log}" &&
         grep -Eq "appID=${application_id}([^0-9]|\$)" "${log}"
      then
         return 0
      fi
      sleep 0.2
   done
   return 1
}

# Mothership derives and owns every test-cluster workspace from the cluster
# UUID.  Harnesses never choose, create, or clean it; they read the path back
# from Mothership's createCluster report and treat it as read-only evidence.
prodigy_dev_managed_test_workspace_valid()
{
   [[ "$1" =~ ^/var/lib/prodigy-test-clusters/prodigy-vdc-0x[0-9a-fA-F]{1,32}$ ]]
}

# Usage: prodigy_dev_resolve_managed_test_workspace <createCluster-output-file>
prodigy_dev_resolve_managed_test_workspace()
{
   local create_output="$1"
   local workspace=""
   [[ -f "${create_output}" ]] || return 1
   workspace="$(sed -n 's/^    test workspaceRoot=\([^ ]*\) .*/\1/p' "${create_output}" | tail -n 1)"
   prodigy_dev_managed_test_workspace_valid "${workspace}" || return 1
   printf '%s\n' "${workspace}"
}

# Usage: prodigy_dev_vdc_parent_netns <workspace-root>
# A harness's public-side client belongs in the virtual datacenter's parent
# namespace, pvd-p-<identity>. The manifest's parentPid is the provider, which
# runs in the host network namespace, so `nsenter -t <parentPid> -n` would put
# the client on the host. This sets PRODIGY_DEV_VDC_PARENT_NET to a command
# prefix that enters only the parent's network namespace (the caller keeps its
# own mounts and files), after proving that namespace is neither the host's
# nor any machine's. It fails closed when that cannot be proven.
PRODIGY_DEV_VDC_PARENT_NET=()
prodigy_dev_vdc_parent_netns()
{
   local workspace="$1" provider="" identity="" parent="" parent_inode="" machine=""
   PRODIGY_DEV_VDC_PARENT_NET=()
   prodigy_dev_managed_test_workspace_valid "${workspace}" || { echo "FAIL: invalid test workspace ${workspace}" >&2; return 1; }
   provider="$(<"${workspace}/virtual-datacenter.pid")" || return 1
   identity="$(<"${workspace}/virtual-datacenter.identity")" || return 1
   [[ "${provider}" =~ ^[1-9][0-9]*$ && "${identity}" =~ ^[0-9]+$ ]] || { echo "FAIL: unreadable virtual datacenter identity" >&2; return 1; }
   parent="/proc/${provider}/root/run/netns/pvd-p-${identity}"
   parent_inode="$(nsenter --net="${parent}" -- readlink /proc/self/ns/net)" || { echo "FAIL: cannot enter ${parent}" >&2; return 1; }
   if [[ -z "${parent_inode}" || "${parent_inode}" == "$(readlink /proc/self/ns/net)" ||
         "${parent_inode}" == "$(readlink "/proc/${provider}/ns/net")" ]]
   then
      echo "FAIL: virtual datacenter parent namespace is the host's" >&2
      return 1
   fi
   for machine in "/proc/${provider}/root/run/netns/pvd-m"*"-${identity}"
   do
      [[ -e "${machine}" ]] || continue
      if [[ "$(nsenter --net="${machine}" -- readlink /proc/self/ns/net)" == "${parent_inode}" ]]
      then
         echo "FAIL: virtual datacenter parent namespace is a machine's" >&2
         return 1
      fi
   done
   PRODIGY_DEV_VDC_PARENT_NET=(nsenter --net="${parent}" --)
}

# Usage: prodigy_dev_public_endpoint_wormholes_json <port>
# Applications run in their own network namespaces, and admission rejects
# useHostNetworkNamespace, so a harness probe reaches a stateless application
# only through a wormhole. Put this "wormholes" member in the plan and pass
# PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS to the netns harness: it registers
# the prefix with Mothership, substitutes its UUID and probes that address.
# Stateful plans cannot declare wormholes; their cases rely on reports alone.
PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS=(--enable-fake-ipv4-boundary=1 --deploy-public-endpoint=1)
prodigy_dev_public_endpoint_wormholes_json()
{
   printf '  "wormholes": [{\n'
   printf '    "name": "harness-probe",\n'
   printf '    "source": "registeredRoutablePrefix",\n'
   printf '    "routablePrefixUUID": "__HARNESS_PUBLIC_ROUTABLE_PREFIX_UUID__",\n'
   printf '    "externalPort": %s,\n    "containerPort": %s,\n' "$1" "$1"
   printf '    "layer4": "TCP",\n    "isQuic": false\n  }],\n'
}
