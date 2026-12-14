#!/usr/bin/env bash
# The Neuron wormhole checks must refuse before any Switchboard attach unless
# they run in a private network namespace against a runner-created dummy
# boundary. Probe the refusal in the host network namespace and in a private one
# with a non-dummy boundary. Every probe runs without CAP_NET_ADMIN, CAP_BPF,
# CAP_SYS_ADMIN, CAP_PERFMON and CAP_NET_RAW, so even a regressed guard cannot
# attach a program or change any link.
set -euo pipefail

unit="${1:-}"
if [[ -z "${unit}" || ! -x "${unit}" ]]
then
   echo "usage: $0 /path/to/prodigy_brain_replication_credentials_unit" >&2
   exit 2
fi

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: neuron wormhole guard probe needs root to compare network namespaces"
   exit 77
fi
for command in ip mount readlink setpriv timeout umount unshare
do
   if ! command -v "${command}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${command}"
      exit 77
   fi
done

dropped=-net_admin,-bpf,-sys_admin,-perfmon,-net_raw
refusal='FAIL: neuron_wormhole_checks_require_isolated_netns'

probe()
{
   env -u SWITCHBOARD_NETDEV PRODIGY_TEST_ONLY=neuron-wormholes "$@" \
      setpriv --inh-caps="${dropped}" --ambient-caps="${dropped}" --bounding-set="${dropped}" -- \
      timeout -k 5s 60s "${unit}"
}

if [[ "${PRODIGY_NEURON_WORMHOLES_GUARD_PRIVATE:-0}" == 1 ]]
then
   # Private netns half: lo exists here but is not a dummy device.
   [[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
   # The bpffs mount and its unmount must stay in a private mount namespace.
   [[ -n "${PRODIGY_NEURON_WORMHOLES_GUARD_PARENT_MNTNS:-}" &&
      "$(readlink /proc/self/ns/mnt)" != "${PRODIGY_NEURON_WORMHOLES_GUARD_PARENT_MNTNS}" ]]
   mount -t bpf bpf /sys/fs/bpf
   trap 'umount /sys/fs/bpf >/dev/null 2>&1 || true' EXIT
   ip link set lo up
   probe SWITCHBOARD_NETDEV=lo 2>&1 || true
   exit 0
fi

failures=0
expect_refusal()
{
   local name="$1" output="$2" status="$3"
   if [[ "${status}" -eq 1 && "${output}" == "${refusal}"* && "${output}" != *$'\n'PASS:* &&
         "${output}" != *NEURON_WORMHOLES_RESULT* ]]
   then
      echo "PASS: ${name}"
   else
      echo "FAIL: ${name} (status=${status})"
      printf '%s\n' "${output}" | head -20 || true
      failures=$((failures + 1))
   fi
}

[[ "$(readlink /proc/self/ns/net)" == "$(readlink /proc/1/ns/net)" ]] || {
   echo "SKIP: the host-netns probe must start in the host network namespace"
   exit 77
}

status=0
output="$(probe 2>&1)" || status=$?
expect_refusal neuron_wormholes_refuse_in_host_netns "${output}" "${status}"

status=0
output="$(probe SWITCHBOARD_NETDEV=lo 2>&1)" || status=$?
expect_refusal neuron_wormholes_refuse_host_netns_named_boundary "${output}" "${status}"

status=0
output="$(PRODIGY_NEURON_WORMHOLES_GUARD_PRIVATE=1 PRODIGY_NEURON_WORMHOLES_GUARD_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)" unshare --mount --net --propagation private -- bash "$0" "${unit}")" || status=$?
# The private half exits 0 itself; judge the unit's own output.
if [[ "${output}" == "${refusal}"* && "${output}" != *NEURON_WORMHOLES_RESULT* ]]
then
   echo "PASS: neuron_wormholes_refuse_non_dummy_boundary_in_private_netns"
else
   echo "FAIL: neuron_wormholes_refuse_non_dummy_boundary_in_private_netns (status=${status})"
   printf '%s\n' "${output}" | head -20 || true
   failures=$((failures + 1))
fi

[[ "${failures}" -eq 0 ]]
