#!/usr/bin/env bash
# The whitehole unit's full suite depends on the private netns links that
# prodigy_switchboard_whitehole_isolated_unit.sh creates (198.18.0.1 on an
# unresolved veth).  Launched any other way it must refuse before loading BPF,
# instead of reporting socket failures that depend on the caller's namespace.
#
# Each probe runs in its own private network and mount namespace with a private
# bpffs, so a regressed guard still cannot touch host networking or pins.
set -euo pipefail

unit="${1:-}"
if [[ -z "${unit}" || ! -x "${unit}" ]]
then
   echo "usage: $0 /path/to/prodigy_switchboard_whitehole_unit" >&2
   exit 2
fi

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: whitehole runner guard probe needs root for a private netns and bpffs"
   exit 77
fi
if [[ "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != 1 ]]
then
   echo "SKIP: set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated Linux guest"
   exit 77
fi

if [[ "${PRODIGY_WHITEHOLE_GUARD_PROBE:-0}" != 1 ]]
then
   exec env PRODIGY_WHITEHOLE_GUARD_PROBE=1 PRODIGY_WHITEHOLE_GUARD_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)" \
      unshare --mount --net --propagation private -- bash "$0" "${unit}"
fi

[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
# The bpffs mount and its unmount must stay in a private mount namespace.
[[ -n "${PRODIGY_WHITEHOLE_GUARD_PARENT_MNTNS:-}" &&
   "$(readlink /proc/self/ns/mnt)" != "${PRODIGY_WHITEHOLE_GUARD_PARENT_MNTNS}" ]]
mount -t bpf bpf /sys/fs/bpf
trap 'umount /sys/fs/bpf >/dev/null 2>&1 || true' EXIT
ip link set lo up

refusal='FAIL: switchboard_whitehole_unit_requires_isolated_runner'
failures=0

expect_refusal()
{
   local name="$1"
   shift
   local output="" status=0
   output="$("$@" 2>&1)" || status=$?
   if [[ "${status}" -eq 1 && "${output}" == "${refusal}"* && "${output}" != *$'\n'PASS:* ]]
   then
      echo "PASS: ${name}"
   else
      echo "FAIL: ${name} (status=${status})"
      # A regressed guard runs the full suite; keep SIGPIPE from head out of pipefail.
      printf '%s\n' "${output}" | head -20 || true
      failures=$((failures + 1))
   fi
}

# No isolated-runner environment at all.
expect_refusal whitehole_unit_refuses_direct_launch \
   env -u PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED -u PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_NETNS \
   PRODIGY_DEV_ALLOW_BPF_ATTACH=1 timeout -k 5s 60s "${unit}"

# A copied environment whose recorded parent is the current namespace did not
# come from the runner's unshare.
expect_refusal whitehole_unit_refuses_runner_env_without_private_netns \
   env PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED=1 \
   PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
   PRODIGY_DEV_ALLOW_BPF_ATTACH=1 timeout -k 5s 60s "${unit}"

[[ "${failures}" -eq 0 ]]
