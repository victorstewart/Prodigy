#!/usr/bin/env bash
# Run through dev-container exec inside the verified Apple Linux Dev instance.
set -euo pipefail

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

[[ $# == 1 && -x "$1" ]] || fail "usage: $0 /path/to/prodigy_runtime_bpf_attach_unit"
[[ ${EUID} == 0 && ${PRODIGY_DEV_TEST_BOUNDARY:-} == apple-container &&
   ${PRODIGY_DEV_ALLOW_BPF_ATTACH:-} == 1 && ${PRODIGY_BPF_AUTHORIZATION:-} == guest-only &&
   -n ${PRODIGY_DEV_APPLE_CONTAINER_ID:-} && "$(uname -n)" == "${PRODIGY_DEV_APPLE_CONTAINER_ID}" &&
   "$(uname -m)" == aarch64 && "$(uname -r)" == 7.1.3-appledev &&
   "$(readlink /proc/1/exe)" == /.cz-init && "$(systemd-detect-virt --container)" == container-other ]] ||
   fail "requires the named, launcher-verified Apple Container"
[[ "$(sha256sum /sys/kernel/notes)" == "3759f7b906d6948f7f75cb98eb89795d8f253059f3a4fdbc7714e61b9efd55ba  /sys/kernel/notes" ]] ||
   fail "unexpected Apple Linux Dev kernel"
[[ /proc/self/ns/net -ef /proc/1/ns/net && /proc/self/ns/mnt -ef /proc/1/ns/mnt ]] ||
   fail "start in the guest init namespaces"

# No re-entry flag. The private mount and devices die with the inner command.
exec timeout --kill-after=10s 180s unshare --mount --net --propagation private -- bash -euo pipefail -c '
   [[ ! /proc/self/ns/net -ef /proc/1/ns/net && ! /proc/self/ns/mnt -ef /proc/1/ns/mnt &&
      "$(findmnt -n -o PROPAGATION --target /sys/fs/bpf)" == private ]] || exit 1
   mount -t bpf bpf /sys/fs/bpf
   [[ "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)" == bpf &&
      "$(stat -c %d /sys/fs/bpf)" != "$(stat -c %d /proc/1/root/sys/fs/bpf)" ]] || exit 1
   export PRODIGY_DEV_MODE=1
   exec "$1"
' bash "$1"
