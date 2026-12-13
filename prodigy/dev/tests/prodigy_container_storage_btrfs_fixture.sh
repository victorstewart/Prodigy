#!/usr/bin/env bash
# Runs a unit's real-Btrfs fixture on a private loop-mounted Btrfs image.
# The mount exists only in a private mount namespace, and the loop device is
# released when it is unmounted. With --containers the image is mounted at
# /containers inside that namespace, first as a native Btrfs root and then as
# a child subvolume bound there, the layout of a test-cluster machine.
# Privileged: only as root on a disposable Linux guest or sacrificial host.
set -euo pipefail

unit="${1:-}"
if [[ ! -x "${unit}" || ( $# != 1 && ( $# != 2 || ( "${2:-}" != --split-receive && "${2:-}" != --containers ) ) ) ]]
then
   echo "usage: $0 /path/to/unit [--split-receive|--containers]" >&2
   exit 2
fi
marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
if [[ "$(uname -s)" != Linux || "${EUID}" -ne 0 ]] || ! command -v mkfs.btrfs >/dev/null || ! command -v btrfs >/dev/null ||
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" != apple-container && "$(cat "${marker}" 2>/dev/null)" != prodigy-disposable-linux-v1 ]]
then
   echo "SKIP: the Btrfs ownership fixture needs root inside a disposable Linux boundary"
   exit 77
fi

run_fixture()
{
   local dir="$1"
   shift
   truncate -s 1G "$dir/fixture.btrfs"
   mkfs.btrfs -q -f "$dir/fixture.btrfs"
   mkdir "$dir/mount"
   unshare --mount --propagation private -- bash -c '
      set -euo pipefail
      if (( $# == 3 )); then original=$(stat -c %d:%i "$1/mount"); fi
      mount -o loop "$1/fixture.btrfs" "$1/mount"
      status=0
      "$2" "$1/mount" "${@:3}" || status=$?
      umount "$1/mount"
      if (( $# == 3 )); then
         restored=$(stat -c %d:%i "$1/mount")
         [[ -n "$original" && "$original" == "$restored" ]] || exit 1
         echo "STORAGE_BTRFS stage=${3#--} complete status=$status" >&2
      fi
      exit "$status"
   ' _ "$dir" "$unit" "$@"
}

# The unit sees /containers as either the filesystem's top level or a child
# subvolume. Nothing outside this mount namespace sees either mount.
run_containers_fixture()
{
   local dir="$1" layout="$2"
   truncate -s 2G "$dir/fixture.btrfs"
   mkfs.btrfs -q -f "$dir/fixture.btrfs"
   mkdir "$dir/mount"
   unshare --mount --propagation private -- bash -c '
      set -euo pipefail
      mount -o loop "$1/fixture.btrfs" "$1/mount"
      if [[ "$3" == child ]]; then
         btrfs subvolume create "$1/mount/machine" >/dev/null
         mount --bind "$1/mount/machine" /containers
      else
         mount --bind "$1/mount" /containers
      fi
      [[ "$(stat -f -c %T /containers)" == btrfs ]]
      status=0
      PRODIGY_TEST_ONLY=btrfs-image-install "$2" || status=$?
      umount /containers
      umount "$1/mount"
      echo "STORAGE_BTRFS stage=containers-$3 complete status=$status" >&2
      exit "$status"
   ' _ "$dir" "$unit" "$layout"
}

work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
if [[ "${2:-}" == --containers ]]; then
   [[ -d /containers && ! -L /containers ]] || { echo "SKIP: no /containers mount point to cover privately"; exit 77; }
   trap 'rc=$?; rm -rf -- "${work}"; if (( rc == 77 )); then exit 1; fi' EXIT
   for layout in native child; do
      echo "STORAGE_BTRFS stage=containers-$layout start" >&2
      mkdir "$work/$layout"
      run_containers_fixture "$work/$layout" "$layout"
   done
elif (( $# == 1 )); then
   run_fixture "$work"
else
   # Only the initial disposable-boundary check may skip the split fixture.
   trap 'rc=$?; rm -rf -- "${work}"; if (( rc == 77 )); then exit 1; fi' EXIT
   for stage in receive-only swap-ownership; do
      echo "STORAGE_BTRFS stage=$stage start" >&2
      mkdir "$work/$stage"
      run_fixture "$work/$stage" "--$stage"
   done
fi
