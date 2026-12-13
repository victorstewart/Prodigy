#!/usr/bin/env bash
set -euo pipefail

unit="${1:-}"

if [[ -z "${unit}" || ! -x "${unit}" ]]
then
   echo "usage: $0 /path/to/prodigy_switchboard_whitehole_unit [unit arguments...]" >&2
   exit 2
fi
shift

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: switchboard whitehole unit isolation requires root"
   exit 77
fi

if [[ "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != 1 ]]
then
   echo "SKIP: switchboard whitehole unit loads BPF programs; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated Linux guest"
   exit 77
fi

for command in find findmnt ip mount pgrep readlink umount unshare
do
   if ! command -v "${command}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${command}"
      exit 77
   fi
done

# Another session's Mothership or VDC owns the guest: that is a busy host, not
# a whitehole failure.  Refuse before any namespace or BPF work and skip.
if pgrep -x 'mothership|prodigy|prodigy-dns-res' >/dev/null 2>&1
then
   echo "SKIP: switchboard whitehole unit requires exclusive guest ownership; a Mothership or VDC is running"
   exit 77
fi

if [[ "${PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED:-0}" != 1 ]]
then
   exec env \
      PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED=1 \
      PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
      PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)" \
      PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_BPFFS="$(findmnt -n -o MAJ:MIN --target /sys/fs/bpf)" \
      unshare --mount --net --propagation private -- bash "$0" "${unit}" "$@"
fi

if [[ "$(readlink /proc/self/ns/net)" == "${PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_NETNS:-}" ||
      "$(readlink /proc/self/ns/mnt)" == "${PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_MNTNS:-}" ]]
then
   echo "FAIL: switchboard whitehole unit namespace isolation was not established" >&2
   exit 1
fi

mount -t bpf bpf /sys/fs/bpf
cleanup()
{
   ip link delete pwhsyn0 >/dev/null 2>&1 || true
   ip link delete pwhgso0 >/dev/null 2>&1 || true
   ip link delete pwhrly0 >/dev/null 2>&1 || true
   ip link delete pwhhst0 >/dev/null 2>&1 || true
   ip link delete pwhnk0 >/dev/null 2>&1 || true
   umount /sys/fs/bpf >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ "$(findmnt -n -o MAJ:MIN --target /sys/fs/bpf)" == "${PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_BPFFS:-}" ]]
then
   echo "FAIL: switchboard whitehole unit did not receive a private bpffs" >&2
   exit 1
fi

if [[ -n "$(find /sys/fs/bpf -mindepth 1 -maxdepth 1 -print -quit)" ]]
then
   echo "FAIL: switchboard whitehole unit private bpffs is not empty" >&2
   exit 1
fi

# Real socket lookup coverage is confined to this already-private netns.  Keep
# loopback local and make an unresolved veth peer so TCP remains SYN_SENT.
ip link set lo up
ip link add pwhsyn0 type veth peer name pwhsink0
ip addr add 198.18.0.1/24 dev pwhsyn0
ip link set pwhsyn0 up
ip link set pwhsink0 up

# Remote public ingress GRO coverage: a GSO frame crosses into pwhgso1, whose
# single-segment GSO budget makes the kernel software-segment the program's
# redirected tunnel output back onto pwhgso0.  The unit counts every frame
# that arrives on pwhgso0, so the pair must carry nothing but that output:
# without a link-local address the kernel sends no DAD, router solicitation
# or MLD report across the pair at a time that races the capture window.
ip link add pwhgso0 type veth peer name pwhgso1
ip link set pwhgso0 addrgenmode none
ip link set pwhgso1 addrgenmode none
ip link set pwhgso1 gso_max_segs 1
ip link set pwhgso0 up
ip link set pwhgso1 up

# Prefix-owner GRO coverage: a burst of wire packets, plain or IPv6-in-IPv6,
# crosses into pwhrly1, whose GRO merges it into one super-packet (the flush
# timeout keeps the merge open across NAPI polls; pwhrly0 has TSO off, or veth
# would bypass GRO). Host ingress either relays
# it back out of pwhrly1 once as a GRE wormhole tunnel or refuses it; the
# single-segment GSO budget with transmit checksumming off makes the kernel
# segment and checksum any relayed output in software before pwhrly0 reads it.
#
# Host-stack coverage: a TCP socket on pwhhst1 sends to the routable through a
# route whose 1448-byte MTU fills the public budget. Transmit checksumming off
# also turns off every segmentation offload, so host egress's GRE output is
# segmented in software before pwhhst0 reads it. Neither pair carries anything
# else: no link-local addresses, a no-DAD source and a permanent neighbour.
if command -v ethtool >/dev/null 2>&1
then
   ip link add pwhrly0 type veth peer name pwhrly1
   ip link set pwhrly0 addrgenmode none
   ip link set pwhrly1 addrgenmode none
   ip link set pwhrly1 gso_max_segs 1
   ip link set pwhrly0 up
   ip link set pwhrly1 up
   ethtool -K pwhrly1 gro on tx off >/dev/null
   # veth hands a frame to the peer's GRO only when the sending end cannot
   # emit TSO itself (veth_skb_is_eligible_for_gro()).
   ethtool -K pwhrly0 tso off >/dev/null
   # /sys belongs to the parent namespace; read this one's links privately.
   relay_sysfs="$(mktemp -d)"
   mount -t sysfs sysfs "${relay_sysfs}"
   echo 20000000 > "${relay_sysfs}/class/net/pwhrly1/gro_flush_timeout"
   umount "${relay_sysfs}"
   rmdir "${relay_sysfs}"

   ip link add pwhhst0 type veth peer name pwhhst1
   ip link set pwhhst0 addrgenmode none
   ip link set pwhhst1 addrgenmode none
   ip link set pwhhst0 up
   ip link set pwhhst1 up
   ethtool -K pwhhst1 tx off >/dev/null
   ip -6 addr add 2602:fac0:0:12ab:34cd::b/128 dev pwhhst1 nodad
   ip -6 route add 2602:fac0:0:12ab:34cd::3/128 dev pwhhst1 mtu 1448
   ip -6 neigh replace 2602:fac0:0:12ab:34cd::3 lladdr "$(ip -br link show pwhhst0 | awk '{print $3}')" dev pwhhst1 nud permanent
   # ::4's route ends with no MTU, as a machine's routes to routable addresses
   # have in production: its socket then sizes segments for the 1500-byte
   # device and must learn the wormhole budget from host egress's Packet Too
   # Big. It starts at the IPv6 minimum only so the unit's repaired socket can
   # resynchronise its MSS when the unit lifts it.
   ip -6 route add 2602:fac0:0:12ab:34cd::4/128 dev pwhhst1 mtu 1280
   ip -6 neigh replace 2602:fac0:0:12ab:34cd::4 lladdr "$(ip -br link show pwhhst0 | awk '{print $3}')" dev pwhhst1 nud permanent
else
   echo "SKIP: owner relay and host-stack GRO coverage needs ethtool"
fi

# Container egress segment-train coverage: an L3 netkit pair shaped like
# Neuron's container pair (9000-byte MTU, single-segment GSO budget on the
# container peer). The unit attaches ct_egress as BPF_NETKIT_PEER, sends
# UDP_SEGMENT trains from pwhnk1 and counts what reaches pwhnk0.
ip link add pwhnk0 type netkit mode l3 peer name pwhnk1
ip link set pwhnk0 addrgenmode none
ip link set pwhnk1 addrgenmode none
ip link set pwhnk0 mtu 9000 gso_max_size 9000 gso_max_segs 1
ip link set pwhnk1 mtu 9000 gso_max_size 9000 gso_max_segs 1
ip link set pwhnk0 up
ip link set pwhnk1 up

"${unit}" "$@"
