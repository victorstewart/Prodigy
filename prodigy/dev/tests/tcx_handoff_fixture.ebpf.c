// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Two programs in one object share one mutable map. Ignore unrelated veth
// traffic so the test can verify the exact update performed by each program.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} handoff_packets SEC(".maps");

static __always_inline int count_marker(struct __sk_buff *packet, __u32 increment)
{
  if (packet->protocol == bpf_htons(0x88b5))
  {
    __u32 key = 0;
    __u32 *count = bpf_map_lookup_elem(&handoff_packets, &key);
    if (count) __sync_fetch_and_add(count, increment);
  }
  return TCX_NEXT;
}

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, __u32);
#ifdef HANDOFF_NEXT
  __type(value, __u64);
#else
  __type(value, __u32);
#endif
} handoff_policy SEC(".maps");

static __always_inline __u32 policy_increment(void)
{
  __u32 key = 0;
  typeof(*handoff_policy.value) *value = bpf_map_lookup_elem(&handoff_policy, &key);
  return value ? *value : 0;
}

#ifdef HANDOFF_NEXT
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} generation_hits SEC(".maps");

SEC("tcx/ingress") int before(struct __sk_buff *packet)
{
  __u32 key = 0;
  __u32 *hits = bpf_map_lookup_elem(&generation_hits, &key);
  if (hits) __sync_fetch_and_add(hits, 1);
  return count_marker(packet, 3 + policy_increment());
}
#else
SEC("tcx/ingress") int before(struct __sk_buff *packet) { return count_marker(packet, 1 + policy_increment()); }
#endif
SEC("tcx/ingress") int after(struct __sk_buff *packet) { return count_marker(packet, 2); }
SEC("tcx/egress") int egress_before(struct __sk_buff *packet) { return count_marker(packet, 100); }
SEC("tcx/egress") int egress_after(struct __sk_buff *packet) { return count_marker(packet, 200); }
SEC("netkit/primary") int primary_before(struct __sk_buff *packet) { (void)count_marker(packet, 1000); return TCX_NEXT; } // NETKIT_NEXT == TCX_NEXT == -1
SEC("netkit/primary") int primary_after(struct __sk_buff *packet) { (void)count_marker(packet, 2000); return TCX_NEXT; } // NETKIT_NEXT == TCX_NEXT == -1
SEC("netkit/peer") int peer_before(struct __sk_buff *packet) { (void)count_marker(packet, 10000); return TCX_NEXT; } // NETKIT_NEXT == TCX_NEXT == -1
SEC("netkit/peer") int peer_after(struct __sk_buff *packet) { (void)count_marker(packet, 20000); return TCX_NEXT; } // NETKIT_NEXT == TCX_NEXT == -1

static __always_inline int count_xdp_marker(struct xdp_md *packet, __u32 increment)
{
  const unsigned char *data = (const unsigned char *)(long)packet->data;
  const unsigned char *end = (const unsigned char *)(long)packet->data_end;
  if (data + 14 <= end && data[12] == 0x88 && data[13] == 0xb5)
  {
    __u32 key = 0;
    __u32 *count = bpf_map_lookup_elem(&handoff_packets, &key);
    if (count) __sync_fetch_and_add(count, increment);
  }
  return XDP_PASS;
}

SEC("xdp") int xdp_before(struct xdp_md *packet) { return count_xdp_marker(packet, 10); }
SEC("xdp") int xdp_after(struct xdp_md *packet) { return count_xdp_marker(packet, 20); }

char LICENSE[] SEC("license") = "GPL";
