// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// relay_reencap runs one skb through a would-be prefix-owner relay in a single
// program run, so the kernel's tunnel state survives between steps the way it
// survives veth forwarding and GRO between machines:
//   1. a sibling's hosted-ingress route wraps the packet in IPv6 to the owner;
//   2. the owner decapsulates it exactly as maybe_decap_overlay_packet() does;
//   3. the owner tries to send it on with the wormhole provenance header to
//      the serving machine through switchboardEncapWormholeSKB().
// Below Linux 7.3 step 2 leaves skb->encapsulation set, so step 3 fails with
// -EALREADY. That is why an owner refuses to relay a decapsulated packet and
// senders encapsulate straight to the serving machine instead.
// BPF_PROG_TEST_RUN builds a fresh skb, so only a chained run reproduces the
// encapsulation state the owner really receives.
//
// relay_gso_obs records, at a TCX hook, the kernel tunnel state of each
// GSO super-packet it sees: what the kernel's segmenter will read.
#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>
#include <bpf/bpf_core_read.h>
#include <switchboard/common/checksum.h>
#include <switchboard/common/constants.h>
#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/services.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/kernel/overlay.encap.h>

enum {
  RELAY_FIXTURE_DELIVERED = 1,
  RELAY_FIXTURE_SIBLING_ENCAP_FAILED = 10,
  RELAY_FIXTURE_OWNER_DECAP_FAILED = 11,
  RELAY_FIXTURE_OWNER_RELAY_FAILED = 12,
};

// The kernel fields the GRE segmenter reads (net/ipv4/gre_offload.c
// gre_gso_segment(): tnl_hlen = inner_mac_header - transport_header), resolved
// against the running kernel's BTF.
struct sk_buff___relay {
  unsigned char *head;
  unsigned int end;
  __u16 inner_transport_header;
  __u16 inner_network_header;
  __u16 inner_mac_header;
  __u16 transport_header;
  __u16 network_header;
  __u16 mac_header;
  __u8 encapsulation : 1;
} __attribute__((preserve_access_index));

struct skb_shared_info___relay {
  unsigned int gso_type;
} __attribute__((preserve_access_index));

extern void *bpf_cast_to_kern_ctx(void *obj) __ksym;

struct relay_tunnel_state {
  __u32 encapsulation;
  __u32 gso_type;
  __s32 mac_to_network;
  __s32 network_to_transport;
  __s32 transport_to_inner_mac;
  __s32 inner_mac_to_inner_network;
};

__attribute__((__always_inline__)) static inline void readRelayTunnelState(struct __sk_buff *ctx, struct relay_tunnel_state *state)
{
  struct sk_buff___relay *skb = bpf_cast_to_kern_ctx(ctx);
  unsigned char *head = NULL;
  unsigned int end = 0;
  __u16 mac = 0, network = 0, transport = 0, innerMac = 0, innerNetwork = 0;
  bpf_core_read(&head, sizeof(head), &skb->head);
  bpf_core_read(&end, sizeof(end), &skb->end);
  bpf_core_read(&mac, sizeof(mac), &skb->mac_header);
  bpf_core_read(&network, sizeof(network), &skb->network_header);
  bpf_core_read(&transport, sizeof(transport), &skb->transport_header);
  bpf_core_read(&innerMac, sizeof(innerMac), &skb->inner_mac_header);
  bpf_core_read(&innerNetwork, sizeof(innerNetwork), &skb->inner_network_header);
  state->encapsulation = (__u32)BPF_CORE_READ_BITFIELD_PROBED(skb, encapsulation);
  struct skb_shared_info___relay *shinfo = (void *)(head + end);
  bpf_core_read(&state->gso_type, sizeof(state->gso_type), &shinfo->gso_type);
  state->mac_to_network = (__s32)network - (__s32)mac;
  state->network_to_transport = (__s32)transport - (__s32)network;
  state->transport_to_inner_mac = (__s32)innerMac - (__s32)transport;
  state->inner_mac_to_inner_network = (__s32)innerNetwork - (__s32)innerMac;
}

SEC("tc")
int relay_reencap(struct __sk_buff *skb)
{
  struct switchboard_overlay_machine_route toOwner = {
      .family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6,
      .use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC,
      .next_hop_mac = {0x02, 0, 0, 0, 0, 0x0b},
      .next_hop6 = {0xfd, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b},
      .source6 = {0xfd, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a},
  };
  struct switchboard_overlay_machine_route toServer = {
      .family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6,
      .use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC,
      .next_hop_mac = {0x02, 0, 0, 0, 0, 0x0c},
      .next_hop6 = {0xfd, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c},
      .source6 = {0xfd, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b},
  };
  struct container_id server = {.value = {0x01, 0x00, 0x00, 0x0c, 0x07}, .hasID = true};

  if (skb->len <= sizeof(struct ethhdr) || skb->len - sizeof(struct ethhdr) > 0xffffu ||
      switchboardEncapSKBV6(skb, (__u16)(skb->len - sizeof(struct ethhdr)), IPPROTO_IPV6, &toOwner) == false)
  {
    return RELAY_FIXTURE_SIBLING_ENCAP_FAILED;
  }

  if (bpf_skb_adjust_room(skb,
                          -(__s32)sizeof(struct ipv6hdr),
                          BPF_ADJ_ROOM_MAC,
                          switchboardAdjustRoomPreserveOffloadFlags() | BPF_F_ADJ_ROOM_DECAP_L3_IPV6) != 0)
  {
    return RELAY_FIXTURE_OWNER_DECAP_FAILED;
  }

  if (skb->len <= sizeof(struct ethhdr) || skb->len - sizeof(struct ethhdr) > 0xffffu ||
      switchboardEncapWormholeSKB(skb, (__u16)(skb->len - sizeof(struct ethhdr)), IPPROTO_IPV6, &toServer, &server) == false)
  {
    return RELAY_FIXTURE_OWNER_RELAY_FAILED;
  }

  return RELAY_FIXTURE_DELIVERED;
}

struct relay_gso_observation {
  __u32 superPackets;
  __u32 gsoSize;
  __u32 len;
  struct relay_tunnel_state state;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct relay_gso_observation);
} relay_gso_seen SEC(".maps");

SEC("tc")
int relay_gso_obs(struct __sk_buff *skb)
{
  __u32 zero = 0;
  struct relay_gso_observation *seen = bpf_map_lookup_elem(&relay_gso_seen, &zero);
  if (seen != NULL && skb->gso_size != 0)
  {
    seen->superPackets += 1;
    seen->gsoSize = skb->gso_size;
    seen->len = skb->len;
    readRelayTunnelState(skb, &seen->state);
  }
  return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
