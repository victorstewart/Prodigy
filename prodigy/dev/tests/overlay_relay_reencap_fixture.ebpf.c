// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// One skb's journey through a singleMachine prefix owner's portal relay, in a
// single program run so the kernel's skb->encapsulation bit survives between
// steps the way it survives veth forwarding and GRO between machines:
//   1. a sibling's hosted-ingress route wraps the packet in IPv6 to the owner;
//   2. the owner decapsulates it exactly as maybe_decap_overlay_packet() does;
//   3. the owner's portal sends it on with the wormhole provenance header to
//      the serving machine through switchboardEncapWormholeSKB().
// BPF_PROG_TEST_RUN builds a fresh skb, so only a chained run reproduces the
// encapsulation state the owner really receives.
#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>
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

char LICENSE[] SEC("license") = "GPL";
