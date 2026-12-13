#pragma once

#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/overlay.routing.h>
#include <switchboard/kernel/packet.too.big.h>
#include <switchboard/kernel/services.h>

__attribute__((__always_inline__)) static inline bool switchboardEncapSKBV6Internal(struct __sk_buff *skb,
                                                                                    __u16 inner_packet_len,
                                                                                    __u8 inner_proto,
                                                                                    const struct switchboard_overlay_machine_route *route,
                                                                                    const struct switchboard_wormhole_overlay_header *wormhole)
{
  // Route action 2 is retired; any action above GATEWAY_MAC fails closed
  // before the packet is modified.
  if (route == NULL || route->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 ||
      route->use_gateway_mac > SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC)
  {
    return false;
  }

  // NETKIT_L3 skb overlay growth preserves the transport payload but can
  // leave the first inner L3 header bytes zeroed. Snapshot the inner header
  // and restore it after outer-header insertion so host ingress can still
  // route by the destination container subnet.
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;
  struct ipv6hdr inner6 = {};
  struct iphdr inner4 = {};

  if ((void *)(eth + 1) > data_end)
  {
    return false;
  }

  if (inner_proto == IPPROTO_IPV6)
  {
    struct ipv6hdr *originalInner6 = (struct ipv6hdr *)(eth + 1);
    if ((void *)(originalInner6 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(&inner6, originalInner6, sizeof(inner6));
  }
  else if (inner_proto == IPPROTO_IPIP)
  {
    struct iphdr *originalInner4 = (struct iphdr *)(eth + 1);
    if ((void *)(originalInner4 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(&inner4, originalInner4, sizeof(inner4));
  }
  else
  {
    return false;
  }

  __u32 provenanceBytes = wormhole == NULL ? 0u : sizeof(*wormhole);
  __u8 innerTransport = inner_proto == IPPROTO_IPV6 ? inner6.nexthdr : inner4.protocol;
  __u64 encapFlags = switchboardOverlayEncapAdjustRoomFlagsIPv6() |
                     switchboardOverlayEncapOffloadFlags(skb->gso_size != 0, wormhole != NULL, innerTransport);
  if (bpf_skb_adjust_room(skb, (__s32)(sizeof(struct ipv6hdr) + provenanceBytes), BPF_ADJ_ROOM_NET, encapFlags))
  {
    return false;
  }

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);

  if ((void *)(eth + 1) > data_end || (void *)(ip6h + 1) > data_end)
  {
    return false;
  }

  if (inner_proto == IPPROTO_IPV6)
  {
    struct ipv6hdr *restoredInner6 = (void *)((__u8 *)(ip6h + 1) + provenanceBytes);
    if ((void *)(restoredInner6 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(restoredInner6, &inner6, sizeof(inner6));
  }
  else
  {
    struct iphdr *restoredInner4 = (void *)((__u8 *)(ip6h + 1) + provenanceBytes);
    if ((void *)(restoredInner4 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(restoredInner4, &inner4, sizeof(inner4));
  }

  eth->h_proto = BE_ETH_P_IPV6;
  ip6h->priority = 0;
  ip6h->version = 6;
  bpf_memset(ip6h->flow_lbl, 0, sizeof(ip6h->flow_lbl));
  ip6h->payload_len = bpf_htons((__u16)(inner_packet_len + provenanceBytes));
  ip6h->nexthdr = wormhole == NULL ? inner_proto : IPPROTO_GRE;
  ip6h->hop_limit = 64;
  bpf_memcpy(ip6h->saddr.s6_addr, route->source6, sizeof(route->source6));
  bpf_memcpy(ip6h->daddr.s6_addr, route->next_hop6, sizeof(route->next_hop6));

  if (wormhole != NULL)
  {
    struct switchboard_wormhole_overlay_header *installed = (void *)(ip6h + 1);
    if ((void *)(installed + 1) > data_end)
    {
      return false;
    }
    bpf_memcpy(installed, wormhole, sizeof(*installed));
  }

  if (route->use_gateway_mac == SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC)
  {
    return from_us_to_gateway(eth);
  }

  return from_us_to_overlay_next_hop(eth, route->next_hop_mac);
}

__attribute__((__always_inline__)) static inline bool switchboardEncapSKBV6(struct __sk_buff *skb,
                                                                            __u16 inner_packet_len,
                                                                            __u8 inner_proto,
                                                                            const struct switchboard_overlay_machine_route *route)
{
  return switchboardEncapSKBV6Internal(skb, inner_packet_len, inner_proto, route, NULL);
}

__attribute__((__always_inline__)) static inline bool switchboardEncapSKBV4Internal(struct __sk_buff *skb,
                                                                                    __u16 inner_packet_len,
                                                                                    __u8 inner_proto,
                                                                                    const struct switchboard_overlay_machine_route *route,
                                                                                    const struct switchboard_wormhole_overlay_header *wormhole)
{
  // Route action 2 is retired; any action above GATEWAY_MAC fails closed
  // before the packet is modified.
  if (route == NULL || route->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4 ||
      route->use_gateway_mac > SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC)
  {
    return false;
  }

  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;
  struct ipv6hdr inner6 = {};
  struct iphdr inner4 = {};

  if ((void *)(eth + 1) > data_end)
  {
    return false;
  }

  if (inner_proto == IPPROTO_IPV6)
  {
    struct ipv6hdr *originalInner6 = (struct ipv6hdr *)(eth + 1);
    if ((void *)(originalInner6 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(&inner6, originalInner6, sizeof(inner6));
  }
  else if (inner_proto == IPPROTO_IPIP)
  {
    struct iphdr *originalInner4 = (struct iphdr *)(eth + 1);
    if ((void *)(originalInner4 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(&inner4, originalInner4, sizeof(inner4));
  }
  else
  {
    return false;
  }

  __u32 provenanceBytes = wormhole == NULL ? 0u : sizeof(*wormhole);
  __u8 innerTransport = inner_proto == IPPROTO_IPV6 ? inner6.nexthdr : inner4.protocol;
  __u64 encapFlags = switchboardOverlayEncapAdjustRoomFlagsIPv4() |
                     switchboardOverlayEncapOffloadFlags(skb->gso_size != 0, wormhole != NULL, innerTransport);
  if (bpf_skb_adjust_room(skb, (__s32)(sizeof(struct iphdr) + provenanceBytes), BPF_ADJ_ROOM_NET, encapFlags))
  {
    return false;
  }

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  struct iphdr *iph = (struct iphdr *)(eth + 1);

  if ((void *)(eth + 1) > data_end || (void *)(iph + 1) > data_end)
  {
    return false;
  }

  if (inner_proto == IPPROTO_IPV6)
  {
    struct ipv6hdr *restoredInner6 = (void *)((__u8 *)(iph + 1) + provenanceBytes);
    if ((void *)(restoredInner6 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(restoredInner6, &inner6, sizeof(inner6));
  }
  else
  {
    struct iphdr *restoredInner4 = (void *)((__u8 *)(iph + 1) + provenanceBytes);
    if ((void *)(restoredInner4 + 1) > data_end)
    {
      return false;
    }

    bpf_memcpy(restoredInner4, &inner4, sizeof(inner4));
  }

  eth->h_proto = BE_ETH_P_IP;
  iph->version = 4;
  iph->ihl = 5;
  iph->tos = 0;
  iph->tot_len = bpf_htons((__u16)(inner_packet_len + sizeof(struct iphdr) + provenanceBytes));
  iph->id = 0;
  iph->frag_off = 0;
  iph->ttl = 64;
  iph->protocol = wormhole == NULL ? inner_proto : IPPROTO_GRE;
  iph->check = 0;
  iph->saddr = route->source4;
  iph->daddr = route->next_hop4;

  if (wormhole != NULL)
  {
    struct switchboard_wormhole_overlay_header *installed = (void *)(iph + 1);
    if ((void *)(installed + 1) > data_end)
    {
      return false;
    }
    bpf_memcpy(installed, wormhole, sizeof(*installed));
  }

  __u64 csum = 0;
  ipv4_csum_inline(iph, &csum);
  iph->check = (__u16)csum;

  if (route->use_gateway_mac == SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC)
  {
    return from_us_to_gateway(eth);
  }

  return from_us_to_overlay_next_hop(eth, route->next_hop_mac);
}

__attribute__((__always_inline__)) static inline bool switchboardEncapSKBV4(struct __sk_buff *skb,
                                                                            __u16 inner_packet_len,
                                                                            __u8 inner_proto,
                                                                            const struct switchboard_overlay_machine_route *route)
{
  return switchboardEncapSKBV4Internal(skb, inner_packet_len, inner_proto, route, NULL);
}

// The L3 length of the largest packet this skb becomes on the wire. A GRO or
// TSO super-packet is measured per segment (headers plus gso_size), never by
// its aggregate skb->len. Unparsable GSO headers fail closed.
__attribute__((__always_inline__)) static inline bool switchboardSKBLargestL3Packet(struct __sk_buff *skb, __u32 l3Offset, __u32 *l3Bytes)
{
  if (skb == NULL || l3Bytes == NULL || skb->len <= l3Offset)
  {
    return false;
  }

  __u32 total = skb->len - l3Offset;
  __u32 gsoSize = skb->gso_size;
  if (gsoSize == 0)
  {
    *l3Bytes = total;
    return true;
  }

  __u8 version = 0;
  if (bpf_skb_load_bytes(skb, l3Offset, &version, sizeof(version)) != 0)
  {
    return false;
  }

  __u32 l3HeaderBytes = 0;
  __u8 transport = 0;
  if ((version >> 4) == 6)
  {
    struct ipv6hdr ip6 = {};
    if (bpf_skb_load_bytes(skb, l3Offset, &ip6, sizeof(ip6)) != 0)
    {
      return false;
    }
    l3HeaderBytes = sizeof(ip6);
    transport = ip6.nexthdr;
  }
  else if ((version >> 4) == 4)
  {
    struct iphdr ip4 = {};
    if (bpf_skb_load_bytes(skb, l3Offset, &ip4, sizeof(ip4)) != 0)
    {
      return false;
    }
    l3HeaderBytes = (__u32)ip4.ihl * 4u;
    transport = ip4.protocol;
    if (l3HeaderBytes < sizeof(ip4))
    {
      return false;
    }
  }
  else
  {
    return false;
  }

  __u32 l4HeaderBytes = 0;
  if (transport == IPPROTO_TCP)
  {
    struct tcphdr tcp = {};
    if (bpf_skb_load_bytes(skb, l3Offset + l3HeaderBytes, &tcp, sizeof(tcp)) != 0)
    {
      return false;
    }
    l4HeaderBytes = (__u32)tcp.doff * 4u;
    if (l4HeaderBytes < sizeof(tcp))
    {
      return false;
    }
  }
  else if (transport == IPPROTO_UDP)
  {
    l4HeaderBytes = sizeof(struct udphdr);
  }
  else
  {
    return false;
  }

  *l3Bytes = switchboardPacketBudgetLargestL3Packet(total, l3HeaderBytes, l4HeaderBytes, gsoSize);
  return true;
}

__attribute__((__always_inline__)) static inline bool switchboardEncapWormholeSKB(struct __sk_buff *skb,
                                                                                  __u16 inner_packet_len,
                                                                                  __u8 inner_proto,
                                                                                  const struct switchboard_overlay_machine_route *route,
                                                                                  const struct container_id *containerID)
{
  struct switchboard_wormhole_overlay_header wormhole = {};
  switchboardBuildWormholeOverlayHeader(&wormhole, containerID, inner_proto == IPPROTO_IPV6);
  if (switchboardWormholeOverlayHeaderValid(&wormhole) == false)
  {
    return false;
  }
  if (route == NULL)
  {
    return false;
  }
  if (route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6)
  {
    return switchboardEncapSKBV6Internal(skb, inner_packet_len, inner_proto, route, &wormhole);
  }
  if (route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4)
  {
    return switchboardEncapSKBV4Internal(skb, inner_packet_len, inner_proto, route, &wormhole);
  }
  return false;
}

// The MTU of the device this host program is attached to, written by the
// program's owner at attach. bpf_check_mtu would read it, but that helper is
// GPL-only. Zero leaves hosted ingress unchecked, as it was before the owner
// wrote it.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} sb_dev_mtu SEC(".maps");

// Hosted ingress wraps the whole packet in one more IPv6 (40) or IPv4 (20)
// header toward the prefix owner, out of the device this program is attached
// to. A packet, or any segment of a GSO packet, that the envelope would push
// past that device's MTU is refused with Packet Too Big (or Fragmentation
// Needed) carrying the MTU that leaves room. Otherwise a single packet fails
// encapsulation and a GSO segment is lost on the wire, both uncounted and
// unanswered.
__attribute__((__always_inline__)) static inline bool switchboardHostedIngressFits(struct __sk_buff *skb,
                                                                                    const struct switchboard_overlay_machine_route *route,
                                                                                    int tooBigDelivery,
                                                                                    bool isIPv6,
                                                                                    int *action)
{
  if (tooBigDelivery == SWITCHBOARD_TOO_BIG_UNCHECKED)
  {
    return true;
  }
  __u32 zero = 0;
  const __u32 *configuredMTU = bpf_map_lookup_elem(&sb_dev_mtu, &zero);
  const __u32 deviceMTU = configuredMTU != NULL ? *configuredMTU : 0;
  if (deviceMTU == 0)
  {
    return true;
  }
  const __u32 added = route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
  __u32 largestPacket = 0;
  if (deviceMTU <= added || switchboardSKBLargestL3Packet(skb, sizeof(struct ethhdr), &largestPacket) == false)
  {
    switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
    *action = TC_ACT_SHOT;
    return false;
  }
  if (largestPacket <= deviceMTU - added)
  {
    return true;
  }
  *action = switchboardRefuseOversizedSKB(skb, isIPv6, deviceMTU - added, tooBigDelivery);
  return false;
}

__attribute__((__always_inline__)) static inline bool switchboardMaybeRouteHostedIngressIPv4(struct __sk_buff *skb, struct ethhdr *eth, void *data_end, int *action, int tooBigDelivery)
{
  if (action == NULL)
  {
    return false;
  }

  struct iphdr *iph = (struct iphdr *)(eth + 1);
  if ((void *)(iph + 1) > data_end)
  {
    *action = TC_ACT_SHOT;
    return true;
  }

  __u32 machine_fragment = 0;
  if (lookupHostedIngressMachineFragmentIPv4(iph->daddr, &machine_fragment) == false)
  {
    return false;
  }

  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(machine_fragment);
  if (route == NULL)
  {
    *action = TC_ACT_SHOT;
    return true;
  }

  if (switchboardHostedIngressFits(skb, route, tooBigDelivery, false, action) == false)
  {
    return true;
  }

  __u16 inner_packet_len = (__u16)(skb->len - sizeof(struct ethhdr));
  if (switchboardEncapSKBV6(skb, inner_packet_len, IPPROTO_IPIP, route) || switchboardEncapSKBV4(skb, inner_packet_len, IPPROTO_IPIP, route))
  {
    *action = TC_ACT_OK;
    return true;
  }

  *action = TC_ACT_SHOT;
  return true;
}

__attribute__((__always_inline__)) static inline bool switchboardMaybeRouteHostedIngressIPv6(struct __sk_buff *skb, struct ethhdr *eth, void *data_end, int *action, int tooBigDelivery)
{
  if (action == NULL)
  {
    return false;
  }

  struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
  if ((void *)(ip6h + 1) > data_end)
  {
    *action = TC_ACT_SHOT;
    return true;
  }

  __u32 machine_fragment = 0;
  if (lookupHostedIngressMachineFragmentIPv6(ip6h->daddr.s6_addr32, &machine_fragment) == false)
  {
    return false;
  }

  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(machine_fragment);
  if (route == NULL)
  {
    *action = TC_ACT_SHOT;
    return true;
  }

  if (switchboardHostedIngressFits(skb, route, tooBigDelivery, true, action) == false)
  {
    return true;
  }

  __u16 inner_packet_len = (__u16)(skb->len - sizeof(struct ethhdr));
  if (switchboardEncapSKBV6(skb, inner_packet_len, IPPROTO_IPV6, route) || switchboardEncapSKBV4(skb, inner_packet_len, IPPROTO_IPV6, route))
  {
    *action = TC_ACT_OK;
    return true;
  }

  *action = TC_ACT_SHOT;
  return true;
}
