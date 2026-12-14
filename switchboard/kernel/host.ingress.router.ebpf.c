#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>

#include <switchboard/common/checksum.h>
#include <switchboard/common/constants.h>
#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/services.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/kernel/layer4.h>
#include <switchboard/kernel/overlay.encap.h>
#include <switchboard/kernel/overlay.ingress.auth.h>
#include <switchboard/kernel/overlay.routing.h>
#include <switchboard/kernel/packet.too.big.h>
#include <switchboard/kernel/portal.routing.h>
#include <switchboard/kernel/whitehole.routing.h>
#include <switchboard/kernel/wormhole.flow.h>

#if NAMETAG_SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
// Dev/test fake-boundary probes can inject IPv4 portal packets from inside the
// ecosystem. Production host ingress also owns portal state because a selected
// wormhole may arrive over another machine's overlay.
#endif

// the neuron attaches this program to the NIC
// if packet is destined for a container, it gets redirected into the host-side
// primary netkit path for that container
// otherwise passed to the kernel

__attribute__((__always_inline__)) static inline bool lookup_whitehole_reply_binding_ipv4(struct ethhdr *eth, void *data_end, struct switchboard_whitehole_binding *binding, bool *bound)
{
  if (bound == NULL)
  {
    return false;
  }
  *bound = false;
  struct iphdr *iph = (struct iphdr *)(eth + 1);
  if ((void *)(iph + 1) > data_end)
  {
    return false;
  }

  struct flow_key flow = {};
  flow.src = iph->saddr;
  flow.dst = iph->daddr;
  flow.proto = iph->protocol;

  struct switchboard_l4_ports l4 = {};
  if (switchboard_parse_l4_ports((void *)(iph + 1), data_end, iph->protocol, sizeof(struct ethhdr) + sizeof(struct iphdr), &l4) == false)
  {
    return false;
  }
  flow.port16[0] = l4.source;
  flow.port16[1] = l4.dest;

  struct switchboard_whitehole_binding current = {};
  if (whitehole_binding_lookup(flow.proto, false, &flow.dst, flow.port16[1], &current) == false)
  {
    return false;
  }
  *bound = true;
  return whitehole_reply_binding_lookup(&flow, &current, binding);
}

__attribute__((__always_inline__)) static inline bool lookup_whitehole_reply_binding_ipv6(struct ethhdr *eth, void *data_end, struct switchboard_whitehole_binding *binding, bool *bound)
{
  if (bound == NULL)
  {
    return false;
  }
  *bound = false;
  struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
  if ((void *)(ip6h + 1) > data_end)
  {
    return false;
  }

  struct flow_key flow = {};
  bpf_memcpy(flow.srcv6, ip6h->saddr.s6_addr32, sizeof(flow.srcv6));
  bpf_memcpy(flow.dstv6, ip6h->daddr.s6_addr32, sizeof(flow.dstv6));
  flow.proto = ip6h->nexthdr;

  struct switchboard_l4_ports l4 = {};
  if (switchboard_parse_l4_ports((void *)(ip6h + 1), data_end, ip6h->nexthdr, sizeof(struct ethhdr) + sizeof(struct ipv6hdr), &l4) == false)
  {
    return false;
  }
  flow.port16[0] = l4.source;
  flow.port16[1] = l4.dest;

  struct switchboard_whitehole_binding current = {};
  if (whitehole_binding_lookup(flow.proto, true, flow.dstv6, flow.port16[1], &current) == false)
  {
    return false;
  }
  *bound = true;
  return whitehole_reply_binding_lookup(&flow, &current, binding);
}

__attribute__((__always_inline__)) static inline bool overlay_inner_ipv4_matches_declared_endpoint(struct iphdr *inner4, void *data_end)
{
  if (switchboard_unfragmented_ipv4(inner4, data_end) == false)
  {
    return false;
  }

  struct switchboard_l4_ports l4 = {};
  if (switchboard_parse_l4_ports((void *)(inner4 + 1), data_end, inner4->protocol, 0, &l4) == false)
  {
    return false;
  }

  struct portal_definition portal = {};
  portal.addr4 = inner4->daddr;
  portal.port = l4.dest;
  portal.proto = inner4->protocol;
  if (bpf_map_lookup_elem(&ext_portals, &portal) != NULL)
  {
    return true;
  }

  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(portal.proto, false, &portal.addr4, portal.port, &binding);
}

__attribute__((__always_inline__)) static inline bool overlay_inner_ipv6_matches_declared_endpoint(struct ipv6hdr *inner6, void *data_end)
{
  if ((void *)(inner6 + 1) > data_end)
  {
    return false;
  }

  struct switchboard_l4_ports l4 = {};
  if (switchboard_parse_l4_ports((void *)(inner6 + 1), data_end, inner6->nexthdr, 0, &l4) == false)
  {
    return false;
  }

  struct portal_definition portal = {};
  bpf_memcpy(portal.addr6, inner6->daddr.s6_addr32, sizeof(portal.addr6));
  portal.port = l4.dest;
  portal.proto = inner6->nexthdr;
  if (bpf_map_lookup_elem(&ext_portals, &portal) != NULL)
  {
    return true;
  }

  // A sibling's hosted-ingress route carries the Mothership management
  // endpoint to the master's machine. Only that machine lists it, and only
  // for TCP to its one port; the host stack then delivers to the Brain.
  if (portal.proto == IPPROTO_TCP && hostManagementEndpointIPv6(inner6->daddr.s6_addr, l4.dest))
  {
    return true;
  }

  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(portal.proto, true, portal.addr6, portal.port, &binding);
}

__attribute__((__always_inline__)) static inline bool overlay_inner_targets_local(__u8 inner_proto, void *inner_l3, void *data_end)
{
  if (inner_proto == IPPROTO_IPIP)
  {
    struct iphdr *inner4 = (struct iphdr *)inner_l3;
    if ((void *)(inner4 + 1) > data_end)
    {
      return false;
    }

    if (overlayRoutablePrefixesContainIPv4(inner4->daddr))
    {
      return true;
    }

    return overlay_inner_ipv4_matches_declared_endpoint(inner4, data_end);
  }

  if (inner_proto == IPPROTO_IPV6)
  {
    struct ipv6hdr *inner6 = (struct ipv6hdr *)inner_l3;
    if ((void *)(inner6 + 1) > data_end)
    {
      return false;
    }

    if (localSubnetContainsDaddr(inner6->daddr.s6_addr) || overlayRoutablePrefixesContainIPv6(inner6->daddr.s6_addr32))
    {
      return true;
    }

    return overlay_inner_ipv6_matches_declared_endpoint(inner6, data_end);
  }

  return false;
}

__attribute__((__always_inline__)) static inline bool overlay_minimum_linear_bytes(struct __sk_buff *skb, __be16 wire_protocol, __u32 *minimum_bytes)
{
  if (skb == NULL || minimum_bytes == NULL)
  {
    return false;
  }

  *minimum_bytes = 0u;
  __u32 outer_header_bytes = 0u;
  __u32 outer_protocol_offset = 0u;
  if (wire_protocol == BE_ETH_P_IPV6)
  {
    outer_header_bytes = sizeof(struct ipv6hdr);
    outer_protocol_offset = sizeof(struct ethhdr) + __builtin_offsetof(struct ipv6hdr, nexthdr);
  }
  else if (wire_protocol == BE_ETH_P_IP)
  {
    outer_header_bytes = sizeof(struct iphdr);
    outer_protocol_offset = sizeof(struct ethhdr) + __builtin_offsetof(struct iphdr, protocol);
  }
  else
  {
    return true;
  }

  __u8 inner_protocol = 0;
  if (bpf_skb_load_bytes(skb, outer_protocol_offset, &inner_protocol, sizeof(inner_protocol)) != 0)
  {
    return false;
  }
  if (inner_protocol != IPPROTO_IPIP && inner_protocol != IPPROTO_IPV6)
  {
    return true;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  __u32 zero = 0;
  struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zero);
  if ((void *)(eth + 1) > data_end)
  {
    return false;
  }
  if (wire_protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *outer6 = (void *)(eth + 1);
    if ((void *)(outer6 + 1) > data_end ||
        overlayIngressPeerAuthorizedIPv6(skb, outer6->saddr.s6_addr, outer6->daddr.s6_addr, localSubnet) == false)
    {
      return false;
    }
  }
  else
  {
    struct iphdr *outer4 = (void *)(eth + 1);
    if ((void *)(outer4 + 1) > data_end ||
        overlayIngressPeerAuthorizedIPv4(outer4->saddr, outer4->daddr) == false)
    {
      return false;
    }
  }

  __u8 version_ihl = 0;
  if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &version_ihl, sizeof(version_ihl)) != 0 ||
      (wire_protocol == BE_ETH_P_IP ? version_ihl != 0x45u : (version_ihl >> 4) != 6u))
  {
    return false;
  }

  const __u32 inner_offset = sizeof(struct ethhdr) + outer_header_bytes;
  if (bpf_skb_load_bytes(skb, inner_offset, &version_ihl, sizeof(version_ihl)) != 0 ||
      (inner_protocol == IPPROTO_IPIP ? version_ihl != 0x45u : (version_ihl >> 4) != 6u))
  {
    return false;
  }

  const __u32 transport_protocol_offset = inner_offset + (inner_protocol == IPPROTO_IPIP
                                                               ? __builtin_offsetof(struct iphdr, protocol)
                                                               : __builtin_offsetof(struct ipv6hdr, nexthdr));
  __u8 transport_protocol = 0;
  if (bpf_skb_load_bytes(skb, transport_protocol_offset, &transport_protocol, sizeof(transport_protocol)) != 0)
  {
    return false;
  }

  *minimum_bytes = switchboardHostIngressOverlayMinimumLinearBytes(wire_protocol, inner_protocol, transport_protocol);
  return *minimum_bytes != 0u;
}

__attribute__((__always_inline__)) static inline int maybe_redirect_whitehole_reply(struct ethhdr *eth, void *data_end, bool *handled)
{
  if (handled == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = false;

  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct switchboard_whitehole_binding replyBinding = {};
    bool bound = false;
    if (lookup_whitehole_reply_binding_ipv6(eth, data_end, &replyBinding, &bound))
    {
      *handled = true;
      null_mac_addresses(eth);
      if (replyBinding.container.hasID && redirectContainerFragment(replyBinding.container.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
    if (bound)
    {
      *handled = true;
      return TC_ACT_SHOT;
    }
  }
  else if (eth->h_proto == BE_ETH_P_IP)
  {
    struct switchboard_whitehole_binding replyBinding = {};
    bool bound = false;
    if (lookup_whitehole_reply_binding_ipv4(eth, data_end, &replyBinding, &bound))
    {
      *handled = true;
      null_mac_addresses(eth);
      if (replyBinding.container.hasID && redirectContainerFragment(replyBinding.container.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
    if (bound)
    {
      *handled = true;
      return TC_ACT_SHOT;
    }
  }

  return TC_ACT_OK;
}

__attribute__((__always_inline__)) static inline bool switchboardParsePortalPacket(struct __sk_buff *skb,
                                                                                    struct ethhdr *eth,
                                                                                    void *data_end,
                                                                                    bool isIPv6,
                                                                                    struct packet_description *packet)
{
  if (skb == NULL || eth == NULL || packet == NULL || (void *)(eth + 1) > data_end)
  {
    return false;
  }

  bpf_memset(packet, 0, sizeof(*packet));
  if (isIPv6)
  {
    struct ipv6hdr *ip6h = (void *)(eth + 1);
    if (eth->h_proto != BE_ETH_P_IPV6 || (void *)(ip6h + 1) > data_end)
    {
      return false;
    }
    packet->flow.proto = ip6h->nexthdr;
    bpf_memcpy(packet->flow.srcv6, ip6h->saddr.s6_addr32, sizeof(packet->flow.srcv6));
    bpf_memcpy(packet->flow.dstv6, ip6h->daddr.s6_addr32, sizeof(packet->flow.dstv6));
  }
  else
  {
    struct iphdr *iph = (void *)(eth + 1);
    if (eth->h_proto != BE_ETH_P_IP || switchboard_unfragmented_ipv4(iph, data_end) == false)
    {
      return false;
    }
    packet->flow.proto = iph->protocol;
    packet->flow.src = iph->saddr;
    packet->flow.dst = iph->daddr;
  }

  if (packet->flow.proto == IPPROTO_TCP)
  {
    return parse_tcp((void *)(long)skb->data, data_end, isIPv6, packet);
  }
  if (packet->flow.proto == IPPROTO_UDP)
  {
    return parse_udp((void *)(long)skb->data, data_end, isIPv6, packet);
  }
  return false;
}

// Packets this machine decapsulated and then refused to send on to a wormhole
// served by another machine. One per-CPU counter.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} ovl_relay_drop SEC(".maps");

// A machine never wraps a packet it has just decapsulated in the wormhole
// tunnel to another machine. Below Linux 7.3 decapsulation leaves the outer
// tunnel's state on the skb (skb->encapsulation, inner offsets, the IPXIP GSO
// type), so bpf_skb_adjust_room() refuses the second encapsulation, and a
// GRO super-packet forced through it would carry the wrong GSO type into
// segmentation. Senders resolve the portal themselves and encapsulate once,
// straight to the serving machine, so such a packet comes only from a sender
// whose wormhole state lags this machine's. It is dropped and counted.
__attribute__((__always_inline__)) static inline int switchboardRefuseTunnelledWormholeRelay(void)
{
  __u32 zero = 0;
  __u64 *dropped = bpf_map_lookup_elem(&ovl_relay_drop, &zero);
  if (dropped != NULL)
  {
    *dropped += 1;
  }
  return TC_ACT_SHOT;
}

__attribute__((__always_inline__)) static inline int switchboardRouteSelectedWormhole(struct __sk_buff *skb,
                                                                                       const struct container_id *containerID,
                                                                                       bool isIPv6)
{
  if (skb == NULL || containerID == NULL || containerID->hasID == false)
  {
    return TC_ACT_SHOT;
  }
  __u32 machineFragment = switchboardMakeOverlayMachineIdentity(containerID->value[0], ((__u32)containerID->value[1] << 16) |
                          ((__u32)containerID->value[2] << 8) |
                          (__u32)containerID->value[3]);
  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(machineFragment);
  if (skb->len <= sizeof(struct ethhdr) || skb->len - sizeof(struct ethhdr) > 0xffffu)
  {
    return TC_ACT_SHOT;
  }
  __u16 innerBytes = (__u16)(skb->len - sizeof(struct ethhdr));
  // GRO merges bulk TCP into one skb; budget each wire segment, not the merge.
  __u32 largestInnerPacket = 0;
  if (switchboardSKBLargestL3Packet(skb, sizeof(struct ethhdr), &largestInnerPacket) == false || route == NULL)
  {
    return TC_ACT_SHOT;
  }
  // Public ingress arrives sized for an ordinary 1500-byte path. A packet the
  // wormhole envelope cannot carry is answered back out of the interface it
  // arrived on, as a router on the path would.
  if (largestInnerPacket > WORMHOLE_PUBLIC_INGRESS_L3_MTU)
  {
    return switchboardRefuseOversizedSKB(skb, isIPv6, WORMHOLE_PUBLIC_INGRESS_L3_MTU, SWITCHBOARD_TOO_BIG_BACK_OUT);
  }
  if (switchboardEncapWormholeSKB(skb, innerBytes, isIPv6 ? IPPROTO_IPV6 : IPPROTO_IPIP, route, containerID) == false)
  {
    return TC_ACT_SHOT;
  }
  // A physical next hop needs transmission from this ingress hook. Passing
  // the rewritten frame up would deliver our own outer source to the host stack.
  return bpf_redirect(skb->ifindex, 0);
}

__attribute__((__always_inline__)) static inline bool switchboardLearnAndRewriteLocalWormholeIPv6(struct __sk_buff *skb,
                                                                                                   struct packet_description *packet,
                                                                                                   const struct container_id *containerID,
                                                                                                   __be16 targetPort,
                                                                                                   __u32 slot)
{
  struct portal_definition portal = {};
  if (switchboardPacketPortalDefinition(packet, true, &portal) == false ||
      switchboardLearnPublicWormholeFlowIPv6(packet, containerID, targetPort, &portal, slot) == false ||
      switchboardRewriteWormholeIPv6TargetSKB(skb, packet, containerID, targetPort) == false)
  {
    return false;
  }
  skb->mark = SWITCHBOARD_WORMHOLE_SKB_MARK;
  return true;
}

// On success *containerID names the container that receives the packet: the
// selected target, or the live owner that keeps an existing flow.
__attribute__((__always_inline__)) static inline bool switchboardLearnAndRewriteLocalWormholeIPv4(struct __sk_buff *skb,
                                                                                                   struct packet_description *packet,
                                                                                                   struct container_id *containerID,
                                                                                                   __be16 targetPort,
                                                                                                   __u32 slot)
{
  struct portal_definition portal = {};
  if (switchboardPacketPortalDefinition(packet, false, &portal) == false)
  {
    return false;
  }
  if (switchboardLearnPublicWormholeFlowIPv4(packet, containerID, targetPort, &portal, slot) == false)
  {
    // The flow already belongs to another live target on this machine (the
    // ring moved under it, e.g. a member joined): deliver to that owner.
    __u32 zeroidx = 0;
    struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
    struct container_id owner = {};
    __u16 ownerPort = 0;
    if (switchboardPublicWormholeFlowLiveOwnerIPv4(packet, targetPort, containerID, slot, &owner) == false ||
        switchboardContainerIDTargetsLocalMachine(&owner, localSubnet) == false ||
        switchboardLookupWormholeTargetPort(slot, &owner, &ownerPort) == false || ownerPort != targetPort ||
        switchboardLearnPublicWormholeFlowIPv4(packet, &owner, ownerPort, &portal, slot) == false)
    {
      return false;
    }
    *containerID = owner;
  }
  if (switchboardRewriteWormholeIPv4TargetSKB(skb, packet, targetPort) == false)
  {
    return false;
  }
  skb->mark = SWITCHBOARD_WORMHOLE_SKB_MARK;
  return true;
}

// Public wormhole packets this machine selected a local target for and then
// dropped: [0] the selected container is not a target of the portal slot,
// [1] the flow row refused the packet (no live owner could take it). One
// per-CPU counter each, readable with bpftool map dump name wh_ingress_drop.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
} wh_ingress_drop SEC(".maps");

enum {
  SWITCHBOARD_WORMHOLE_DROP_NOT_TARGET = 0,
  SWITCHBOARD_WORMHOLE_DROP_FLOW_REFUSED = 1,
};

__attribute__((__always_inline__)) static inline int switchboardCountWormholeIngressDrop(__u32 reason)
{
  __u64 *dropped = bpf_map_lookup_elem(&wh_ingress_drop, &reason);
  if (dropped != NULL)
  {
    *dropped += 1;
  }
  return TC_ACT_SHOT;
}

__attribute__((__always_inline__)) static inline int maybe_redirect_ipv4_portal_packet(struct __sk_buff *skb,
                                                                                       struct ethhdr *eth,
                                                                                       void *data_end,
                                                                                       struct packet_description *packet,
                                                                                       bool decapsulated,
                                                                                       bool *handled)
{
  if (packet == NULL || handled == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = false;

  if (eth == NULL || eth->h_proto != BE_ETH_P_IP)
  {
    return TC_ACT_OK;
  }

  if (switchboardParsePortalPacket(skb, eth, data_end, false, packet) == false)
  {
    return TC_ACT_OK;
  }

  struct container_id containerID = {};
  struct portal_meta *portalMeta = NULL;
  int resolved = switchboardResolveExternalPortalTarget((void *)(long)skb->data,
                                                        data_end,
                                                        false,
                                                        packet,
                                                        &containerID,
                                                        &portalMeta);
  if (resolved == SWITCHBOARD_PORTAL_TARGET_NONE)
  {
    return TC_ACT_OK;
  }

  *handled = true;
  if (resolved != SWITCHBOARD_PORTAL_TARGET_RESOLVED || portalMeta == NULL || containerID.hasID == false)
  {
    return TC_ACT_SHOT;
  }

  __u32 zeroidx = 0;
  struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
  if (switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet) == false)
  {
    return decapsulated ? switchboardRefuseTunnelledWormholeRelay() : switchboardRouteSelectedWormhole(skb, &containerID, false);
  }

  __u16 targetPort = 0;
  if (switchboardLookupWormholeTargetPort(portalMeta->slot, &containerID, &targetPort) == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_NOT_TARGET);
  }
  if (switchboardLearnAndRewriteLocalWormholeIPv4(skb, packet, &containerID, targetPort, portalMeta->slot) == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_FLOW_REFUSED);
  }

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  null_mac_addresses(eth);
  if (redirectContainerFragment(containerID.value[4], true))
  {
    return TC_ACT_REDIRECT;
  }

  return TC_ACT_SHOT;
}

__attribute__((__always_inline__)) static inline int maybe_redirect_ipv6_portal_packet(struct __sk_buff *skb,
                                                                                       struct ethhdr *eth,
                                                                                       void *data_end,
                                                                                       struct packet_description *packet,
                                                                                       bool decapsulated,
                                                                                       bool *handled)
{
  if (packet == NULL || handled == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = false;

  if (eth == NULL || eth->h_proto != BE_ETH_P_IPV6)
  {
    return TC_ACT_OK;
  }

  if (switchboardParsePortalPacket(skb, eth, data_end, true, packet) == false)
  {
    return TC_ACT_OK;
  }

  struct container_id containerID = {};
  struct portal_meta *portalMeta = NULL;
  int resolved = switchboardResolveExternalPortalTarget((void *)(long)skb->data,
                                                        data_end,
                                                        true,
                                                        packet,
                                                        &containerID,
                                                        &portalMeta);
  if (resolved == SWITCHBOARD_PORTAL_TARGET_NONE)
  {
    return TC_ACT_OK;
  }

  *handled = true;
  if (resolved != SWITCHBOARD_PORTAL_TARGET_RESOLVED || portalMeta == NULL || containerID.hasID == false)
  {
    return TC_ACT_SHOT;
  }

  __u32 zeroidx = 0;
  struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
  if (switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet) == false)
  {
    return decapsulated ? switchboardRefuseTunnelledWormholeRelay() : switchboardRouteSelectedWormhole(skb, &containerID, true);
  }

  __u16 targetPort = 0;
  if (switchboardLookupWormholeTargetPort(portalMeta->slot, &containerID, &targetPort) == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_NOT_TARGET);
  }
  if (switchboardLearnAndRewriteLocalWormholeIPv6(skb, packet, &containerID, targetPort, portalMeta->slot) == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_FLOW_REFUSED);
  }

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  null_mac_addresses(eth);
  if (redirectContainerFragment(containerID.value[4], true))
  {
    return TC_ACT_REDIRECT;
  }

  return TC_ACT_SHOT;
}

__attribute__((__always_inline__)) static inline int switchboardRedirectSelectedWormhole(struct __sk_buff *skb,
                                                                                          const struct container_id *containerID,
                                                                                          bool isIPv6,
                                                                                          struct packet_description *packet)
{
  if (skb == NULL || containerID == NULL || containerID->hasID == false || packet == NULL)
  {
    return TC_ACT_SHOT;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  struct portal_definition portal = {};
  if (switchboardParsePortalPacket(skb, eth, data_end, isIPv6, packet) == false ||
      switchboardPacketPortalDefinition(packet, isIPv6, &portal) == false)
  {
    return TC_ACT_SHOT;
  }

  struct portal_meta *meta = bpf_map_lookup_elem(&ext_portals, &portal);
  __be16 targetPort = 0;
  // The unchanged inner destination tuple is the canonical portal identity.
  // Resolve its target-machine-local slot here; slot allocation order is not
  // a cluster-wide wire contract.
  if (meta == NULL)
  {
    return TC_ACT_SHOT;
  }
  // The overlay header target is immutable input.
  struct container_id selectedContainer = *containerID;
  if (switchboardLookupWormholeTargetPort(meta->slot, &selectedContainer, &targetPort) == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_NOT_TARGET);
  }

  // An IPv4 flow that a live local owner already holds stays with it, so
  // selectedContainer may name that owner after the call.
  bool rewritten = isIPv6
                       ? switchboardLearnAndRewriteLocalWormholeIPv6(skb, packet, &selectedContainer, targetPort, meta->slot)
                       : switchboardLearnAndRewriteLocalWormholeIPv4(skb, packet, &selectedContainer, targetPort, meta->slot);
  if (rewritten == false)
  {
    return switchboardCountWormholeIngressDrop(SWITCHBOARD_WORMHOLE_DROP_FLOW_REFUSED);
  }

  data_end = (void *)(long)skb->data_end;
  eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }
  null_mac_addresses(eth);
  return redirectContainerFragment(selectedContainer.value[4], true) ? TC_ACT_REDIRECT : TC_ACT_SHOT;
}

__attribute__((__always_inline__)) static inline int maybe_redirect_wormhole_overlay_packet(struct __sk_buff *skb,
                                                                                             struct packet_description *packet,
                                                                                             bool *handled)
{
  if (skb == NULL || packet == NULL || handled == NULL)
  {
    return TC_ACT_OK;
  }
  *handled = false;

  __be16 wireProtocol = 0;
  if (bpf_skb_load_bytes(skb, __builtin_offsetof(struct ethhdr, h_proto), &wireProtocol, sizeof(wireProtocol)) != 0)
  {
    return TC_ACT_OK;
  }

  __u32 outerBytes = 0;
  __u32 outerProtocolOffset = 0;
  if (wireProtocol == BE_ETH_P_IPV6)
  {
    outerBytes = sizeof(struct ipv6hdr);
    outerProtocolOffset = sizeof(struct ethhdr) + __builtin_offsetof(struct ipv6hdr, nexthdr);
  }
  else if (wireProtocol == BE_ETH_P_IP)
  {
    outerBytes = sizeof(struct iphdr);
    outerProtocolOffset = sizeof(struct ethhdr) + __builtin_offsetof(struct iphdr, protocol);
  }
  else
  {
    return TC_ACT_OK;
  }

  __u8 outerProtocol = 0;
  __u8 outerVersion = 0;
  if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &outerVersion, sizeof(outerVersion)) != 0 ||
      bpf_skb_load_bytes(skb, outerProtocolOffset, &outerProtocol, sizeof(outerProtocol)) != 0)
  {
    return TC_ACT_OK;
  }
  if (outerProtocol != IPPROTO_GRE)
  {
    return TC_ACT_OK;
  }
  *handled = true;
  if (wireProtocol == BE_ETH_P_IPV6 ? (outerVersion >> 4) != 6u : outerVersion != 0x45u)
  {
    return TC_ACT_SHOT;
  }

  struct switchboard_wormhole_overlay_header wormhole = {};
  __u32 wormholeOffset = sizeof(struct ethhdr) + outerBytes;
  if (bpf_skb_load_bytes(skb, wormholeOffset, &wormhole, sizeof(wormhole)) != 0 ||
      wormhole.flags != switchboardHostToBE16(SWITCHBOARD_WORMHOLE_GRE_FLAGS))
  {
    return TC_ACT_SHOT;
  }
  if (switchboardWormholeOverlayHeaderValid(&wormhole) == false)
  {
    return TC_ACT_SHOT;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *outerEth = data;
  __u32 zero = 0;
  struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zero);
  if ((void *)(outerEth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }
  if (wireProtocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *outer6 = (void *)(outerEth + 1);
    if ((void *)(outer6 + 1) > data_end ||
        overlayIngressPeerAuthorizedIPv6(skb, outer6->saddr.s6_addr, outer6->daddr.s6_addr, localSubnet) == false)
    {
      return TC_ACT_SHOT;
    }
  }
  else
  {
    struct iphdr *outer4 = (void *)(outerEth + 1);
    if ((void *)(outer4 + 1) > data_end ||
        overlayIngressPeerAuthorizedIPv4(outer4->saddr, outer4->daddr) == false)
    {
      return TC_ACT_SHOT;
    }
  }

  __u32 innerOffset = wormholeOffset + sizeof(wormhole);
  __u8 version = 0;
  if (bpf_skb_load_bytes(skb, innerOffset, &version, sizeof(version)) != 0 ||
      (wormhole.protocol == BE_ETH_P_IPV6 ? (version >> 4) != 6u : version != 0x45u))
  {
    return TC_ACT_SHOT;
  }

  __u32 transportProtocolOffset = innerOffset + (wormhole.protocol == BE_ETH_P_IPV6
                                                      ? __builtin_offsetof(struct ipv6hdr, nexthdr)
                                                      : __builtin_offsetof(struct iphdr, protocol));
  __u8 transportProtocol = 0;
  if (bpf_skb_load_bytes(skb, transportProtocolOffset, &transportProtocol, sizeof(transportProtocol)) != 0 ||
      (transportProtocol != IPPROTO_TCP && transportProtocol != IPPROTO_UDP))
  {
    return TC_ACT_SHOT;
  }
  __u32 minimumBytes = switchboardHostIngressWormholeOverlayMinimumLinearBytes(wireProtocol,
                                                                               wormhole.protocol,
                                                                               transportProtocol);
  if (minimumBytes == 0u || bpf_skb_pull_data(skb, minimumBytes) != 0)
  {
    return TC_ACT_SHOT;
  }

  struct container_id containerID = {};
  if (switchboardWormholeOverlayContainerID(&wormhole, &containerID) == false ||
      switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet) == false)
  {
    return TC_ACT_SHOT;
  }

  __u64 decapFlags = switchboardAdjustRoomPreserveOffloadFlags() |
                     (wormhole.protocol == BE_ETH_P_IPV6 ? BPF_F_ADJ_ROOM_DECAP_L3_IPV6 : BPF_F_ADJ_ROOM_DECAP_L3_IPV4);
  if (bpf_skb_adjust_room(skb,
                          -(__s32)(outerBytes + sizeof(wormhole)),
                          BPF_ADJ_ROOM_MAC,
                          decapFlags) != 0)
  {
    return TC_ACT_SHOT;
  }

  data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > data_end || skb->protocol != wormhole.protocol)
  {
    return TC_ACT_SHOT;
  }
  eth->h_proto = wormhole.protocol;
  return switchboardRedirectSelectedWormhole(skb,
                                              &containerID,
                                              wormhole.protocol == BE_ETH_P_IPV6,
                                              packet);
}

__attribute__((__always_inline__)) static inline bool maybe_decap_overlay_packet(struct __sk_buff *skb)
{
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return false;
  }

  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ipv6h = (struct ipv6hdr *)(eth + 1);
    if ((void *)(ipv6h + 1) > data_end)
    {
      return false;
    }

    if (ipv6h->nexthdr != IPPROTO_IPIP && ipv6h->nexthdr != IPPROTO_IPV6)
    {
      return false;
    }

    __u32 zero = 0;
    struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zero);
    const bool sourceOnLink = ipv6h->saddr.s6_addr[0] == 0xfe &&
                              (ipv6h->saddr.s6_addr[1] & 0xc0) == 0x80;
    const bool destinationOnLink = ipv6h->daddr.s6_addr[0] == 0xfe &&
                                   (ipv6h->daddr.s6_addr[1] & 0xc0) == 0x80;
    if (sourceOnLink || destinationOnLink)
    {
      // A link-local address identifies a peer only on one physical link.
      // The reverse machine route supplies that peer's authenticated MAC.
      struct ipv6hdr *inner = (void *)(ipv6h + 1);
      if (!sourceOnLink || !destinationOnLink || !localSubnet ||
          ipv6h->nexthdr != IPPROTO_IPV6 || (void *)(inner + 1) > data_end) return false;
      const struct switchboard_overlay_egress_device6_value *device =
          overlayEgressDevice6Lookup(ipv6h->daddr.s6_addr);
      if (!device || !device->ifindex || skb->ifindex != device->ifindex ||
          bpf_memcmp(eth->h_dest, device->source_mac, ETH_ALEN)) return false;
      if (switchboardContainerNetworkPrefixMatchesIPv6(inner->saddr.s6_addr) &&
          inner->saddr.s6_addr[11] == localSubnet->dpfx)
      {
        struct switchboard_overlay_machine_route_key peerKey = {};
        if (!switchboardExtractOverlayMachineIdentityFromIPv6(inner->saddr.s6_addr, &peerKey.fragment))
          return false;
        const struct switchboard_overlay_machine_route *peer = lookupOverlayMachineRouteFull(&peerKey);
        if (!peer || peer->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 ||
            peer->use_gateway_mac != SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC ||
            bpf_memcmp(peer->source6, ipv6h->daddr.s6_addr, 16) ||
            bpf_memcmp(peer->next_hop6, ipv6h->saddr.s6_addr, 16) ||
            bpf_memcmp(eth->h_source, peer->next_hop_mac, ETH_ALEN)) return false;
      }
    }
    if (overlayIngressPeerAuthorizedIPv6(skb, ipv6h->saddr.s6_addr, ipv6h->daddr.s6_addr, localSubnet) == false)
    {
      return false;
    }

    void *inner_l3 = (void *)(ipv6h + 1);
    // The overlay path only decapsulates packets that already target this
    // machine or a declared local endpoint, whatever their transport. A
    // sibling's hosted-ingress route carries public traffic for this
    // machine's host prefix here: a bound whitehole or a wormhole served on
    // this machine receives it. A wormhole served elsewhere is refused after
    // decapsulation (switchboardRefuseTunnelledWormholeRelay); its senders
    // encapsulate straight to the serving machine. Every other public
    // destination is refused, never handed to the host stack.
    if (overlay_inner_targets_local(ipv6h->nexthdr, inner_l3, data_end) == false)
    {
      return false;
    }

    __u64 decap_flags = switchboardAdjustRoomPreserveOffloadFlags() | (ipv6h->nexthdr == IPPROTO_IPV6
                                                                           ? BPF_F_ADJ_ROOM_DECAP_L3_IPV6
                                                                           : BPF_F_ADJ_ROOM_DECAP_L3_IPV4);
    return bpf_skb_adjust_room(skb,
                               -(__s32)sizeof(struct ipv6hdr),
                               BPF_ADJ_ROOM_MAC,
                               decap_flags) == 0;
  }

  if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
    {
      return false;
    }

    if (iph->protocol != IPPROTO_IPIP && iph->protocol != IPPROTO_IPV6)
    {
      return false;
    }

    void *inner_l3 = (void *)(iph + 1);
    if (overlay_inner_targets_local(iph->protocol, inner_l3, data_end) == false)
    {
      return false;
    }

    __u64 decap_flags = switchboardAdjustRoomPreserveOffloadFlags() | (iph->protocol == IPPROTO_IPV6
                                                                           ? BPF_F_ADJ_ROOM_DECAP_L3_IPV6
                                                                           : BPF_F_ADJ_ROOM_DECAP_L3_IPV4);
    return bpf_skb_adjust_room(skb,
                               -(__s32)sizeof(struct iphdr),
                               BPF_ADJ_ROOM_MAC,
                               decap_flags) == 0;
  }

  return false;
}

// A registered hosted prefix normally belongs to the overlay.  A host may also
// use that address as the local source of ordinary sockets.  A reply for one of
// those exact connected sockets must reach the host stack before the prefix
// route is considered.  A listener or wildcard UDP socket is
// deliberately insufficient: it would turn undeclared inbound traffic into a
// local delivery path.
__attribute__((__always_inline__)) static inline bool local_connected_socket_owns_ipv4_packet(struct __sk_buff *skb, struct ethhdr *eth, void *data_end)
{
  if (skb == NULL || eth == NULL || eth->h_proto != BE_ETH_P_IP)
  {
    return false;
  }

  struct iphdr *iph = (struct iphdr *)(eth + 1);
  if (switchboard_unfragmented_ipv4(iph, data_end) == false)
  {
    return false;
  }

  struct switchboard_l4_ports ports = {};
  if ((iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) ||
      switchboard_parse_l4_ports((void *)(iph + 1), data_end, iph->protocol,
                                 sizeof(struct ethhdr) + sizeof(struct iphdr), &ports) == false)
  {
    return false;
  }

  struct bpf_sock_tuple tuple = {};
  tuple.ipv4.saddr = iph->saddr;
  tuple.ipv4.daddr = iph->daddr;
  tuple.ipv4.sport = ports.source;
  tuple.ipv4.dport = ports.dest;

  if (iph->protocol == IPPROTO_TCP)
  {
    struct bpf_sock *socket = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), -1, 0);
    if (socket == NULL)
    {
      return false;
    }
    bool connected = socket->state != BPF_TCP_LISTEN && socket->state != BPF_TCP_CLOSE;
    bpf_sk_release(socket);
    return connected;
  }

  struct bpf_sock *socket = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), -1, 0);
  if (socket == NULL)
  {
    return false;
  }
  // UDP lookup can return a wildcard listener.  Require the reverse peer and
  // local endpoint recorded by a connected socket before passing the packet.
  bool connected = socket->src_ip4 == iph->daddr &&
                   socket->src_port == bpf_ntohs(ports.dest) &&
                   socket->dst_ip4 == iph->saddr && socket->dst_port == ports.source;
  bpf_sk_release(socket);
  return connected;
}

__attribute__((__always_inline__)) static inline int maybe_route_hosted_ingress_packet(struct __sk_buff *skb, struct ethhdr *eth, void *data_end, bool *handled)
{
  if (handled == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = false;

  if (eth == NULL)
  {
    return TC_ACT_OK;
  }

  int action = TC_ACT_OK;
  if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    __u32 machine_fragment = 0;
    if ((void *)(iph + 1) <= data_end &&
        lookupHostedIngressMachineFragmentIPv4(iph->daddr, &machine_fragment) &&
        local_connected_socket_owns_ipv4_packet(skb, eth, data_end))
    {
      *handled = true;
      return TC_ACT_OK;
    }
  }

  // Hosted ingress encapsulates toward a physical next hop. On this ingress
  // hook TC_ACT_OK would hand a frame carrying this host's own outer source
  // to the host stack, which drops it as a martian, so transmit it here. The
  // shared egress path keeps TC_ACT_OK: egress already transmits.
  if ((eth->h_proto == BE_ETH_P_IP && switchboardMaybeRouteHostedIngressIPv4(skb, eth, data_end, &action, SWITCHBOARD_TOO_BIG_BACK_OUT)) ||
      (eth->h_proto == BE_ETH_P_IPV6 && switchboardMaybeRouteHostedIngressIPv6(skb, eth, data_end, &action, SWITCHBOARD_TOO_BIG_BACK_OUT)))
  {
    *handled = true;
    return action == TC_ACT_OK ? bpf_redirect(skb->ifindex, 0) : action;
  }

  return TC_ACT_OK;
}

__attribute__((__always_inline__)) static inline int maybe_redirect_plain_local_ipv6_packet(struct ethhdr *eth, void *data_end, bool *handled)
{
  if (handled == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = false;

  if (eth == NULL || eth->h_proto != BE_ETH_P_IPV6)
  {
    return TC_ACT_OK;
  }

  struct ipv6hdr *ipv6h = (struct ipv6hdr *)(eth + 1);
  if ((void *)(ipv6h + 1) > data_end)
  {
    return TC_ACT_OK;
  }

  if (ipv6h->nexthdr == IPPROTO_IPIP || ipv6h->nexthdr == IPPROTO_IPV6)
  {
    return TC_ACT_OK;
  }

  __be8 *daddr6 = ipv6h->daddr.s6_addr;
  if (localSubnetContainsDaddr(daddr6) == false)
  {
    return TC_ACT_OK;
  }

  *handled = true;
  // netkit_xmit() classifies skb->pkt_type for the destination peer before
  // the primary-attached BPF program runs. Normalize the host NIC Ethernet
  // header here so the receiving peer is PACKET_HOST, not OTHERHOST.
  null_mac_addresses(eth);
  if (redirectToContainer(daddr6, true) == TC_ACT_REDIRECT)
  {
    return TC_ACT_REDIRECT;
  }

  // Container-subnet destinations must resolve to a host-side primary
  // netkit device for the destination container. If the boundary map is stale
  // or the container is gone, fail closed.
  return TC_ACT_SHOT;
}

// Ensure the headers used by the early Whitehole-reply classifier are linear.
// Reply packets may arrive with their L4 header in skb fragments; a direct
// data/data_end parse would otherwise treat a live binding as absent and let
// the packet fall through to the native host. UDP also needs the QUIC routing
// prefix: portal resolution reads the connection ID by direct packet access,
// and a GRO or driver-paged datagram can hold it in fragments, which fails the
// portal closed. Nothing past that bounded prefix is pulled.
__attribute__((__always_inline__)) static inline bool ensure_whitehole_transport_headers_linear(struct __sk_buff *skb,
                                                                                                 __be16 wire_protocol,
                                                                                                 bool *whitehole_classifier_allowed)
{
  if (skb == NULL || whitehole_classifier_allowed == NULL)
  {
    return false;
  }
  *whitehole_classifier_allowed = true;

  const __u32 ethernetBytes = switchboardPacketBudgetEthernetHeaderBytes();
  __u32 networkBytes = 0u;
  if (wire_protocol == BE_ETH_P_IP)
  {
    networkBytes = switchboardPacketBudgetIPv4HeaderBytes();
  }
  else if (wire_protocol == BE_ETH_P_IPV6)
  {
    networkBytes = switchboardPacketBudgetIPv6HeaderBytes();
  }
  else
  {
    return true;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  if (data + ethernetBytes + networkBytes > data_end && bpf_skb_pull_data(skb, ethernetBytes + networkBytes) != 0)
  {
    return false;
  }

  data = (void *)(long)skb->data;
  data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || eth->h_proto != wire_protocol)
  {
    return false;
  }

  __u8 protocol = 0u;
  if (wire_protocol == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    if ((void *)(iph + 1) > data_end || iph->version != 4u)
    {
      return false;
    }
    protocol = iph->protocol;
    // Whitehole parsing has a fixed IPv4 L4 offset. Preserve the former native
    // path for options and fragments instead of misclassifying their bytes.
    if ((protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) && switchboard_unfragmented_ipv4(iph, data_end) == false)
    {
      *whitehole_classifier_allowed = false;
      return true;
    }
  }
  else
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end)
    {
      return false;
    }
    protocol = ip6h->nexthdr;
  }

  if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
  {
    return true;
  }

  const __u32 transportBytes = switchboardPacketBudgetTransportHeaderBytes(protocol);
  __u32 requiredBytes = ethernetBytes + networkBytes + transportBytes;
  if (transportBytes == 0u)
  {
    return false;
  }
  if (protocol == IPPROTO_UDP)
  {
    // A shorter datagram is pulled whole; a truncated UDP header still has to
    // fail the header pull below.
    __u32 routingBytes = ethernetBytes + networkBytes + SWITCHBOARD_PORTAL_ROUTING_L4_BYTES;
    if (routingBytes > skb->len)
    {
      routingBytes = skb->len;
    }
    if (routingBytes > requiredBytes)
    {
      requiredBytes = routingBytes;
    }
  }
  if (data + requiredBytes <= data_end)
  {
    return true;
  }
  return bpf_skb_pull_data(skb, requiredBytes) == 0;
}

// Native host traffic should bypass the heavier overlay/container parsing path.
// The maintained host-control failure is on plain machine-to-machine TCP/UDP,
// so only keep packets on the slow path when they can still target a container,
// a whitehole reply binding, or an overlay decap path.
__attribute__((__always_inline__)) static inline bool should_fast_pass_native_host_packet(struct ethhdr *eth,
                                                                                              void *data_end,
                                                                                              bool whitehole_classifier_allowed)
{
  if (eth == NULL)
  {
    return false;
  }

  if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    struct switchboard_whitehole_binding replyBinding = {};
    bool whiteholeBound = false;
    if ((void *)(iph + 1) > data_end)
    {
      return false;
    }

    if (iph->protocol == IPPROTO_IPIP || iph->protocol == IPPROTO_IPV6)
    {
      return false;
    }

    if (overlayRoutablePrefixesContainIPv4(iph->daddr))
    {
      return false;
    }

    if (whitehole_classifier_allowed &&
        (lookup_whitehole_reply_binding_ipv4(eth, data_end, &replyBinding, &whiteholeBound) || whiteholeBound))
    {
      return false;
    }

    return true;
  }

  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ipv6h = (struct ipv6hdr *)(eth + 1);
    struct switchboard_whitehole_binding replyBinding = {};
    bool whiteholeBound = false;
    if ((void *)(ipv6h + 1) > data_end)
    {
      return false;
    }

    if (ipv6h->nexthdr == IPPROTO_IPIP || ipv6h->nexthdr == IPPROTO_IPV6)
    {
      return false;
    }

    if (localSubnetContainsDaddr(ipv6h->daddr.s6_addr) || overlayRoutablePrefixesContainIPv6(ipv6h->daddr.s6_addr32))
    {
      return false;
    }

    if (whitehole_classifier_allowed &&
        (lookup_whitehole_reply_binding_ipv6(eth, data_end, &replyBinding, &whiteholeBound) || whiteholeBound))
    {
      return false;
    }

    return true;
  }

  return false;
}

SEC("tcx/ingress")
int host_ingress(struct __sk_buff *skb)
{
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;

  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  bool whiteholeClassifierAllowed = true;
  if (ensure_whitehole_transport_headers_linear(skb, eth->h_proto, &whiteholeClassifierAllowed) == false)
  {
    return TC_ACT_SHOT;
  }

  // bpf_skb_pull_data() can invalidate packet pointers even when it only pulls
  // the bounded L4 prefix. Refresh before the Whitehole and native-host paths.
  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  struct packet_description portalPacket = {};

  bool handledWhiteholeReply = false;
  int whiteholeReplyAction = whiteholeClassifierAllowed
                                ? maybe_redirect_whitehole_reply(eth, data_end, &handledWhiteholeReply)
                                : TC_ACT_OK;
  if (handledWhiteholeReply)
  {
    return whiteholeReplyAction;
  }

  bool handledWormholeOverlay = false;
  int wormholeOverlayAction = maybe_redirect_wormhole_overlay_packet(skb, &portalPacket, &handledWormholeOverlay);
  if (handledWormholeOverlay)
  {
    return wormholeOverlayAction;
  }

  bool handledIPv4Portal = false;
  int ipv4PortalAction = maybe_redirect_ipv4_portal_packet(skb, eth, data_end, &portalPacket, false, &handledIPv4Portal);
  if (handledIPv4Portal)
  {
    return ipv4PortalAction;
  }

  bool handledIPv6Portal = false;
  int ipv6PortalAction = maybe_redirect_ipv6_portal_packet(skb, eth, data_end, &portalPacket, false, &handledIPv6Portal);
  if (handledIPv6Portal)
  {
    return ipv6PortalAction;
  }

  bool handledHostedIngress = false;
  int hostedIngressAction = maybe_route_hosted_ingress_packet(skb, eth, data_end, &handledHostedIngress);
  if (handledHostedIngress)
  {
    return hostedIngressAction;
  }

  bool handledPlainLocalIPv6 = false;
  int plainLocalIPv6Action = maybe_redirect_plain_local_ipv6_packet(eth, data_end, &handledPlainLocalIPv6);
  if (handledPlainLocalIPv6)
  {
    return plainLocalIPv6Action;
  }

  if (should_fast_pass_native_host_packet(eth, data_end, whiteholeClassifierAllowed))
  {
    return TC_ACT_OK;
  }

  __u32 minimum_linear_bytes = 0u;
  if (overlay_minimum_linear_bytes(skb, eth->h_proto, &minimum_linear_bytes) == false ||
      (minimum_linear_bytes != 0u && bpf_skb_pull_data(skb, minimum_linear_bytes) != 0))
  {
    return TC_ACT_SHOT;
  }

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  bool decapped = minimum_linear_bytes != 0u && maybe_decap_overlay_packet(skb);
  // A packet recognized as IPv4/IPv6-in-IP must either pass the complete
  // ingress authorization and decapsulation path or die here.  Falling
  // through with its outer GUA header would create a host-stack bypass.
  if (minimum_linear_bytes != 0u && decapped == false)
  {
    return TC_ACT_SHOT;
  }

  // maybe_decap_overlay_packet() can call bpf_skb_adjust_room(), which invalidates
  // all previously derived packet pointers regardless of whether we ended up
  // decapsulating. Always refresh skb data pointers before continuing.
  eth = (struct ethhdr *)(long)skb->data;
  data_end = (void *)(long)skb->data_end;
  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }

  __be16 protocol = switchboardHostIngressEffectiveProtocol(eth->h_proto, skb->protocol, decapped);
  if (eth->h_proto != protocol)
  {
    // After overlay decap the kernel updates skb->protocol to the inner L3
    // type, but the preserved Ethernet placeholder still carries the outer
    // ethertype. Normalize it before parsing or redirecting into netkit.
    eth->h_proto = protocol;
  }

  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ipv6h = (struct ipv6hdr *)(eth + 1);
    struct switchboard_whitehole_binding replyBinding = {};
    bool whiteholeBound = false;

    if ((void *)(ipv6h + 1) > data_end)
    {
      return TC_ACT_SHOT;
    }

    if (decapped)
    {
      bool handledDecappedIPv6Portal = false;
      int decappedIPv6PortalAction = maybe_redirect_ipv6_portal_packet(skb,
                                                                       eth,
                                                                       data_end,
                                                                       &portalPacket,
                                                                       true,
                                                                       &handledDecappedIPv6Portal);
      if (handledDecappedIPv6Portal)
      {
        return decappedIPv6PortalAction;
      }
    }

    __be8 *daddr6 = ipv6h->daddr.s6_addr;

    if (localSubnetContainsDaddr(daddr6))
    {
      // netkit_xmit() classifies skb->pkt_type for the destination peer before
      // the primary-attached BPF program runs. Normalize the host NIC Ethernet
      // header here so the receiving peer is PACKET_HOST, not OTHERHOST.
      null_mac_addresses(eth);
      if (redirectToContainer(daddr6, true) == TC_ACT_REDIRECT)
      {
        return TC_ACT_REDIRECT;
      }
      else
      {
        // Container-subnet destinations must resolve to a host-side primary
        // netkit device for the destination container.
        // If the boundary map is stale or the container is gone, fail closed.
        return TC_ACT_SHOT;
      }
    }

    if (lookup_whitehole_reply_binding_ipv6(eth, data_end, &replyBinding, &whiteholeBound))
    {
      null_mac_addresses(eth);
      if (replyBinding.container.hasID && redirectContainerFragment(replyBinding.container.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
    if (whiteholeBound)
    {
      return TC_ACT_SHOT;
    }

    if (overlayRoutablePrefixesContainIPv6(ipv6h->daddr.s6_addr32))
    {
      struct container_id containerID = {.value = {0}, .hasID = false};
      if (setContainerIDFromDistributedIPv6(&containerID, ipv6h->daddr.s6_addr32) == false)
      {
        return TC_ACT_SHOT;
      }

      null_mac_addresses(eth);
      if (redirectContainerFragment(containerID.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
  }
  else if (protocol == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    struct switchboard_whitehole_binding replyBinding = {};
    bool whiteholeBound = false;
    if ((void *)(iph + 1) > data_end)
    {
      return TC_ACT_SHOT;
    }

    bool handledDecappedIPv4Portal = false;
    int decappedIPv4PortalAction = maybe_redirect_ipv4_portal_packet(skb,
                                                                     eth,
                                                                     data_end,
                                                                     &portalPacket,
                                                                     decapped,
                                                                     &handledDecappedIPv4Portal);
    if (handledDecappedIPv4Portal)
    {
      return decappedIPv4PortalAction;
    }

    if (lookup_whitehole_reply_binding_ipv4(eth, data_end, &replyBinding, &whiteholeBound))
    {
      null_mac_addresses(eth);
      if (replyBinding.container.hasID && redirectContainerFragment(replyBinding.container.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
    if (whiteholeBound)
    {
      return TC_ACT_SHOT;
    }

    if (overlayRoutablePrefixesContainIPv4(iph->daddr))
    {
      __u32 zeroidx = 0;
      struct local_container_subnet6 *localcontainersubnet6 = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
      struct container_id containerID = {.value = {0}, .hasID = false};
      if (setContainerIDFromDistributedIPv4(&containerID, iph->daddr, localcontainersubnet6) == false)
      {
        return TC_ACT_SHOT;
      }

      null_mac_addresses(eth);
      if (redirectContainerFragment(containerID.value[4], true))
      {
        return TC_ACT_REDIRECT;
      }

      return TC_ACT_SHOT;
    }
  }

  return TC_ACT_OK;
}
