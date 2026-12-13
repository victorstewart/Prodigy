#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>

#include <switchboard/kernel/egress.routing.h>
#include <switchboard/kernel/packet.too.big.h>
#include <switchboard/kernel/portal.routing.h>

enum {
  SWITCHBOARD_NDP_NEIGHBOR_SOLICITATION = 135,
  SWITCHBOARD_NDP_NEIGHBOR_ADVERTISEMENT = 136,
};

__attribute__((__always_inline__)) static inline bool host_egress_is_ipv6_neighbor_discovery(struct ethhdr *eth, void *data_end)
{
  if (eth->h_proto != BE_ETH_P_IPV6) return false;
  const struct ipv6hdr *ipv6 = (const void *)(eth + 1);
  if ((const void *)(ipv6 + 1) > data_end || ipv6->nexthdr != IPPROTO_ICMPV6 || ipv6->hop_limit != 255)
    return false;

  const struct icmp6hdr *icmp = (const void *)(ipv6 + 1);
  const struct in6_addr *target = (const void *)(icmp + 1);
  if ((const void *)(target + 1) > data_end || icmp->icmp6_code != 0 ||
      bpf_ntohs(ipv6->payload_len) < sizeof(*icmp) + sizeof(*target))
    return false;

  return icmp->icmp6_type == SWITCHBOARD_NDP_NEIGHBOR_SOLICITATION ||
         icmp->icmp6_type == SWITCHBOARD_NDP_NEIGHBOR_ADVERTISEMENT;
}

// A registered hosted prefix can coincide with the peer's physical address.
// Traffic already using the exact selected underlay endpoints must stay on the
// host route, not be sent back through the hosted-ingress overlay again.
__attribute__((__always_inline__)) static inline bool host_egress_is_exact_overlay_underlay(struct ethhdr *eth, void *data_end)
{
  __u32 fragment = 0;
  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end || !lookupHostedIngressMachineFragmentIPv6(ip6h->daddr.s6_addr32, &fragment)) return false;
    struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(fragment);
    return route && route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 &&
        route->use_gateway_mac <= SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC &&
        bpf_memcmp(ip6h->saddr.s6_addr, route->source6, 16) == 0 &&
        bpf_memcmp(ip6h->daddr.s6_addr, route->next_hop6, 16) == 0;
  }
  if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    if ((void *)(iph + 1) > data_end || !lookupHostedIngressMachineFragmentIPv4(iph->daddr, &fragment)) return false;
    struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(fragment);
    return route && route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4 &&
        route->use_gateway_mac <= SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC &&
        iph->saddr == route->source4 && iph->daddr == route->next_hop4;
  }
  return false;
}

// The portal a host-stack packet names: destination address, port and
// transport. Read with bpf_skb_load_bytes() so the common miss linearizes
// nothing.
__attribute__((__always_inline__)) static inline bool host_egress_portal_definition(struct __sk_buff *skb,
                                                                                    __be16 wireProtocol,
                                                                                    struct portal_definition *portal)
{
  bpf_memset(portal, 0, sizeof(*portal));
  __be16 ports[2] = {};
  if (wireProtocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr ip6 = {};
    if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip6, sizeof(ip6)) != 0 ||
        (ip6.nexthdr != IPPROTO_TCP && ip6.nexthdr != IPPROTO_UDP) ||
        bpf_skb_load_bytes(skb, sizeof(struct ethhdr) + sizeof(ip6), ports, sizeof(ports)) != 0)
    {
      return false;
    }
    bpf_memcpy(portal->addr6, ip6.daddr.s6_addr, sizeof(portal->addr6));
    portal->proto = ip6.nexthdr;
  }
  else if (wireProtocol == BE_ETH_P_IP)
  {
    struct iphdr ip4 = {};
    // Portal parsing reads the transport header at a fixed IPv4 offset.
    if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip4, sizeof(ip4)) != 0 || ip4.ihl != 5 ||
        (ip4.frag_off & bpf_htons(0x3fff)) != 0 || (ip4.protocol != IPPROTO_TCP && ip4.protocol != IPPROTO_UDP) ||
        bpf_skb_load_bytes(skb, sizeof(struct ethhdr) + sizeof(ip4), ports, sizeof(ports)) != 0)
    {
      return false;
    }
    portal->addr4 = ip4.daddr;
    portal->proto = ip4.protocol;
  }
  else
  {
    return false;
  }
  portal->port = ports[1];
  return portal->port != 0;
}

// This machine's own sockets reach a wormhole the cluster serves the way a
// container client does: resolve the portal here and send the unchanged packet
// once, with the wormhole provenance header, straight to the serving machine.
// Hosted-ingress routing would wrap it for the prefix owner instead, and the
// owner cannot add the wormhole tunnel to a packet it has just decapsulated:
// below Linux 7.3 decapsulation leaves the sender's tunnel state on the skb, so
// a GRO or TSO super-packet would leave with the wrong GSO type and be dropped
// or mis-cut by segmentation. A wormhole served on this machine is handed to
// host ingress, which delivers public traffic to its local containers. A packet
// naming a portal that cannot be resolved is dropped.
__attribute__((__always_inline__)) static inline int host_egress_route_wormhole(struct __sk_buff *skb, bool *handled)
{
  *handled = false;
  if (skb->mark == SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK || skb->mark == SWITCHBOARD_WORMHOLE_SKB_MARK)
  {
    return TC_ACT_OK;
  }

  __be16 wireProtocol = 0;
  struct portal_definition portal = {};
  if (bpf_skb_load_bytes(skb, __builtin_offsetof(struct ethhdr, h_proto), &wireProtocol, sizeof(wireProtocol)) != 0 ||
      host_egress_portal_definition(skb, wireProtocol, &portal) == false ||
      bpf_map_lookup_elem(&ext_portals, &portal) == NULL)
  {
    return TC_ACT_OK;
  }

  *handled = true;
  const bool isIPv6 = wireProtocol == BE_ETH_P_IPV6;
  if (switchboardPullPortalRoutingPrefix(skb) == false)
  {
    return TC_ACT_SHOT;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  struct packet_description pckt = {};
  if ((void *)(eth + 1) > data_end || eth->h_proto != wireProtocol)
  {
    return TC_ACT_SHOT;
  }
  if (isIPv6)
  {
    struct ipv6hdr *ip6h = (void *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end)
    {
      return TC_ACT_SHOT;
    }
    pckt.flow.proto = ip6h->nexthdr;
    bpf_memcpy(pckt.flow.srcv6, ip6h->saddr.s6_addr32, sizeof(pckt.flow.srcv6));
    bpf_memcpy(pckt.flow.dstv6, ip6h->daddr.s6_addr32, sizeof(pckt.flow.dstv6));
  }
  else
  {
    struct iphdr *iph = (void *)(eth + 1);
    if (switchboard_unfragmented_ipv4(iph, data_end) == false)
    {
      return TC_ACT_SHOT;
    }
    pckt.flow.proto = iph->protocol;
    pckt.flow.src = iph->saddr;
    pckt.flow.dst = iph->daddr;
  }
  bool parsed = pckt.flow.proto == IPPROTO_TCP ? parse_tcp(data, data_end, isIPv6, &pckt)
                                               : parse_udp(data, data_end, isIPv6, &pckt);
  if (parsed == false)
  {
    return TC_ACT_SHOT;
  }

  struct container_id containerID = {};
  struct portal_meta *portalMeta = NULL;
  __u16 targetPort = 0;
  if (switchboardResolveExternalPortalTarget(data, data_end, isIPv6, &pckt, &containerID, &portalMeta) != SWITCHBOARD_PORTAL_TARGET_RESOLVED ||
      portalMeta == NULL || containerID.hasID == false ||
      switchboardLookupWormholeTargetPort(portalMeta->slot, &containerID, &targetPort) == false)
  {
    return TC_ACT_SHOT;
  }

  __u32 zero = 0;
  struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zero);
  if (localSubnet == NULL)
  {
    return TC_ACT_SHOT;
  }
  if (switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet))
  {
    return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
  }

  // Encapsulation bypasses outbound routing, which learns the reverse
  // whitehole flow; learn it first, as container clients do.
  data_end = (void *)(long)skb->data_end;
  eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > data_end ||
      (isIPv6 ? switchboardMaybeLearnWhiteholeIPv6(eth, data_end) : switchboardMaybeLearnWhiteholeIPv4(eth, data_end)) != TC_ACT_OK)
  {
    return TC_ACT_SHOT;
  }

  __u32 machineFragment = switchboardMakeOverlayMachineIdentity(containerID.value[0], ((__u32)containerID.value[1] << 16) |
                          ((__u32)containerID.value[2] << 8) |
                          (__u32)containerID.value[3]);
  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(machineFragment);
  // A TSO super-packet is budgeted per wire segment, as relayed public ingress is.
  __u32 largestInnerPacket = 0;
  if (route == NULL || skb->len <= sizeof(struct ethhdr) || skb->len - sizeof(struct ethhdr) > 0xffffu ||
      switchboardSKBLargestL3Packet(skb, sizeof(struct ethhdr), &largestInnerPacket) == false)
  {
    return TC_ACT_SHOT;
  }
  // The sending stack sized this packet for a route that knows nothing of the
  // wormhole envelope: the device MTU for a local socket, or the inbound
  // link's for a packet this machine forwards. Tell the sender the path MTU,
  // as a router on the path would; this machine's stack delivers the reply to
  // the local socket or forwards it back toward a remote sender.
  if (largestInnerPacket > WORMHOLE_PUBLIC_INGRESS_L3_MTU)
  {
    return switchboardRefuseOversizedSKB(skb, isIPv6, WORMHOLE_PUBLIC_INGRESS_L3_MTU, SWITCHBOARD_TOO_BIG_TO_LOCAL_STACK);
  }
  if (switchboardEncapWormholeSKB(skb, (__u16)(skb->len - sizeof(struct ethhdr)), isIPv6 ? IPPROTO_IPV6 : IPPROTO_IPIP,
                                  route, &containerID) == false)
  {
    return TC_ACT_SHOT;
  }
  return TC_ACT_OK;
}

SEC("tcx/egress")
int host_egress(struct __sk_buff *skb)
{
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;

  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }
  // Neighbor discovery establishes addresses on this link even when the
  // packet names an address that is also registered for hosted ingress.
  if (host_egress_is_ipv6_neighbor_discovery(eth, data_end) || host_egress_is_exact_overlay_underlay(eth, data_end))
  {
    if (skb->mark == SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK) skb->mark = 0;
    return TC_ACT_OK;
  }
  bool wormhole = false;
  int result = host_egress_route_wormhole(skb, &wormhole);
  if (wormhole == false)
  {
    data_end = (void *)(long)skb->data_end;
    eth = (struct ethhdr *)(long)skb->data;
    if ((void *)(eth + 1) > data_end)
    {
      return TC_ACT_SHOT;
    }
    result = switchboardRouteOutboundEthFrame(skb, eth, data_end, SWITCHBOARD_TOO_BIG_TO_LOCAL_STACK);
  }
  if (skb->mark == SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK)
  {
    skb->mark = 0;
  }
  return result;
}
