#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>

#include <switchboard/kernel/egress.routing.h>
#include <switchboard/kernel/container.egress.policy.h>
#include <switchboard/kernel/overlay.egress.device.h>
#include <switchboard/kernel/packet.too.big.h>
#include <switchboard/kernel/portal.routing.h>

__attribute__((__always_inline__)) static inline bool switchboardPrivateDirectLinkLocalRouteMatches(
    struct ethhdr *eth, void *end, struct ipv6hdr *outer)
{
  if ((void *)(outer + 2) > end || outer->nexthdr != IPPROTO_IPV6 ||
      outer->saddr.s6_addr[0] != 0xfe || (outer->saddr.s6_addr[1] & 0xc0) != 0x80 ||
      outer->daddr.s6_addr[0] != 0xfe || (outer->daddr.s6_addr[1] & 0xc0) != 0x80) return false;
  struct ipv6hdr *inner = outer + 1;
  if (!switchboardContainerNetworkPrefixMatchesIPv6(inner->saddr.s6_addr) ||
      !switchboardContainerNetworkPrefixMatchesIPv6(inner->daddr.s6_addr)) return false;
  struct switchboard_overlay_machine_route_key key = {};
  if (!overlayRouteKeyFromIPv6(inner->daddr.s6_addr32, &key)) return false;
  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(key.fragment);
  return route != NULL && route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 &&
      route->use_gateway_mac == SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC &&
      bpf_memcmp(outer->saddr.s6_addr, route->source6, sizeof(route->source6)) == 0 &&
      bpf_memcmp(outer->daddr.s6_addr, route->next_hop6, sizeof(route->next_hop6)) == 0 &&
      bpf_memcmp(eth->h_dest, route->next_hop_mac, sizeof(route->next_hop_mac)) == 0;
}

// Runs on the host endpoint after NETKIT_PASS. The peer only creates this
// marker after the same exact link-local direct route has passed this check.
// This hook repeats the proof before choosing the physical device, so a mark
// from untrusted traffic cannot authorize transit.
SEC("tcx/ingress")
int ct_link_ingress(struct __sk_buff *skb)
{
  if (skb->mark != SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK) return TC_ACT_OK;
  skb->mark = 0;
  void *end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > end || eth->h_proto != BE_ETH_P_IPV6) return TC_ACT_SHOT;
  struct ipv6hdr *outer = (void *)(eth + 1);
  if (!switchboardPrivateDirectLinkLocalRouteMatches(eth, end, outer)) return TC_ACT_SHOT;
  struct switchboard_overlay_egress_device6_value *egress = overlayEgressDevice6Lookup(outer->saddr.s6_addr);
  if (egress == NULL || !egress->ifindex) return TC_ACT_SHOT;
  bpf_memcpy(eth->h_source, egress->source_mac, ETH_ALEN);
  return bpf_redirect(egress->ifindex, 0);
}

// A wormhole this cluster serves from a container on another machine. Same-site
// delivery encapsulates the unchanged packet, with the wormhole provenance
// header, straight to the serving machine's underlay address. Host routing
// cannot carry it: the address's prefix owner would be an extra forwarding hop.
__attribute__((__always_inline__)) static inline int containerEncapRemoteWormhole(struct __sk_buff *skb,
                                                                                  struct ethhdr *eth,
                                                                                  void *data_end,
                                                                                  const struct container_id *containerID,
                                                                                  bool isIPv6)
{
  __u32 machineFragment = switchboardMakeOverlayMachineIdentity(containerID->value[0], ((__u32)containerID->value[1] << 16) |
                          ((__u32)containerID->value[2] << 8) |
                          (__u32)containerID->value[3]);
  struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(machineFragment);
  if (skb->len <= sizeof(struct ethhdr) || skb->len - sizeof(struct ethhdr) > 0xffffu)
  {
    return NETKIT_DROP;
  }
  // This branch bypasses normal outbound routing, which learns the reverse
  // whitehole flow before forwarding. Preserve that reply authorization
  // before encapsulation changes the packet headers.
  int learned = isIPv6 ? switchboardMaybeLearnWhiteholeIPv6(eth, data_end)
                       : switchboardMaybeLearnWhiteholeIPv4(eth, data_end);
  if (route == NULL || learned != TC_ACT_OK)
  {
    return NETKIT_DROP;
  }
  // The container's default route carries the wormhole request budget, so its
  // stack sizes these packets to fit (Neuron's container default-route MTU).
  // Only a sender that overrides path MTU, such as a PMTU probe, exceeds it;
  // the envelope would no longer fit the underlay, so refuse and count it.
  // The container ingress policy admits no ICMP to the container address, so
  // the route MTU, not Packet Too Big, is what leaves room here.
  const __u32 interContainerMTU = containerInterContainerMTU();
  __u32 largestInnerPacket = 0;
  if (switchboardSKBLargestL3Packet(skb, sizeof(struct ethhdr), &largestInnerPacket) == false)
  {
    return NETKIT_DROP;
  }
  if (interContainerMTU != 0 && largestInnerPacket > switchboardPacketBudgetContainerWormholeRequestMTU(interContainerMTU))
  {
    switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
    return NETKIT_DROP;
  }
  __u16 innerBytes = (__u16)(skb->len - sizeof(struct ethhdr));
  if (switchboardEncapWormholeSKB(skb, innerBytes, isIPv6 ? IPPROTO_IPV6 : IPPROTO_IPIP, route, containerID) == false)
  {
    return NETKIT_DROP;
  }
  return NETKIT_PASS;
}

// This program is attached as BPF_NETKIT_PEER using the host-side primary
// ifindex. Upstream netkit resolves that attach type to the peer endpoint, and
// netkit_xmit() runs the program attached to the transmitting endpoint. That
// makes this the container -> host egress hook after packets leave the
// container network stack. If the destination is another local container,
// preserve any wormhole source tuple first and then forward there; otherwise
// forward toward the NIC.

SEC("netkit/peer")
int ct_egress(struct __sk_buff *skb)
{
  // QUIC sockets send UDP_SEGMENT trains. The peer's single-segment GSO
  // budget makes the kernel cut each train before this hook, and every
  // resulting datagram carries its QUIC payload in page fragments. Bring the
  // headers and the QUIC routing CID into the linear head first, or portal
  // resolution cannot read the CID and drops the datagram.
  if (switchboardPullPortalRoutingPrefix(skb) == false)
  {
    return NETKIT_DROP;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  __be16 protocol = skb->protocol;
  void *l3_data = data;
  struct ethhdr *eth = (struct ethhdr *)data;

  if ((void *)(eth + 1) <= data_end && eth->h_proto == protocol)
  {
    l3_data = (void *)(eth + 1);
  }

  __u32 interContainerMTU = containerInterContainerMTU();
  __u32 l3Offset = (__u32)((const __u8 *)l3_data - (const __u8 *)data);
  __u32 l3Length = ((__u32)skb->len > l3Offset) ? ((__u32)skb->len - l3Offset) : 0u;
  if (interContainerMTU != 0 && l3Length > interContainerMTU)
  {
    switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
    return NETKIT_DROP;
  }

  __u8 networkMode = containerNetworkMode();
  if (networkMode == CONTAINER_NETWORK_DENY || networkMode == CONTAINER_NETWORK_RESERVED_2 ||
      networkMode > CONTAINER_NETWORK_DECLARED_ONLY)
  {
    return NETKIT_DROP;
  }

  // Public-ingress wormhole replies can target either another local
  // container or a remote destination. Authenticate and preserve their
  // external source tuple at this per-container hook, where the exact owner
  // identity is available, before any host-wide routing step.
  skb->mark = 0;
  skb->priority = 0;
  int wormholeReply = SWITCHBOARD_WORMHOLE_REPLY_NONE;
  if (protocol == BE_ETH_P_IP)
  {
    wormholeReply = switchboardRewriteWormholeSourceIPv4SKB(skb);
  }
  else if (protocol == BE_ETH_P_IPV6)
  {
    wormholeReply = switchboardRewriteWormholeSourceIPv6SKB(skb);
  }
  if (wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_DROP)
  {
    return NETKIT_DROP;
  }
  if (wormholeReply != SWITCHBOARD_WORMHOLE_REPLY_NONE)
  {
    skb->mark = SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK;
  }

  // A public rewrite can invalidate packet pointers. Re-establish the view
  // before applying egress policy or routing the authenticated reply.
  data = (void *)(long)skb->data;
  data_end = (void *)(long)skb->data_end;
  l3_data = data;
  eth = (struct ethhdr *)data;
  if ((void *)(eth + 1) <= data_end && eth->h_proto == protocol)
  {
    l3_data = (void *)(eth + 1);
  }

  // Fail closed on an IPv6 source this container does not own: neither its
  // container address nor a whitehole tuple bound to it.
  if (protocol == BE_ETH_P_IPV6 && wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_NONE &&
      containerIPv6SourceAuthorized((struct ipv6hdr *)l3_data, data_end) == false)
  {
    return NETKIT_DROP;
  }
  // IPv4 has no container address: only an exact whitehole tuple qualifies.
  if (protocol == BE_ETH_P_IP && wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_NONE &&
      containerIPv4SourceAuthorized((struct iphdr *)l3_data, data_end) == false)
  {
    return NETKIT_DROP;
  }

  // The container/netkit MTU protects private overlay delivery.  Public
  // Wormhole replies have a narrower route-specific contract: they may leave
  // the private jumbo path only after exact flow authentication, and must fit
  // the same 1448-byte inner budget used for remote public ingress.
  //
  // The budget follows the path the reply actually takes, as the container's
  // kernel routes do. A reply to a cluster container address (a private
  // client that dialed the routable address) is carried by the private
  // overlay, and the container's more-specific container-network route
  // presents the interContainerMTU checked above. Holding it to 1448 would
  // silently drop every reply the kernel correctly sized for that route.
  // Every other destination leaves on the public path, where the container's
  // 1448-byte default-route metric and this cap agree.
  l3Offset = (__u32)((const __u8 *)l3_data - (const __u8 *)data);
  l3Length = ((__u32)skb->len > l3Offset) ? ((__u32)skb->len - l3Offset) : 0u;
  if (wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_PUBLIC &&
      l3Length > WORMHOLE_PUBLIC_INGRESS_L3_MTU)
  {
    bool privateOverlayReply = false;
    if (protocol == BE_ETH_P_IPV6 && interContainerMTU != 0)
    {
      struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
      if ((void *)(ip6h + 1) > data_end)
      {
        return NETKIT_DROP;
      }
      privateOverlayReply = switchboardContainerNetworkPrefixMatchesIPv6(ip6h->daddr.s6_addr);
    }
    if (privateOverlayReply == false)
    {
      switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
      return NETKIT_DROP;
    }
  }

  // A reply is authenticated against the selected server's exact public
  // wormhole flow before reaching this point.  Its destination is the
  // originating whitehole tuple, whose binding is the authoritative client
  // container owner.  Keep a local reply on the netkit path instead of
  // handing it to host routing (which cannot return it to the client netkit).
  if (wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_PUBLIC)
  {
    struct switchboard_whitehole_binding clientBinding = {};
    struct switchboard_l4_ports l4 = {};
    __u32 zeroidx = 0;
    struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
    bool localClient = false;

    if (protocol == BE_ETH_P_IP)
    {
      struct iphdr *iph = (struct iphdr *)l3_data;
      if (switchboard_unfragmented_ipv4(iph, data_end) == false ||
          switchboard_parse_l4_ports((void *)(iph + 1), data_end, iph->protocol,
                                     l3Offset + sizeof(struct iphdr), &l4) == false)
      {
        return NETKIT_DROP;
      }
      localClient = whitehole_binding_lookup(iph->protocol, false, &iph->daddr, l4.dest, &clientBinding) &&
                    clientBinding.container.hasID &&
                    switchboardContainerIDTargetsLocalMachine(&clientBinding.container, localSubnet);
    }
    else if (protocol == BE_ETH_P_IPV6)
    {
      struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
      if ((void *)(ip6h + 1) > data_end ||
          switchboard_parse_l4_ports((void *)(ip6h + 1), data_end, ip6h->nexthdr,
                                     l3Offset + sizeof(struct ipv6hdr), &l4) == false)
      {
        return NETKIT_DROP;
      }
      localClient = whitehole_binding_lookup(ip6h->nexthdr, true, ip6h->daddr.s6_addr, l4.dest, &clientBinding) &&
                    clientBinding.container.hasID &&
                    switchboardContainerIDTargetsLocalMachine(&clientBinding.container, localSubnet);
    }

    if (localClient)
    {
      return redirectContainerFragment(clientBinding.container.value[4], false) ? NETKIT_REDIRECT : NETKIT_DROP;
    }
  }

  bool privateSiteFlow = false;
  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
    if ((void *)(ip6h + 1) > data_end) return NETKIT_DROP;
    privateSiteFlow = switchboardCrossSiteContainerFlow(ip6h->saddr.s6_addr, ip6h->daddr.s6_addr);
  }
  // Public application ingress may use unrestricted policy, but its private
  // cross-site sockets still require an exact authenticated session lease.
  if ((networkMode == CONTAINER_NETWORK_DECLARED_ONLY || privateSiteFlow) &&
      wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_NONE)
  {
    if (protocol == BE_ETH_P_IP)
    {
      struct iphdr *iph = (struct iphdr *)l3_data;
      // A bound whitehole tuple may dial any public destination, including a
      // wormhole this cluster serves. Such a flow must still reach portal
      // resolution below, which encapsulates it straight to the serving
      // machine instead of handing it to host routing.
      if (switchboard_unfragmented_ipv4(iph, data_end) == false ||
          containerWhiteholePublicEgressIPv4(iph, data_end) == false)
      {
        return NETKIT_DROP;
      }
    }
    else if (protocol == BE_ETH_P_IPV6)
    {
      struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
      if ((void *)(ip6h + 1) > data_end)
      {
        return NETKIT_DROP;
      }
      // The same holds for IPv6. Skipping portal resolution would hand the
      // packet to the hosted-ingress route of the address's prefix owner.
      if (containerWhiteholePublicEgressIPv6(ip6h, data_end) == false &&
          containerDeclaredInternalEgressIPv6(ip6h, data_end) == false)
      {
        return NETKIT_DROP;
      }
    }
    else
    {
      return NETKIT_DROP;
    }
  }

  if (protocol == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)l3_data;
    if (switchboard_unfragmented_ipv4(iph, data_end) == false)
    {
      return NETKIT_DROP;
    }

    if (wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_NONE)
    {
      struct packet_description pckt = {};
      pckt.flow.proto = iph->protocol;
      pckt.flow.src = iph->saddr;
      pckt.flow.dst = iph->daddr;
      if (pckt.flow.proto == IPPROTO_TCP)
      {
        if (parse_tcp(data, data_end, false, &pckt) == false)
        {
          return NETKIT_DROP;
        }
      }
      else if (pckt.flow.proto == IPPROTO_UDP)
      {
        if (parse_udp(data, data_end, false, &pckt) == false)
        {
          return NETKIT_DROP;
        }
      }
      else
      {
        goto forward_to_host;
      }

      struct container_id containerID = {};
      struct portal_meta *portalMeta = NULL;
      int portalTarget = switchboardResolveExternalPortalTarget(data, data_end, false, &pckt, &containerID, &portalMeta);
      if (portalTarget == SWITCHBOARD_PORTAL_TARGET_DROP)
      {
        return NETKIT_DROP;
      }

      if (portalTarget == SWITCHBOARD_PORTAL_TARGET_RESOLVED)
      {
        __u16 targetPort = 0;
        if (portalMeta == NULL || switchboardLookupWormholeTargetPort(portalMeta->slot, &containerID, &targetPort) == false)
        {
          return NETKIT_DROP;
        }

        __u32 zeroidx = 0;
        struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
        if (switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet))
        {
          struct portal_definition portal = {};
          if (switchboardPacketPortalDefinition(&pckt, false, &portal) == false ||
              switchboardLearnPublicWormholeFlowIPv4(&pckt, &containerID, targetPort, &portal, SWITCHBOARD_WORMHOLE_NO_OWNER_SLOT) == false ||
              switchboardRewriteWormholeIPv4TargetSKB(skb, &pckt, targetPort) == false)
          {
            return NETKIT_DROP;
          }
          skb->mark = SWITCHBOARD_WORMHOLE_SKB_MARK;
          return redirectContainerFragment(containerID.value[4], false) ? NETKIT_REDIRECT : NETKIT_DROP;
        }

        return containerEncapRemoteWormhole(skb, eth, data_end, &containerID, false);
      }
    }

    // An unrestricted container may send IPv4 only when it declared an IPv4
    // need. A declaredOnly flow was already authorized exactly.
    if (wormholeReply == SWITCHBOARD_WORMHOLE_REPLY_NONE && networkMode == CONTAINER_NETWORK_UNRESTRICTED &&
        containerRequiresPublic4() == false)
    {
      return NETKIT_DROP;
    }
  }

  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ipv6h = (struct ipv6hdr *)l3_data;

    if ((void *)(ipv6h + 1) > data_end)
    {
      return NETKIT_DROP;
    }

    __be8 *daddr6 = ipv6h->daddr.s6_addr;

    if (localSubnetContainsDaddr(daddr6))
    {
      // Let the host's per-container /128 route deliver same-machine traffic.
      // A direct bpf_redirect() to an L3 netkit strips its synthetic Ethernet
      // placeholder before the target netkit transmit path and drops the skb.
      skb->mark = 0;
      return NETKIT_PASS;
    }
    // these will only be router solitication messages if we've
    // disabled multicast on the interface
    else if (isMulticast(daddr6))
    {
      return NETKIT_DROP;
    }

    struct packet_description pckt = {};
    pckt.flow.proto = ipv6h->nexthdr;
    bpf_memcpy(pckt.flow.srcv6, ipv6h->saddr.s6_addr32, sizeof(pckt.flow.srcv6));
    bpf_memcpy(pckt.flow.dstv6, ipv6h->daddr.s6_addr32, sizeof(pckt.flow.dstv6));

    if (pckt.flow.proto == IPPROTO_TCP)
    {
      if (parse_tcp(data, data_end, true, &pckt) == false)
      {
        return NETKIT_DROP;
      }
    }
    else if (pckt.flow.proto == IPPROTO_UDP)
    {
      if (parse_udp(data, data_end, true, &pckt) == false)
      {
        return NETKIT_DROP;
      }
    }
    else
    {
      goto forward_to_host;
    }

    struct container_id containerID = {};
    struct portal_meta *portalMeta = NULL;
    int portalTarget = switchboardResolveExternalPortalTarget(data, data_end, true, &pckt, &containerID, &portalMeta);
    if (portalTarget == SWITCHBOARD_PORTAL_TARGET_DROP)
    {
      return NETKIT_DROP;
    }

    if (portalTarget == SWITCHBOARD_PORTAL_TARGET_RESOLVED)
    {
      __u16 targetPort = 0;
      if (portalMeta == NULL || switchboardLookupWormholeTargetPort(portalMeta->slot, &containerID, &targetPort) == false)
      {
        return NETKIT_DROP;
      }

      __u32 zeroidx = 0;
      struct local_container_subnet6 *localSubnet = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
      if (switchboardContainerIDTargetsLocalMachine(&containerID, localSubnet))
      {
        struct portal_definition portal = {};
        if (switchboardPacketPortalDefinition(&pckt, true, &portal) == false ||
            switchboardLearnPublicWormholeFlowIPv6(&pckt, &containerID, targetPort, &portal, SWITCHBOARD_WORMHOLE_NO_OWNER_SLOT) == false ||
            switchboardRewriteWormholeIPv6TargetSKB(skb, &pckt, &containerID, targetPort) == false)
        {
          return NETKIT_DROP;
        }
        skb->mark = SWITCHBOARD_WORMHOLE_SKB_MARK;
        return redirectContainerFragment(containerID.value[4], false) ? NETKIT_REDIRECT : NETKIT_DROP;
      }

      return containerEncapRemoteWormhole(skb, eth, data_end, &containerID, true);
    }
  }

forward_to_host: ;
  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end)
  {
    return NETKIT_DROP;
  }

  // NETKIT_L3 skbs already carry an ETH_HLEN placeholder with h_proto set.
  // Prepending another Ethernet header here corrupts outbound frames on the
  // host NIC by leaving the original placeholder in front of the IPv6 packet.
  if (from_us_to_gateway(eth) == false)
  {
    return NETKIT_DROP;
  }

  eth->h_proto = protocol;

  int outbound_action = switchboardRouteOutboundEthFrame(skb, eth, data_end, SWITCHBOARD_TOO_BIG_UNCHECKED);
  if (outbound_action == TC_ACT_REDIRECT) return NETKIT_REDIRECT;
  if (outbound_action != TC_ACT_OK) return NETKIT_DROP;

  data_end = (void *)(long)skb->data_end;
  eth = (struct ethhdr *)(long)skb->data;
  if ((void *)(eth + 1) > data_end) return NETKIT_DROP;
  // Only the ordinary private, direct, link-local route crosses this handoff.
  // Routed ULA/global paths retain their established host-stack behavior.
  if (eth->h_proto == BE_ETH_P_IPV6 &&
      switchboardPrivateDirectLinkLocalRouteMatches(eth, data_end, (struct ipv6hdr *)(eth + 1)))
    skb->mark = SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK;

  // L3 netkit packets carry only a synthetic Ethernet placeholder, so a
  // direct bpf_redirect() to a MAC device is rejected by skb_do_redirect().
  // PASS lets netkit remove that placeholder and gives the packet to the host
  // stack, which routes it through the existing host-egress program.
  return NETKIT_PASS;
}
