#include <linux/tcp.h>
#include <linux/udp.h>

#include <asm/byteorder.h> // __constant_htonl

#include <ebpf/kernel/includes.h>

#include <switchboard/common/constants.h>
#include <switchboard/common/balancer.policy.h>
#include <switchboard/common/structs.h>

#include <switchboard/kernel/jhash.h>
#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/packet.too.big.h>
#include <switchboard/kernel/services.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/kernel/maps.h>
#include <switchboard/kernel/overlay.maps.h>
#include <switchboard/kernel/layer4.h>
#include <switchboard/kernel/encap.h>
#include <switchboard/kernel/quic.h>
#include <switchboard/kernel/portal.routing.h>
#include <switchboard/kernel/whitehole.routing.h>

#ifndef SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
#define SWITCHBOARD_DEV_FAKE_IPV4_ROUTE 0
#endif

__attribute__((__always_inline__)) static inline bool containsContainerNetworkIPv6(const __u32 dstv6[4])
{
  const __u8 *bytes = (const __u8 *)dstv6;
  return bytes[0] == container_network_subnet6.value[0] && bytes[1] == container_network_subnet6.value[1] && bytes[2] == container_network_subnet6.value[2] && bytes[3] == container_network_subnet6.value[3] && bytes[4] == container_network_subnet6.value[4] && bytes[5] == container_network_subnet6.value[5] && bytes[6] == container_network_subnet6.value[6] && bytes[7] == container_network_subnet6.value[7] && bytes[8] == container_network_subnet6.value[8] && bytes[9] == container_network_subnet6.value[9] && bytes[10] == container_network_subnet6.value[10];
}

__attribute__((__always_inline__)) static inline __u8 ownedRoutablePolicyIPv4(__be32 dest_ip)
{
  struct switchboard_owned_routable_prefix4_key key = {
      .prefixlen = 32,
      .addr = dest_ip,
  };

  const __u8 *policy = bpf_map_lookup_elem(&owned_pfx4, &key);
  return policy ? *policy : 0;
}

__attribute__((__always_inline__)) static inline __u8 ownedRoutablePolicyIPv6(const __u32 dstv6[4])
{
  struct switchboard_owned_routable_prefix6_key key = {
      .prefixlen = 128,
  };
  bpf_memcpy(key.addr, dstv6, sizeof(key.addr));

  const __u8 *policy = bpf_map_lookup_elem(&owned_pfx6, &key);
  return policy ? *policy : 0;
}

__attribute__((__always_inline__)) static inline struct switchboard_overlay_machine_route *balancerLookupOverlayMachineRouteForContainer(const struct container_id *containerID,
                                                                                                                                  const struct local_container_subnet6 *localcontainersubnet6)
{
  if (containerID == NULL || containerID->hasID == false)
  {
    return NULL;
  }

  // Userspace keys ovl_mach_full by the full overlay machine identity, which
  // carries the datacenter byte in its top eight bits. A 24-bit key never
  // matches and would leave every lookup to the ambiguous low-8 alias.
  __u32 identity = switchboardMakeOverlayMachineIdentity(containerID->value[0],
                                                         ((__u32)containerID->value[1] << 16) |
                                                             ((__u32)containerID->value[2] << 8) |
                                                             (__u32)containerID->value[3]);
  if (identity == 0)
  {
    return NULL;
  }

  struct switchboard_overlay_machine_route_key key = {
      .fragment = identity,
  };

  struct switchboard_overlay_machine_route *route = bpf_map_lookup_elem(&ovl_mach_full, &key);
  if (route != NULL)
  {
    return route;
  }

  // The low-8 alias cannot prove the datacenter, so it may only resolve
  // machines in this machine's own datacenter.
  if (localcontainersubnet6 == NULL || containerID->value[0] != localcontainersubnet6->dpfx)
  {
    return NULL;
  }

  key.fragment = identity & 0xFFu;
  if (key.fragment == 0)
  {
    return NULL;
  }

  return bpf_map_lookup_elem(&ovl_mach_low8, &key);
}

#if SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
__attribute__((__always_inline__)) static inline bool set_container_id_from_routable_ipv4(struct container_id *containerID, __be32 dst, const struct local_container_subnet6 *localcontainersubnet6)
{
  const __u8 *dst_bytes = (const __u8 *)&dst;
  __u8 machine_fragment = dst_bytes[2];
  __u8 container_fragment = dst_bytes[3];

  if (localcontainersubnet6 == NULL || machine_fragment == 0 || container_fragment == 0)
  {
    return false;
  }

  containerID->value[0] = localcontainersubnet6->dpfx;
  containerID->value[1] = localcontainersubnet6->mpfx[0];
  containerID->value[2] = localcontainersubnet6->mpfx[1];
  containerID->value[3] = machine_fragment;
  containerID->value[4] = container_fragment;
  containerID->hasID = true;

  return true;
}

__attribute__((__always_inline__)) static inline bool set_container_id_from_routable_ipv6(struct container_id *containerID, const __u32 dstv6[4], const struct local_container_subnet6 *localcontainersubnet6)
{
  const __u8 *bytes = (const __u8 *)dstv6;
  __u8 datacenter_fragment = bytes[11];
  __u8 machine_fragment0 = bytes[12];
  __u8 machine_fragment1 = bytes[13];
  __u8 machine_fragment2 = bytes[14];
  __u8 container_fragment = bytes[15];

  if (localcontainersubnet6 == NULL || datacenter_fragment == 0 || container_fragment == 0)
  {
    return false;
  }

  containerID->value[0] = datacenter_fragment;
  containerID->value[1] = machine_fragment0;
  containerID->value[2] = machine_fragment1;
  containerID->value[3] = machine_fragment2;
  containerID->value[4] = container_fragment;
  containerID->hasID = true;

  return true;
}
#endif

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} sb_nomap_drop SEC(".maps");

#define XDP_CONTINUE 999

__attribute__((__always_inline__)) static inline int process_l3_headers(struct packet_description *pckt, __u64 off, __u16 *packet_len, void *data, void *data_end, bool is_ipv6)
{
  if (is_ipv6)
  {
    struct ipv6hdr *ip6h = data + off;

    if ((void *)(ip6h + 1) > data_end)
    {
      return XDP_DROP;
    }

    if (ip6h->nexthdr == IPPROTO_TCP || ip6h->nexthdr == IPPROTO_UDP)
    {
      pckt->flow.proto = ip6h->nexthdr;
      *packet_len = bpf_ntohs(ip6h->payload_len) + sizeof(struct ipv6hdr);
      bpf_memcpy(pckt->flow.srcv6, ip6h->saddr.s6_addr32, 16);
      bpf_memcpy(pckt->flow.dstv6, ip6h->daddr.s6_addr32, 16);
    }
    else if (switchboardBalancerPassesIPv6ToKernel(ip6h->nexthdr))
    {
      return XDP_PASS;
    }
    // drop fragments and IPv6 extension headers the balancer does not own.
    else
    {
      return XDP_DROP;
    }
  }
  else
  {
    struct iphdr *iph = data + off;

    if ((void *)(iph + 1) > data_end)
    {
      return XDP_DROP;
    }

    // ihl contains len of ipv4 header in 32bit words
    if (switchboard_unfragmented_ipv4(iph, data_end) == false)
    {
      return XDP_DROP; // drop ipv4 headers that contain ip options
    }

    if (iph->protocol == IPPROTO_TCP || iph->protocol == IPPROTO_UDP)
    {
      pckt->flow.proto = iph->protocol;
      *packet_len = bpf_ntohs(iph->tot_len);
      pckt->flow.src = iph->saddr;
      pckt->flow.dst = iph->daddr;
    }
    else if (iph->protocol == IPPROTO_ICMP)
    {
      return XDP_PASS;
    }
    else
    {
      return XDP_DROP; // drop fragments
    }
  }

  return XDP_CONTINUE;
}

__attribute__((__always_inline__)) static inline int process_packet(struct xdp_md *xdp, __u64 off, bool is_ipv6, __u8 policy)
{
  void *data = (void *)(long)xdp->data;
  void *data_end = (void *)(long)xdp->data_end;
  __u32 zeroidx = 0;

  struct container_id containerID = {.value = {0}, .hasID = false};

  struct packet_description pckt = {};
  __u16 packet_len;

  int action = process_l3_headers(&pckt, off, &packet_len, data, data_end, is_ipv6);

  if (action != XDP_CONTINUE)
  {
    return action;
  }

  if (pckt.flow.proto == IPPROTO_TCP)
  {
    if (!parse_tcp(data, data_end, is_ipv6, &pckt))
    {
      return XDP_DROP;
    }
  }
  else // we already dropped any other protocols in process_l3_headers so must be UDP
  {
    if (!parse_udp(data, data_end, is_ipv6, &pckt))
    {
      return XDP_DROP;
    }
  }

  struct switchboard_whitehole_binding whitehole_binding = {};
  bool whitehole_bound = whitehole_binding_lookup(pckt.flow.proto,
                                                  is_ipv6,
                                                  is_ipv6 ? (const void *)pckt.flow.dstv6 : (const void *)&pckt.flow.dst,
                                                  pckt.flow.port16[1],
                                                  &whitehole_binding);

  if (whitehole_bound)
  {
    struct switchboard_whitehole_binding reply_binding = {};
    if (whitehole_reply_binding_lookup(&pckt.flow, &whitehole_binding, &reply_binding) == false)
    {
      return XDP_DROP;
    }

    bpf_memcpy(&containerID, &reply_binding.container, sizeof(containerID));
  }

  struct portal_definition portal = {};

  if (is_ipv6)
  {
    bpf_memcpy(portal.addr6, pckt.flow.dstv6, 16);
  }
  else
  {
    portal.addr4 = pckt.flow.dst;
  }

  portal.port = pckt.flow.port16[1];
  portal.proto = pckt.flow.proto;

  struct portal_meta *portal_meta = NULL;
  if (whitehole_bound == false)
  {
    portal_meta = bpf_map_lookup_elem(&ext_portals, &portal); // check if this is an open portal
  }

  // An exact dedicated address has no native TCP/UDP fallback. A shared
  // address still belongs to the host on a miss, including management ports.
  if (!portal_meta && !whitehole_bound && policy == SWITCHBOARD_OWNED_WORMHOLE_ONLY)
  {
    __u64 *drops = bpf_map_lookup_elem(&sb_nomap_drop, &zeroidx);
    if (drops) *drops += 1;
    return XDP_DROP;
  }

#if SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
  struct local_container_subnet6 *localcontainersubnet6 = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
  bool direct_fake_delivery = false;

  if (!portal_meta && !is_ipv6 && localcontainersubnet6 && policy)
  {
    direct_fake_delivery = set_container_id_from_routable_ipv4(&containerID, pckt.flow.dst, localcontainersubnet6);
  }
  else if (!portal_meta && is_ipv6 && localcontainersubnet6 && policy)
  {
    direct_fake_delivery = set_container_id_from_routable_ipv6(&containerID, pckt.flow.dstv6, localcontainersubnet6);
  }
#endif

#if SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
  if (!portal_meta && !direct_fake_delivery && !whitehole_bound)
#else
  if (!portal_meta && !whitehole_bound)
#endif
  {
    return XDP_PASS;
  }

  // Retired portal flags never authorize delivery.
  if (portal_meta != NULL && (portal_meta->flags & F_RETIRED_PORTAL_FLAGS))
  {
    return XDP_DROP;
  }

  struct quic_route_result quic_route = {};

#if SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
  if (!direct_fake_delivery)
  {
#endif
    if (whitehole_bound)
    {
      // no additional action here
    }
    else if (portal_meta->flags & F_QUIC_PORTAL)
    {
      parse_quic_route(&quic_route, portal_meta, data, data_end, is_ipv6, &pckt.flow);
      bpf_memcpy(&containerID, &quic_route.containerID, sizeof(struct container_id));

      if (containerID.hasID)
      {
        // no action here
      }
      else if (quic_route.fallback_allowed == false) // only Initial may fall back to tuple hashing
      {
        return XDP_DROP; // either packet too short or CID length/authentication is invalid
      }
    }
    else
    {
      switchboardConnectionTableLookup(&containerID, &pckt);
    }

    if (containerID.hasID == false)
    {
      if (portal_meta == NULL)
      {
        return XDP_DROP;
      }

      switchboardSelectContainer(&containerID, &pckt, portal_meta, is_ipv6);

      if (containerID.hasID == false)
      {
        return XDP_DROP;
      }
    }
#if SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
  }
#endif

#if !SWITCHBOARD_DEV_FAKE_IPV4_ROUTE
  struct local_container_subnet6 *localcontainersubnet6 = bpf_map_lookup_elem(&lc_subnet, &zeroidx);
#endif

  __u16 target_port = 0;
  if (portal_meta != NULL)
  {
    bool target_found = switchboardLookupWormholeTargetPort(portal_meta->slot, &containerID, &target_port);

    if (target_found == false &&
        (portal_meta->flags & F_QUIC_PORTAL) &&
        quic_route.had_valid_prodigy_cid &&
        quic_route.fallback_allowed)
    {
      containerID = (struct container_id) {};
      switchboardSelectContainer(&containerID, &pckt, portal_meta, is_ipv6);
      if (containerID.hasID)
      {
        target_found = switchboardLookupWormholeTargetPort(portal_meta->slot, &containerID, &target_port);
      }
    }

    if (target_found == false)
    {
      return XDP_DROP;
    }
  }

  if (localcontainersubnet6)
  {
    bool localDelivery = (bpf_memcmp(containerID.value, localcontainersubnet6, 4) == 0);

    if (localDelivery)
    {
      // Keep same-machine public ingress unchanged for host TC.  XDP metadata
      // is not guaranteed to survive native-driver XDP_PASS conversion into
      // an skb, while host_ingress already owns the local portal selection,
      // flow learning, tuple rewrite, and container redirect.
      return XDP_PASS;
    }

    // Public portals support an ordinary 1500-byte external L3 path. The
    // userspace admission boundary requires another 52 bytes on every host
    // before a wormhole can open; enforce the paired inner bound before the
    // worst-case IPv6-underlay encapsulation. A larger packet is answered
    // with Packet Too Big (or Fragmentation Needed) back out of this link.
    if (portal_meta != NULL && packet_len > WORMHOLE_PUBLIC_INGRESS_L3_MTU)
    {
      return switchboardRefuseOversizedXDP(xdp, is_ipv6, WORMHOLE_PUBLIC_INGRESS_L3_MTU);
    }

    struct switchboard_overlay_machine_route *overlayRoute = balancerLookupOverlayMachineRouteForContainer(&containerID, localcontainersubnet6);
    bool overlayEncapped = false;
    if (overlayRoute != NULL)
    {
      overlayEncapped = portal_meta == NULL
                            ? encap_v6_route(xdp, overlayRoute, packet_len, is_ipv6)
                            : encap_wormhole_route(xdp, overlayRoute, &containerID, packet_len, is_ipv6);
    }
    else if (portal_meta == NULL)
    {
      overlayEncapped = encap_v6(xdp, localDelivery, localcontainersubnet6, &containerID, packet_len, is_ipv6);
    }

    if (!overlayEncapped)
    {
      return XDP_DROP;
    }

    return XDP_TX; // send encapsulated packet back out the interface to the router
  }
  return XDP_PASS;
}

SEC("xdp")
int bal_ingress(struct xdp_md *xdp)
{
  void *data = (void *)(long)xdp->data;
  void *data_end = (void *)(long)xdp->data_end;

  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
  {
    return XDP_DROP;
  }

  __u32 eth_proto = eth->h_proto;

  if (eth_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);

    if ((void *)(iph + 1) > data_end)
    {
      return XDP_DROP;
    }

    const __u8 policy = ownedRoutablePolicyIPv4(iph->daddr);
    if (policy)
    {
      return process_packet(xdp, sizeof(struct ethhdr), false, policy);
    }
  }
  else if (eth_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);

    if ((void *)(ip6h + 1) > data_end)
    {
      return XDP_DROP;
    }

    const bool container = containsContainerNetworkIPv6(ip6h->daddr.s6_addr32);
    const __u8 policy = container ? 0 : ownedRoutablePolicyIPv6(ip6h->daddr.s6_addr32);
    if (container || policy)
    {
      return process_packet(xdp, sizeof(struct ethhdr), true, policy);
    }
  }

  return XDP_PASS;
}
