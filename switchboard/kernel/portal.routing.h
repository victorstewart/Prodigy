#pragma once

#include <switchboard/common/constants.h>
#include <switchboard/common/local_container_subnet.h>
#include <switchboard/kernel/jhash.h>
#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/services.h>
#include <switchboard/kernel/layer4.h>
#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/maps.h>
#include <switchboard/kernel/quic.h>
#include <switchboard/kernel/structs.h>

enum {
  SWITCHBOARD_PORTAL_TARGET_NONE = 0,
  SWITCHBOARD_PORTAL_TARGET_RESOLVED = 1,
  SWITCHBOARD_PORTAL_TARGET_DROP = -1,
};

// The bytes past the L3 header that external portal resolution reads through
// direct packet access: a full TCP header, or a UDP header followed by a QUIC
// v1 long header's fixed fields (flags, version, DCID length) and the largest
// destination connection ID. The QUIC routing CID is shorter than either.
#define SWITCHBOARD_PORTAL_ROUTING_L4_BYTES 60u
_Static_assert(SWITCHBOARD_PORTAL_ROUTING_L4_BYTES >= sizeof(struct udphdr) + 6u + QUIC_V1_MAX_CONNECTION_ID_LEN,
               "portal routing prefix must cover a QUIC long header's destination CID");
_Static_assert(SWITCHBOARD_PORTAL_ROUTING_L4_BYTES >= sizeof(struct udphdr) + sizeof(struct quic_short_header),
               "portal routing prefix must cover a QUIC short header's routing CID");

// Direct packet access sees only the linear head. A datagram the kernel cut
// from a UDP_SEGMENT train, or any other paged skb, can end the head at the
// UDP header and leave its QUIC connection ID in page fragments, where the
// CID parse cannot reach it and the portal fails closed. Pull the routing
// prefix (or the whole packet when shorter) into the head before resolution.
// Callers must reload every packet pointer afterwards.
__attribute__((__always_inline__)) static inline bool switchboardPullPortalRoutingPrefix(struct __sk_buff *skb)
{
  __u32 wanted = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + SWITCHBOARD_PORTAL_ROUTING_L4_BYTES;
  if (wanted > skb->len)
  {
    wanted = skb->len;
  }
  if ((long)skb->data + wanted <= (long)skb->data_end)
  {
    return true;
  }
  return bpf_skb_pull_data(skb, wanted) == 0;
}

__attribute__((__always_inline__)) static inline bool switchboardPacketPortalDefinition(const struct packet_description *packet,
                                                                                         bool isIPv6,
                                                                                         struct portal_definition *portal)
{
  if (packet == NULL || portal == NULL || packet->flow.port16[1] == 0 ||
      (packet->flow.proto != IPPROTO_TCP && packet->flow.proto != IPPROTO_UDP))
  {
    return false;
  }

  bpf_memset(portal, 0, sizeof(*portal));
  if (isIPv6)
  {
    bpf_memcpy(portal->addr6, packet->flow.dstv6, sizeof(portal->addr6));
  }
  else
  {
    portal->addr4 = packet->flow.dst;
  }
  portal->port = packet->flow.port16[1];
  portal->proto = packet->flow.proto;
  return true;
}

__attribute__((__always_inline__)) static inline __u32 switchboardPacketHash(struct packet_description *pckt, bool hash16Bytes)
{
  if (hash16Bytes)
  {
    return jhash_2words(jhash(pckt->flow.srcv6, 16, INIT_JHASH_SEED_V6), pckt->flow.ports, INIT_JHASH_SEED);
  }

  return jhash_2words(pckt->flow.src, pckt->flow.ports, INIT_JHASH_SEED);
}

__attribute__((__always_inline__)) static inline void switchboardConnectionTableLookup(struct container_id *containerID, struct packet_description *pckt)
{
  if (pckt->flow.proto != IPPROTO_TCP) return;
  const struct switchboard_tcp_affinity *entry = bpf_map_lookup_elem(&lru_mapping, &pckt->flow);
  if (entry != NULL && (!(pckt->flags & F_SYN_SET) ||
      (entry->saw_syn && entry->initial_sequence == pckt->tcp_sequence)))
  {
    bpf_memcpy(containerID, &entry->container, sizeof(*containerID));
  }
}

__attribute__((__always_inline__)) static inline void switchboardSelectContainer(struct container_id *containerID,
                                                                                 struct packet_description *pckt,
                                                                                 struct portal_meta *portalMeta,
                                                                                 bool isIPv6)
{
  __u32 hashringIndex = portalMeta->slot;
  __u32 *hashringID = bpf_map_lookup_elem(&cid_rings, &hashringIndex);

  if (hashringID)
  {
    __u32 slot = switchboardPacketHash(pckt, isIPv6) % RING_SIZE;
    struct container_id *tentativeContainerID = bpf_map_lookup_elem(hashringID, &slot);

    if (tentativeContainerID)
    {
      bpf_memcpy(containerID, tentativeContainerID, sizeof(struct container_id));

      if (pckt->flow.proto == IPPROTO_TCP)
      {
        struct switchboard_tcp_affinity entry = {};
        entry.container = *containerID;
        entry.saw_syn = (pckt->flags & F_SYN_SET) != 0;
        entry.initial_sequence = entry.saw_syn ? pckt->tcp_sequence : 0;
        if (bpf_map_update_elem(&lru_mapping, &pckt->flow, &entry, BPF_NOEXIST) != 0)
        {
          // A parallel packet may already have selected the owner. A fresh SYN
          // may reuse a tuple belonging to an earlier TCP connection.
          struct container_id prior = {};
          switchboardConnectionTableLookup(&prior, pckt);
          if (prior.hasID) *containerID = prior;
          else if (bpf_map_update_elem(&lru_mapping, &pckt->flow, &entry, BPF_ANY) != 0)
            containerID->hasID = false;
        }
      }
    }
  }
}

__attribute__((__always_inline__)) static inline bool switchboardLookupWormholeTargetPort(__u32 slot, const struct container_id *containerID, __u16 *targetPort)
{
  if (containerID == NULL || targetPort == NULL || containerID->hasID == false)
  {
    return false;
  }

  struct switchboard_wormhole_target_key key = {
      .slot = slot,
  };
  bpf_memcpy(key.container, containerID->value, sizeof(key.container));

  // A retired target has no row. Switchboard never publishes a zero port.
  __u16 *value = bpf_map_lookup_elem(&wh_targets, &key);
  if (value == NULL)
  {
    return false;
  }

  *targetPort = *value;
  return true;
}

__attribute__((__always_inline__)) static inline int switchboardResolveExternalPortalTarget(void *data,
                                                                                            void *data_end,
                                                                                            bool isIPv6,
                                                                                            struct packet_description *pckt,
                                                                                            struct container_id *containerID,
                                                                                            struct portal_meta **portalMetaOut)
{
  if (pckt == NULL || containerID == NULL)
  {
    return SWITCHBOARD_PORTAL_TARGET_DROP;
  }

  struct portal_definition portal = {};
  if (isIPv6)
  {
    bpf_memcpy(portal.addr6, pckt->flow.dstv6, sizeof(portal.addr6));
  }
  else
  {
    portal.addr4 = pckt->flow.dst;
  }
  portal.port = pckt->flow.port16[1];
  portal.proto = pckt->flow.proto;

  struct portal_meta *portalMeta = bpf_map_lookup_elem(&ext_portals, &portal);
  if (portalMeta == NULL)
  {
    return SWITCHBOARD_PORTAL_TARGET_NONE;
  }

  if (portalMetaOut)
  {
    *portalMetaOut = portalMeta;
  }

  if (portalMeta->flags & F_QUIC_PORTAL)
  {
    struct quic_route_result route = {};
    parse_quic_route(&route, portalMeta, data, data_end, isIPv6, &pckt->flow);
    bpf_memcpy(containerID, &route.containerID, sizeof(struct container_id));
    if (containerID->hasID == false && route.fallback_allowed == false)
    {
      return SWITCHBOARD_PORTAL_TARGET_DROP;
    }
  }
  else
  {
    switchboardConnectionTableLookup(containerID, pckt);
  }

  if (containerID->hasID == false)
  {
    switchboardSelectContainer(containerID, pckt, portalMeta, isIPv6);
    if (containerID->hasID == false)
    {
      return SWITCHBOARD_PORTAL_TARGET_DROP;
    }
  }

  return SWITCHBOARD_PORTAL_TARGET_RESOLVED;
}

__attribute__((__always_inline__)) static inline bool switchboardRewriteWormholeIPv6Target(void *data,
                                                                                           void *data_end,
                                                                                           struct packet_description *pckt,
                                                                                           const struct container_id *containerID,
                                                                                           __u16 targetPort)
{
  if (containerID == NULL || pckt == NULL || containerID->hasID == false)
  {
    return false;
  }

  __u64 l4Off = calc_offset(true);
  struct ipv6hdr *ip6h = data + sizeof(struct ethhdr);
  if ((void *)(ip6h + 1) > data_end)
  {
    return false;
  }

  __u16 transportBytes = (__u16)((const __u8 *)data_end - ((const __u8 *)data + l4Off));
  __u16 payloadBytes = (__u16)bpf_ntohs(ip6h->payload_len);
  if (transportBytes != payloadBytes)
  {
    return false;
  }

  __u8 newAddr6[16] = {};
  if (switchboardBuildContainerNetworkIPv6(newAddr6, containerID) == false)
  {
    return false;
  }

  if (pckt->flow.proto == IPPROTO_UDP)
  {
    struct udphdr *udph = data + l4Off;
    if ((void *)(udph + 1) > data_end)
    {
      return false;
    }

    __be16 oldPort = udph->dest;
    udph->check = replace_l4_checksum(udph->check, ip6h->daddr.s6_addr, newAddr6, sizeof(newAddr6));
    udph->check = replace_l4_checksum(udph->check, &oldPort, &targetPort, sizeof(targetPort));
    udph->dest = targetPort;
  }
  else if (pckt->flow.proto == IPPROTO_TCP)
  {
    struct tcphdr *tcph = data + l4Off;
    if ((void *)(tcph + 1) > data_end)
    {
      return false;
    }

    __be16 oldPort = tcph->dest;
    tcph->check = replace_l4_checksum(tcph->check, ip6h->daddr.s6_addr, newAddr6, sizeof(newAddr6));
    tcph->check = replace_l4_checksum(tcph->check, &oldPort, &targetPort, sizeof(targetPort));
    tcph->dest = targetPort;
  }
  else
  {
    return false;
  }

  bpf_memcpy(ip6h->daddr.s6_addr, newAddr6, sizeof(newAddr6));
  bpf_memcpy(pckt->flow.dstv6, newAddr6, sizeof(newAddr6));
  pckt->flow.port16[1] = targetPort;

  return true;
}

__attribute__((__always_inline__)) static inline bool switchboardRewriteWormholeIPv6TargetSKB(struct __sk_buff *skb,
                                                                                              struct packet_description *pckt,
                                                                                              const struct container_id *containerID,
                                                                                              __u16 targetPort)
{
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct switchboard_ipv6_skb_layout layout = {};
  if (containerID == NULL || pckt == NULL || containerID->hasID == false)
  {
    return false;
  }

  __u8 newAddr6[16] = {};
  if (switchboardBuildContainerNetworkIPv6(newAddr6, containerID) == false)
  {
    return false;
  }

  // All callers have already parsed an Ethernet IPv6 portal packet. Use that
  // established protocol fact rather than re-reading skb context after the
  // inlined portal path has formed packet pointers.
  if (switchboardResolveIPv6SKBLayout(data, data_end, BE_ETH_P_IPV6, &layout) == false)
  {
    return false;
  }

  __be16 oldTargetPort = pckt->flow.port16[1];

  if (pckt->flow.proto != IPPROTO_UDP && pckt->flow.proto != IPPROTO_TCP)
  {
    return false;
  }

  __u32 checksumOffset = layout.transportOffset + (pckt->flow.proto == IPPROTO_UDP
                                                        ? __builtin_offsetof(struct udphdr, check)
                                                        : __builtin_offsetof(struct tcphdr, check));
  struct ipv6hdr *ip6h = (struct ipv6hdr *)((__u8 *)data + layout.l3Offset);
  if ((void *)(ip6h + 1) > data_end ||
      replace_l4_checksum_ipv6_address_skb(skb,
                                           checksumOffset,
                                           pckt->flow.dstv6,
                                           newAddr6) == false ||
      (oldTargetPort != targetPort &&
       replace_l4_checksum_word16_skb(skb, checksumOffset, oldTargetPort, targetPort, 0) != 0))
  {
    return false;
  }

  const __u64 tupleStoreFlags = switchboardPacketRewriteStoreFlags();
  if (oldTargetPort != targetPort && bpf_skb_store_bytes(skb, layout.destPortOffset, &targetPort, sizeof(targetPort), tupleStoreFlags) != 0)
  {
    return false;
  }

  if (bpf_skb_store_bytes(skb, layout.destAddressOffset, newAddr6, sizeof(newAddr6), tupleStoreFlags) != 0)
  {
    return false;
  }

  bpf_memcpy(pckt->flow.dstv6, newAddr6, sizeof(newAddr6));
  pckt->flow.port16[1] = targetPort;
  return true;
}

__attribute__((__always_inline__)) static inline bool switchboardRewriteWormholeIPv4TargetSKB(struct __sk_buff *skb,
                                                                                              struct packet_description *pckt,
                                                                                              __u16 targetPort)
{
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  if (pckt == NULL || (pckt->flow.proto != IPPROTO_UDP && pckt->flow.proto != IPPROTO_TCP))
  {
    return false;
  }

  struct ethhdr *eth = (struct ethhdr *)data;
  if ((void *)(eth + 1) > data_end || eth->h_proto != BE_ETH_P_IP)
  {
    return false;
  }

  struct iphdr *iph = (struct iphdr *)(eth + 1);
  if (switchboard_unfragmented_ipv4(iph, data_end) == false)
  {
    return false;
  }

  __be16 oldTargetPort = pckt->flow.port16[1];
  if (oldTargetPort == targetPort)
  {
    return true;
  }

  const __u32 l4Offset = sizeof(struct ethhdr) + sizeof(struct iphdr);
  const __u64 rewriteFlags = switchboardPacketRewriteStoreFlags();

  if (pckt->flow.proto == IPPROTO_UDP)
  {
    struct udphdr *udph = (struct udphdr *)((__u8 *)data + l4Offset);
    if ((void *)(udph + 1) > data_end)
    {
      return false;
    }

    bool udpChecksumPresent = (udph->check != 0);
    if (bpf_skb_store_bytes(skb, l4Offset + __builtin_offsetof(struct udphdr, dest), &targetPort, sizeof(targetPort), rewriteFlags) != 0)
    {
      return false;
    }

    if (udpChecksumPresent && replace_l4_checksum_word16_skb(skb,
                                                             l4Offset + __builtin_offsetof(struct udphdr, check),
                                                             oldTargetPort,
                                                             targetPort,
                                                             0) != 0)
    {
      return false;
    }
  }
  else
  {
    struct tcphdr *tcph = (struct tcphdr *)((__u8 *)data + l4Offset);
    if ((void *)(tcph + 1) > data_end)
    {
      return false;
    }

    if (bpf_skb_store_bytes(skb, l4Offset + __builtin_offsetof(struct tcphdr, dest), &targetPort, sizeof(targetPort), rewriteFlags) != 0 || replace_l4_checksum_word16_skb(skb,
                                                                                                                                                                           l4Offset + __builtin_offsetof(struct tcphdr, check),
                                                                                                                                                                           oldTargetPort,
                                                                                                                                                                           targetPort,
                                                                                                                                                                           0) != 0)
    {
      return false;
    }
  }

  pckt->flow.port16[1] = targetPort;
  return true;
}
