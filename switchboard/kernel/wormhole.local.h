#pragma once

#include <switchboard/kernel/portal.routing.h>
#include <switchboard/kernel/wormhole.flow.h>

// Host ingress and same-machine public hairpins resolve owner conflicts
// against the same pinned target set. Private claims have no portal slot.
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
