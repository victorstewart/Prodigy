#pragma once

#include <cstdint>
#include <cstring>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <prodigy/types.h>
#include <networking/netlink.h>
#include <switchboard/common/structs.h>

// Every container's default routes carry the wormhole envelope's budget. A
// container reaches a routable address this cluster serves on another machine
// through its default route, and Switchboard wraps that packet once in the
// 52-byte wormhole envelope; sized for the netkit MTU it would no longer fit
// the underlay and would be refused, and the container admits no Packet Too
// Big to say so. A wormhole server's public replies also leave by the default
// route and keep the 1448-byte public contract. The more-specific container
// routes keep the private overlay's jumbo budget.
static inline uint32_t containerPublicDefaultRouteMTU(uint32_t netkitMTU, bool hasWormholes)
{
  const uint32_t requestMTU = switchboardPacketBudgetContainerWormholeRequestMTU(netkitMTU);
  if (hasWormholes && requestMTU > WORMHOLE_PUBLIC_INGRESS_L3_MTU)
  {
    return WORMHOLE_PUBLIC_INGRESS_L3_MTU;
  }
  return requestMTU;
}

// Netlink owns route construction. The pinned Netlink API intentionally
// exposes addRoute rather than route metrics, so append the standard nested
// RTAX_MTU attribute to its completed request before it is queued. This is
// limited to the two default routes below; the more-specific container /88
// route keeps the private overlay's jumbo packet budget.
static bool appendContainerDefaultRouteMTU(NetlinkMessage *request, uint32_t mtu)
{
  if (request == nullptr || mtu == 0)
  {
    return false;
  }

  auto *header = reinterpret_cast<nlmsghdr *>(request->data);
  if (header->nlmsg_type != RTM_NEWROUTE || header->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg)))
  {
    return false;
  }

  const uint32_t metricLength = RTA_LENGTH(sizeof(mtu));
  const uint32_t metricsLength = RTA_LENGTH(RTA_ALIGN(metricLength));
  const uint32_t offset = NLMSG_ALIGN(header->nlmsg_len);
  const uint32_t nextLength = offset + RTA_ALIGN(metricsLength);
  if (nextLength > sizeof(request->data))
  {
    return false;
  }

  auto *metrics = reinterpret_cast<rtattr *>(request->data + offset);
  std::memset(metrics, 0, RTA_ALIGN(metricsLength));
  metrics->rta_type = RTA_METRICS | NLA_F_NESTED;
  metrics->rta_len = metricsLength;
  auto *metric = reinterpret_cast<rtattr *>(RTA_DATA(metrics));
  metric->rta_type = RTAX_MTU;
  metric->rta_len = metricLength;
  std::memcpy(RTA_DATA(metric), &mtu, sizeof(mtu));

  // Reconcile a retained netns as well as a new one: replace the existing
  // family/default-route tuple when present, or create it when it is absent.
  header->nlmsg_flags |= NLM_F_REPLACE;
  header->nlmsg_len = nextLength;
  request->setPayloadLen(nextLength);
  return true;
}

// Creates or replaces both default routes with an RTAX_MTU metric. Fails
// closed when either request cannot carry the metric.
static bool installContainerDefaultRouteMTU(NetDevice& device, uint32_t mtu)
{
  bool appended = true;
  bool generated = true;
  for (const int family : {AF_INET6, AF_INET})
  {
    IPPrefix defaultRoute = {};
    defaultRoute.network.is6 = family == AF_INET6;
    generated = device.generateRequest([&](NetlinkMessage *request) {
      IPAddress none = {};
      device.socket.addRoute(request, 0, device.ifidx, defaultRoute, none, none);
      if (appendContainerDefaultRouteMTU(request, mtu) == false)
      {
        // The kernel acknowledges any control message (type below
        // NLMSG_MIN_TYPE) as success without acting on it. Neutralize the
        // request so it changes nothing, and report the failure ourselves.
        auto *header = reinterpret_cast<nlmsghdr *>(request->data);
        header->nlmsg_type = NLMSG_NOOP;
        appended = false;
      }
    });
    if (generated == false)
    {
      break;
    }
  }

  // Drain every queued request so none is left to a later flush.
  const bool flushed = device.flushDiscardChecked();
  return generated && appended && flushed;
}
