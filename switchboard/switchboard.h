#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <services/debug.h>
#include <memory>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/resource.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <stdarg.h>

#include <macros/bytes.h>
#include <services/bitsery.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/msg.h>
#include <networking/pool.h>
#include <networking/socket.h>
#include <networking/eth.h>

#include <ebpf/interface.h>
#include <ebpf/common/structs.h>

#include <prodigy/quic.cid.generator.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/neuron/base.h>
#include <prodigy/neuron/containers.h>
#include <prodigy/netdev.detect.h>
#include <prodigy/types.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/quic.cid.h>
#include <switchboard/common/structs.h>
#include <switchboard/owned.routable.prefix.h>
#include <switchboard/whitehole.route.h>

#ifndef PRODIGY_DEV_FAKE_IPV4_ROUTE
#define PRODIGY_DEV_FAKE_IPV4_ROUTE 0
#endif

struct quic_cid_aes_decrypt_state {

  uint32_t rk[44];
};


namespace switchboard_runtime {
class Wormhole;
} // namespace switchboard_runtime

class SwitchboardPortal {
public:

  IPAddress address;
  uint16_t port;
  uint8_t proto;
  bool isQuic;

  bytell_hash_set<switchboard_runtime::Wormhole *> wormholes;
  bool hasQuicCidKeyState = false;
  // QUIC CID keys are Switchboard routing metadata only. They are unrelated to
  // TLS resumption ticket keys and must not be used for TLS ticket encryption.
  uint128_t quicCidKeyMaterialByIndex[2] = {};
  uint32_t slot;

  uint64_t hash(void) const
  {
    // Portal identity is its public tuple and QUIC mode. Do not include object
    // padding or mutable routing state: stack lookup keys may carry arbitrary
    // padding and must find the existing portal.
    uint8_t identity[21] = {};
    memcpy(identity, address.v6, sizeof(address.v6));
    identity[16] = address.is6 ? 1 : 0;
    memcpy(identity + 17, &port, sizeof(port));
    identity[19] = proto;
    identity[20] = isQuic ? 1 : 0;
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(identity, sizeof(identity));
  }

  bool equals(const SwitchboardPortal& lhs) const
  {
    return address.equals(lhs.address) && port == lhs.port && proto == lhs.proto && isQuic == lhs.isQuic;
  }

  portal_definition generatePortalDefinition(void) const
  {
    portal_definition portalDef = {};

    memcpy(portalDef.addr6, address.v6, 16);
    portalDef.port = switchboardPortalKeyPort(port);
    portalDef.proto = proto;

    return portalDef;
  }

};

using Portal = SwitchboardPortal;

// Portal lookup uses transient tuple queries. The generic pointer container
// compares addresses, so keep semantic ownership in this local dereferencing
// key policy rather than relying on object allocation identity.
struct SwitchboardPortalPointerHasher {
  using hash_policy = ska::power_of_two_hash_policy;

  size_t operator()(const SwitchboardPortal *portal) const
  {
    return portal == nullptr ? 0 : size_t(portal->hash());
  }
};

struct SwitchboardPortalPointerEquals {
  bool operator()(const SwitchboardPortal *lhs, const SwitchboardPortal *rhs) const
  {
    return lhs == rhs || (lhs != nullptr && rhs != nullptr && lhs->equals(*rhs));
  }
};

#if USE_MIMALLOC == 2
using SwitchboardPortalSet = ska::bytell_hash_set<
  SwitchboardPortal *,
  SwitchboardPortalPointerHasher,
  SwitchboardPortalPointerEquals,
  mi_stl_allocator<SwitchboardPortal *>>;
#else
using SwitchboardPortalSet = ska::bytell_hash_set<
  SwitchboardPortal *,
  SwitchboardPortalPointerHasher,
  SwitchboardPortalPointerEquals>;
#endif

static inline bool switchboardAssignDeterministicPortalSlots(
    Vector<SwitchboardPortal *>& ordered,
    Vector<uint32_t>& freeSlots)
{
  std::sort(ordered.begin(), ordered.end(), [](const SwitchboardPortal *lhs, const SwitchboardPortal *rhs) {
    int addressOrder = std::memcmp(lhs->address.v6, rhs->address.v6, sizeof(lhs->address.v6));
    if (addressOrder != 0)
    {
      return addressOrder < 0;
    }
    if (lhs->address.is6 != rhs->address.is6)
    {
      return lhs->address.is6 < rhs->address.is6;
    }
    if (lhs->port != rhs->port)
    {
      return lhs->port < rhs->port;
    }
    if (lhs->proto != rhs->proto)
    {
      return lhs->proto < rhs->proto;
    }
    return lhs->isQuic < rhs->isQuic;
  });

  bool changed = false;
  for (uint32_t index = 0; index < ordered.size(); ++index)
  {
    const uint32_t slot = uint32_t(MAX_PORTALS - 1u - index);
    changed = changed || ordered[index]->slot != slot;
    ordered[index]->slot = slot;
  }

  freeSlots.clear();
  freeSlots.reserve(MAX_PORTALS - ordered.size());
  for (uint32_t slot = 0; slot < MAX_PORTALS - ordered.size(); ++slot)
  {
    freeSlots.push_back(slot);
  }
  return changed;
}

// Wormhole hash-map keys are copied by value through these entries and the
// reconcile vectors. Copies preserve named members only, so a key with
// implicit padding would reach the kernel with arbitrary bytes there.
static_assert(std::has_unique_object_representations_v<switchboard_wormhole_target_key> &&
                  sizeof(switchboard_wormhole_target_key) == 12,
              "wormhole target map keys must not contain implicit padding");
static_assert(std::has_unique_object_representations_v<switchboard_wormhole_egress_key> &&
                  sizeof(switchboard_wormhole_egress_key) == 10,
              "wormhole egress map keys must not contain implicit padding");
static_assert(std::has_unique_object_representations_v<switchboard_wormhole_egress4_key> &&
                  sizeof(switchboard_wormhole_egress4_key) == 8,
              "wormhole IPv4 egress map keys must not contain implicit padding");

class SwitchboardWormholeEgressBindingEntry {
public:

  switchboard_wormhole_egress_key key = {};
  switchboard_wormhole_egress_binding binding = {};
};

class SwitchboardWormholeEgress4BindingEntry {
public:

  switchboard_wormhole_egress4_key key = {};
  switchboard_wormhole_egress_binding binding = {};
};

static inline bool switchboardGenerateWormholeOwnerGeneration(uint64_t& generation)
{
  do
  {
    uint8_t *output = reinterpret_cast<uint8_t *>(&generation);
    size_t remaining = sizeof(generation);
    while (remaining > 0)
    {
      ssize_t bytes = getrandom(output, remaining, 0);
      if (bytes < 0)
      {
        if (errno == EINTR)
        {
          continue;
        }
        generation = 0;
        return false;
      }
      if (bytes == 0)
      {
        generation = 0;
        return false;
      }
      output += bytes;
      remaining -= size_t(bytes);
    }
  } while (generation == 0);
  return true;
}

static inline bool switchboardBuildWormholeEgressBinding(const IPAddress& externalAddress,
                                                         uint16_t externalPort,
                                                         uint8_t proto,
                                                         uint64_t ownerGeneration,
                                                         switchboard_wormhole_egress_binding& binding)
{
  binding = {};
  if (externalPort == 0 || proto == 0 || ownerGeneration == 0)
  {
    return false;
  }

  binding.port = htons(externalPort);
  binding.proto = proto;
  binding.is_ipv6 = externalAddress.is6 ? 1 : 0;
  binding.owner_generation = ownerGeneration;
  std::memcpy(binding.addr6, externalAddress.v6, sizeof(binding.addr6));
  return true;
}

static inline bool switchboardWormholeEgressKeysEqual(const switchboard_wormhole_egress_key& lhs,
                                                      const switchboard_wormhole_egress_key& rhs)
{
  return std::memcmp(&lhs, &rhs, sizeof(lhs)) == 0;
}

static inline bool switchboardWormholeEgress4KeysEqual(const switchboard_wormhole_egress4_key& lhs,
                                                       const switchboard_wormhole_egress4_key& rhs)
{
  return std::memcmp(&lhs, &rhs, sizeof(lhs)) == 0;
}

static inline bool switchboardWormholeEgressDesiredContainsKey(const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                               const switchboard_wormhole_egress_key& key)
{
  for (const SwitchboardWormholeEgressBindingEntry& desired : desiredBindings)
  {
    if (switchboardWormholeEgressKeysEqual(desired.key, key))
    {
      return true;
    }
  }

  return false;
}

static inline bool switchboardWormholeEgress4DesiredContainsKey(const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                                const switchboard_wormhole_egress4_key& key)
{
  for (const SwitchboardWormholeEgress4BindingEntry& entry : desiredBindings)
  {
    if (switchboardWormholeEgress4KeysEqual(entry.key, key))
    {
      return true;
    }
  }

  return false;
}

template <typename UpsertFn, typename DeleteFn>
static inline void switchboardReconcileWormholeEgressBindings(const Vector<switchboard_wormhole_egress_key>& existingKeys,
                                                              const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                              UpsertFn&& upsert,
                                                              DeleteFn&& remove)
{
  for (const SwitchboardWormholeEgressBindingEntry& desired : desiredBindings)
  {
    upsert(desired);
  }

  for (const switchboard_wormhole_egress_key& existingKey : existingKeys)
  {
    if (switchboardWormholeEgressDesiredContainsKey(desiredBindings, existingKey) == false)
    {
      remove(existingKey);
    }
  }
}

template <typename UpsertFn, typename DeleteFn>
static inline void switchboardReconcileWormholeEgress4Bindings(const Vector<switchboard_wormhole_egress4_key>& existingKeys,
                                                               const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                               UpsertFn&& upsert,
                                                               DeleteFn&& remove)
{
  for (const SwitchboardWormholeEgress4BindingEntry& desired : desiredBindings)
  {
    upsert(desired);
  }

  for (const switchboard_wormhole_egress4_key& existingKey : existingKeys)
  {
    if (switchboardWormholeEgress4DesiredContainsKey(desiredBindings, existingKey) == false)
    {
      remove(existingKey);
    }
  }
}

static inline void switchboardSyncWormholeEgressBindingsForProgram(BPFProgram *program,
                                                                   const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                                   uint32_t ifidx,
                                                                   const char *scope)
{
  if (program == nullptr)
  {
    return;
  }

  program->openMap("wh_egress"_ctv, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Switchboard missing %s wh_egress map ifidx=%u\n",
                 (scope ? scope : "egress"),
                 ifidx);
      return;
    }

    Vector<switchboard_wormhole_egress_key> existingKeys = {};
    switchboard_wormhole_egress_key currentKey = {};
    switchboard_wormhole_egress_key nextKey = {};
    bool haveCurrentKey = false;

    int nextResult = 0;
    errno = 0;
    while ((nextResult = bpf_map_get_next_key(map_fd, haveCurrentKey ? &currentKey : nullptr, &nextKey)) == 0)
    {
      existingKeys.push_back(nextKey);
      currentKey = nextKey;
      haveCurrentKey = true;
    }
    if (nextResult != 0 && errno != ENOENT)
    {
      basics_log("Switchboard %s wh_egress get_next failed ifidx=%u errno=%d\n",
                 (scope ? scope : "egress"),
                 ifidx,
                 errno);
    }

    switchboardReconcileWormholeEgressBindings(existingKeys, desiredBindings, [&](const SwitchboardWormholeEgressBindingEntry& desired) -> void {
      if (bpf_map_update_elem(map_fd, &desired.key, &desired.binding, BPF_ANY) != 0)
      {
        basics_log("Switchboard %s wh_egress update failed ifidx=%u errno=%d port=%u proto=%u\n",
                   (scope ? scope : "egress"),
                   ifidx,
                   errno,
                   unsigned(ntohs(desired.key.port)),
                   unsigned(desired.key.proto));
      }
    },
                                               [&](const switchboard_wormhole_egress_key& staleKey) -> void {
                                                 if (bpf_map_delete_elem(map_fd, &staleKey) != 0)
                                                 {
                                                   basics_log("Switchboard %s wh_egress delete failed ifidx=%u errno=%d port=%u proto=%u\n",
                                                              (scope ? scope : "egress"),
                                                              ifidx,
                                                              errno,
                                                              unsigned(ntohs(staleKey.port)),
                                                              unsigned(staleKey.proto));
                                                 }
                                               });
  });
}

static inline void switchboardSyncWormholeEgress4BindingsForProgram(BPFProgram *program,
                                                                    const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                                    uint32_t ifidx,
                                                                    const char *scope)
{
  if (program == nullptr)
  {
    return;
  }

  program->openMap("wh_egress4"_ctv, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Switchboard missing %s wh_egress4 map ifidx=%u\n",
                 (scope ? scope : "egress4"),
                 ifidx);
      return;
    }

    Vector<switchboard_wormhole_egress4_key> existingKeys = {};
    switchboard_wormhole_egress4_key currentKey = {};
    switchboard_wormhole_egress4_key nextKey = {};
    bool haveCurrentKey = false;

    int nextResult = 0;
    errno = 0;
    while ((nextResult = bpf_map_get_next_key(map_fd, haveCurrentKey ? &currentKey : nullptr, &nextKey)) == 0)
    {
      existingKeys.push_back(nextKey);
      currentKey = nextKey;
      haveCurrentKey = true;
    }
    if (nextResult != 0 && errno != ENOENT)
    {
      basics_log("Switchboard %s wh_egress4 get_next failed ifidx=%u errno=%d\n",
                 (scope ? scope : "egress4"),
                 ifidx,
                 errno);
    }

    switchboardReconcileWormholeEgress4Bindings(existingKeys, desiredBindings, [&](const SwitchboardWormholeEgress4BindingEntry& desired) -> void {
      if (bpf_map_update_elem(map_fd, &desired.key, &desired.binding, BPF_ANY) != 0)
      {
        basics_log("Switchboard %s wh_egress4 update failed ifidx=%u errno=%d port=%u proto=%u\n",
                   (scope ? scope : "egress4"),
                   ifidx,
                   errno,
                   unsigned(ntohs(desired.key.port)),
                   unsigned(desired.key.proto));
      }
    },
                                                [&](const switchboard_wormhole_egress4_key& staleKey) -> void {
                                                  if (bpf_map_delete_elem(map_fd, &staleKey) != 0)
                                                  {
                                                    basics_log("Switchboard %s wh_egress4 delete failed ifidx=%u errno=%d port=%u proto=%u\n",
                                                               (scope ? scope : "egress4"),
                                                               ifidx,
                                                               errno,
                                                               unsigned(ntohs(staleKey.port)),
                                                               unsigned(staleKey.proto));
                                                  }
                                                });
  });
}

struct SwitchboardLocalWormholeOwner {
  uint128_t containerUUID = 0;
  uint64_t incarnation = 0;
  uint64_t controlGeneration = 0;
  std::weak_ptr<uint8_t> controlConnection;
  local_container_subnet6 subnet = {};

  bool sameRuntimeOwner(const SwitchboardLocalWormholeOwner& other) const
  {
    return containerUUID && incarnation && containerUUID == other.containerUUID &&
        incarnation == other.incarnation && std::memcmp(&subnet, &other.subnet, sizeof(subnet)) == 0;
  }

  bool sameLiveOwner(const SwitchboardLocalWormholeOwner& other) const
  {
    const auto connection = controlConnection.lock();
    return connection && connection == other.controlConnection.lock() &&
        controlGeneration && controlGeneration == other.controlGeneration && sameRuntimeOwner(other);
  }
};

namespace switchboard_runtime {
class Wormhole {
public:

  uint32_t containerID;
  uint16_t port;
  uint8_t proto;
  ServiceUserCapacity userCapacity;
  uint32_t weight = 1;
  uint64_t ownerGeneration = 0;
  SwitchboardLocalWormholeOwner localOwner;
  ::Wormhole definition = {};
  SwitchboardPortal *portal;
  // Kept after `portal`: endpoint hashing remains stable for established
  // flows while the balancer ring omits this backend for new flows.
  bool draining = false;
  // A drained UDP endpoint whose source is being stopped: its target row is
  // deleted while its egress binding stays. Only a draining endpoint retires.
  bool retired = false;

  // Maglev ring identity. Every machine must build the same ring for the same
  // backends, across restarts, so this hashes only the fields that identify
  // the backend (the same ones equals() compares), packed without padding,
  // with the process-stable global seed. Pointers, generations, weights and
  // per-thread seeds would make each machine's ring different.
  uint64_t hash(void) const
  {
    uint8_t identity[sizeof(containerID) + sizeof(port) + sizeof(proto)] = {};
    std::memcpy(identity, &containerID, sizeof(containerID));
    std::memcpy(identity + sizeof(containerID), &port, sizeof(port));
    std::memcpy(identity + sizeof(containerID) + sizeof(port), &proto, sizeof(proto));
    return Hasher::hash<Hasher::SeedPolicy::global_shared>(identity, sizeof(identity));
  }

  // Local change detection for ring republication: any routing state that
  // the published ring entries depend on, but not the owning portal pointer.
  // This never leaves the process, so the per-thread seed is fine here.
  uint64_t ringStateFingerprint(void) const
  {
    const uint8_t *start = reinterpret_cast<const uint8_t *>(&containerID);
    const uint8_t *end = reinterpret_cast<const uint8_t *>(&portal);
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(start, static_cast<uint64_t>(end - start));
  }

  bool equals(const Wormhole& lhs) const
  {
    return (containerID == lhs.containerID) && (port == lhs.port) && (proto == lhs.proto);
  }
};

class Whitehole {
public:

  uint32_t containerID = 0;
  IPAddress address = {};
  uint16_t port = 0;
  uint8_t proto = 0;
  uint64_t nonce = 0;

  uint64_t hash(void) const
  {
    const uint8_t *start = reinterpret_cast<const uint8_t *>(&containerID);
    const uint8_t *end = reinterpret_cast<const uint8_t *>(&nonce) + sizeof(nonce);
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(start, static_cast<uint64_t>(end - start));
  }

  bool equals(const Whitehole& lhs) const
  {
    return containerID == lhs.containerID && port == lhs.port && proto == lhs.proto && nonce == lhs.nonce && address.equals(lhs.address);
  }
};
} // namespace switchboard_runtime

#include <switchboard/host.tcx.retention.h>
#include <switchboard/maglevhashv2.h>
#include <switchboard/maglev.ring.prepare.h>

class Switchboard {
  friend class SwitchboardRingTestAccess;
  friend struct SwitchboardRuntimeBPFInventory;
public:
  // Carried only across an authorized exec of the same Neuron.  The successor
  // must re-read every map and binding before it can reuse an owner generation.
  struct RetainedWormholeEndpoint {
    uint128_t containerUUID = 0;
    uint32_t containerID = 0, portalSlot = 0;
    uint8_t datacenterFragment = 0, protocol = 0;
    uint16_t containerPort = 0, externalPort = 0;
    IPAddress externalAddress = {};
    String revision;
    uint64_t ownerGeneration = 0;
    // Fixed role order: flow, pending flow, host egress, container egress,
    // portal definition and wormhole target.
    std::array<uint32_t, 6> mapIDs = {};
    static constexpr size_t maximumDecryptMaps = SwitchboardWormholeDesiredState::maximumWormholes + 2;
    Vector<uint32_t> quicDecryptMapIDs;
  };

  enum class RingConsumer : uint32_t { brainReceipt, containerRefresh, workerReset, retirement };
  // The receipt is serialized by Neuron in its fsync'd runtime journal.  bpffs
  // holds only the predecessor/successor program pins named by operationID.
  using PrimaryBalancerHandoffReceipt = ProdigyPrimaryBalancerHandoffReceipt;

  // Neuron's verdict on one of its own containers. `withhold` while that
  // container has not proven healthy (or has failed or stopped since). Its
  // endpoints keep their target and egress bindings, so it can reach its
  // dependencies from launch and established flows keep their owner, but
  // they stay out of the new-flow rings. A ring with no eligible endpoint
  // drops new flows. `undecided` means Neuron does not track the owner yet
  // (for example before a restore push): the endpoint keeps the membership
  // it had in the last ring generated for its portal, so a ring rebuilt in
  // that window neither drops an admitted entry nor admits a new one.
  enum class IngressAdmission : uint8_t { admit, withhold, undecided };
  std::function<IngressAdmission(uint32_t containerID)> ingressAdmission;

  // Re-evaluate one container's ring eligibility after Neuron changed its
  // verdict. Rings are republished through the ordinary reconciliation.
  void refreshIngressAdmission(uint32_t containerID)
  {
    auto existing = wormholesByContainer.find(containerID);
    if (existing == wormholesByContainer.end()) return;
    Vector<SwitchboardPortal *> affected = {};
    for (const auto *wormhole : existing->second)
      if (wormhole && wormhole->portal && std::find(affected.begin(), affected.end(), wormhole->portal) == affected.end())
        affected.push_back(wormhole->portal);
    for (auto *portal : affected) (void)generateRingForPortal(portal);
  }
private:

  bool wormholeAdmitsNewFlows(const switchboard_runtime::Wormhole *wormhole) const
  {
    if (wormhole == nullptr || wormhole->draining) return false;
    const IngressAdmission verdict = ingressAdmission ? ingressAdmission(wormhole->containerID) : IngressAdmission::admit;
    if (verdict != IngressAdmission::undecided) return verdict == IngressAdmission::admit;
    const auto ring = portalRings.find(wormhole->portal);
    if (ring == portalRings.end()) return false;
    for (const auto& endpoint : ring->second.endpoints)
      if (endpoint.num == wormhole->containerID) return true;
    return false;
  }

  EthDevice& eth;
  BPFProgram *bpf_router = nullptr;
  // A live upgrade owns the loaded successor until the regular Switchboard
  // lifecycle adopts it.  Keeping this object alive also keeps the exact
  // map-FD reuse proof valid through post-swap readback.
  std::unique_ptr<BPFProgram> retainedPrimaryBalancerProgram;
  uint32_t retainedPrimaryBalancerXDPFlags = 0;
  uint128_t retainedPrimaryBalancerHandoffOperationID = 0;
  BPFProgram *host_ingress = nullptr;
  BPFProgram *host_egress = nullptr;
  // An optional Ethernet veth delivers decrypted web-tunnel packets.  It
  // deliberately reuses the boundary programs, rather than loading another
  // object with a divergent copy of the routing maps.
  EthDevice *additionalIngressEth = nullptr;
  int additionalIngressTCXLink = -1;
  bool additionalIngressXDPAttached = false;
  uint32_t additionalIngressIfidx = 0;
  uint32_t additionalIngressXDPProgramID = 0;
  uint32_t additionalIngressTCXProgramID = 0;
  // A root-selected physical overlay NIC carries IP-in-IP before the host
  // router decapsulates it. It shares the primary programs and maps; only
  // its two TCX links are distinct.
  EthDevice *privateOverlayEth = nullptr;
  int privateOverlayIngressTCXLink = -1;
  int privateOverlayEgressTCXLink = -1;
  uint32_t privateOverlayIfidx = 0;
  uint32_t privateOverlayIngressProgramID = 0;
  uint32_t privateOverlayEgressProgramID = 0;
  // An ordinary Prodigy exec can leave the prior process's additional XDP
  // attachment alive while this Switchboard replaces the primary attachment.
  // Keep an exact, pre-replacement primary-program witness for the normal
  // successor path. An older orphan can instead be admitted only after the
  // stricter compiled-program family, map-shape, and subnet validation below.
  struct RetainedAdditionalIngressXDPWitness {
    uint32_t programID = 0;
    uint32_t mapCount = 0;
    uint8_t tag[BPF_TAG_SIZE] = {};
    bool valid = false;
  } retainedAdditionalIngressXDPWitness;
  struct local_container_subnet6 subnet = {};

  Vector<IPPrefix> announcingPrefixes;
  Vector<DistributableExternalSubnet> routableSubnets;
  Vector<IPPrefix> hostedIngressPrefixes;
  Vector<IPPrefix> dedicatedHostedAddresses;
  Vector<switchboard_owned_routable_prefix4_key> installedOwnedRoutablePrefixes4;
  Vector<switchboard_owned_routable_prefix6_key> installedOwnedRoutablePrefixes6;
  Vector<portal_definition> installedWhiteholeBindingKeys;

  SwitchboardPortalSet portals;
  bytell_hash_subset<uint32_t, switchboard_runtime::Wormhole *> wormholesByContainer;
  bytell_hash_map<uint32_t, String> wormholeRevisionByContainer;
  bytell_hash_subset<uint32_t, switchboard_runtime::Whitehole *> whiteholesByContainer;
  Vector<uint32_t> portalSlots;
  // Keep the live kernel routing table until every sealed local owner has
  // reclaimed its endpoint. A fresh userspace table starts empty after exec.
  bytell_hash_set<uint32_t> retainedWorkerWormholeOwners;
  // A replacement process (an exec successor, or a restarted Neuron) finds
  // its predecessor's routing rows still serving in the kernel, while its own
  // desired state starts empty and is rebuilt one master command at a time.
  // Until the master has reopened or closed every container those rows
  // serve, reconciliation publishes and updates but never withdraws a row it
  // adopted. Withdrawing against a partial desired state would drop live
  // traffic until the master's replay arrived.
  bool inheritedRuntimeAdopting = true;
  bytell_hash_set<uint32_t> inheritedRuntimeContainers;
  bytell_hash_set<uint32_t> accountedRuntimeContainers;

  // Desired routing remains Ring-owned. The worker sees only copied endpoints
  // and creates private inner maps; the current owner alone publishes them.
  struct PortalRingState {
    uint64_t generation = 0;
    uint8_t datacenterPrefix = 0;
    std::vector<MaglevHashV2::Endpoint> endpoints;
    std::vector<uint64_t> stateFingerprints;
    std::shared_ptr<SwitchboardMaglevRingPrepareResult> prepared;
    bool failed = false;
  };
  std::unordered_map<SwitchboardPortal *, PortalRingState> portalRings;
  std::unique_ptr<ProdigyArtifactIO> ringPreparation;
  std::shared_ptr<uint8_t> ringPreparationLifetime = std::make_shared<uint8_t>(0);
  std::unordered_map<uint64_t, std::function<void(bool)>> ringWaiters;
  uint64_t nextRingGeneration = 1;
  bool ringPreparationInFlight = false;
  bool resettingRings = false;
  bool ringPreparationQuiescing = false;

  // QUIC CID state belongs to the same desired/published owner as portal
  // rings.  A program identity is the kernel map ID, never a reused C++
  // pointer.  The initial scan is deliberately bounded: a preattached ARRAY
  // can contain stale decrypt keys that must be removed before an applied
  // routing receipt is emitted.
  static constexpr uint32_t quicCidMapEntries = MAX_PORTALS * 2;
  // Bound both operation count and elapsed time: a count alone can still
  // accumulate slow map calls into a long Ring callback. Yield through the
  // existing reconciliation wake without releasing the routing receipt.
  static constexpr uint32_t quicCidReconcileOperationsPerTurn = 32;
  struct RoutingReconcileBudget {
    uint32_t remaining = quicCidReconcileOperationsPerTurn;
    const std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1);

    bool available(uint32_t operations = 1) const
    {
      return remaining >= operations && std::chrono::steady_clock::now() < deadline;
    }

    bool take(uint32_t operations = 1)
    {
      if (!available(operations)) return false;
      remaining -= operations;
      return true;
    }
  };
  struct QuicCidProgramState {
    // Store only observed non-zero slots.  The initial scan proves every
    // omitted slot is zero, avoiding a 2,048-entry resident copy per peer.
    bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> published = {};
    uint32_t scanCursor = 0;
    Vector<uint32_t> dirtyIndices = {};
    uint32_t dirtyCursor = 0;
    uint64_t desiredGeneration = 0;
    // Slots found live while inherited rows are still being adopted.
    bytell_hash_set<uint32_t> adopted = {};
    bool scanned = false;
    bool failed = false;
  };
  std::unordered_map<uint32_t, QuicCidProgramState> quicCidPrograms;
  bool quicCidDiscoveryFailed = false;
  bool quicCidReconciliationDirty = false;
  // Rebuilt once when a coalesced request reaches the Ring, never for every
  // bounded continuation.  Only non-zero desired slots are retained.
  bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> quicCidDesired = {};
  bool quicCidDesiredRefreshPending = false;
  uint64_t quicCidDesiredGeneration = 1;
  // The cursor is an index into a fresh, per-callback program list.  It never
  // retains a BPFProgram pointer past that callback; kernel map identities are
  // retained only until the entire sweep can safely prune removed maps.
  uint32_t quicCidProgramSweepCursor = 0;
  uint32_t quicCidProgramSweepCount = 0;
  bool quicCidProgramSweepComplete = false;
  bytell_hash_set<uint32_t> quicCidSweepActiveMapIDs = {};

  // Non-QUIC routing uses the same Ring wake and receipt barrier. Each hash
  // map is adopted once by kernel identity, then only changed entries are
  // written. No program or portal pointer survives a continuation.
  // Withdraw changed/stale definitions before a slot is reassigned. Targets
  // and complete inner rings must precede the new definitions, including
  // across Ring turns; otherwise an old portal could select a different one.
  enum class RuntimeMap : uint8_t { retiredPortals, targets, egress, egress4, rings, portals, count };
  using RuntimeEntries = std::unordered_map<std::string, std::string>;
  struct RuntimeMapState {
    RuntimeEntries published;
    // Keys found live while inherited rows are still being adopted.
    std::unordered_set<std::string> adopted;
    std::string scanKey;
    std::vector<std::string> dirty;
    size_t cursor = 0;
    uint64_t generation = 0;
    RuntimeMap kind = RuntimeMap::count;
    bool removingPortals = false;
    bool scanned = false;
    bool failed = false;
  };
  std::unordered_map<uint32_t, RuntimeMapState> runtimeMaps;
  std::array<RuntimeEntries, size_t(RuntimeMap::count)> runtimeDesired;
  uint64_t runtimeGeneration = 1;
  size_t runtimeProgramCursor = 0;
  size_t runtimeMapCursor = 0;
  std::vector<std::pair<uintptr_t, uint8_t>> runtimeProgramIdentities;
  std::unordered_set<uint32_t> runtimeActiveMapIDs;
  bool runtimeRoutingDirty = false;
  bool runtimeDesiredPending = false;
  bool runtimeRoutingFailed = false;

  template<class T> static std::string routingBytes(const T& value)
  { return std::string(reinterpret_cast<const char *>(&value), sizeof(value)); }

  struct QuicCidReconcileWakeLifetime {
    uint32_t pending = 0;
  };
  std::shared_ptr<QuicCidReconcileWakeLifetime> quicCidReconcileWakeLifetime =
      std::make_shared<QuicCidReconcileWakeLifetime>();

  class QuicCidReconcileWake final : public TimeoutDispatcher {
  public:
    Switchboard *owner = nullptr;
    std::shared_ptr<QuicCidReconcileWakeLifetime> lifetime;
    TimeoutPacket packet = {};
    QuicCidReconcileWake(Switchboard *requestedOwner,
                          std::shared_ptr<QuicCidReconcileWakeLifetime> requestedLifetime)
        : owner(requestedOwner), lifetime(std::move(requestedLifetime))
    {
      lifetime->pending += 1;
      packet.dispatcher = this;
    }

    void cancel(void)
    {
      owner = nullptr;
      Ring::queueCancelTimeout(&packet);
    }

    void dispatchTimeout(TimeoutPacket *completedPacket) override
    {
      if (completedPacket != &packet) return;
      Switchboard *completedOwner = owner;
      if (completedOwner) completedOwner->quicCidReconcileWake = nullptr;
      if (lifetime && lifetime->pending > 0) lifetime->pending -= 1;
      delete this;
      if (completedOwner) completedOwner->continueQuicCidReconciliation();
    }
  };
  QuicCidReconcileWake *quicCidReconcileWake = nullptr;

  static bool sameRingEndpoints(const std::vector<MaglevHashV2::Endpoint>& a,
                                const std::vector<MaglevHashV2::Endpoint>& b)
  {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
      if (a[i].num != b[i].num || a[i].weight != b[i].weight || a[i].hash != b[i].hash) return false;
    return true;
  }

  void settleRingWaiters()
  {
    if (ringPreparationInFlight || !retainedWorkerWormholeOwners.empty()) return;
    if (runtimeRoutingDirty || runtimeRoutingFailed)
    {
      if (runtimeRoutingFailed)
      {
        wormholeRevisionByContainer.clear();
        auto failed = std::move(ringWaiters);
        ringWaiters.clear();
        for (auto& [id, completion] : failed) { (void)id; completion(false); }
      }
      return;
    }
    if (quicCidReconciliationReady() == false)
    {
      if (quicCidReconciliationFailed())
      {
        auto failed = std::move(ringWaiters);
        ringWaiters.clear();
        for (auto& [id, completion] : failed) { (void)id; completion(false); }
      }
      return;
    }
    bool ok = true;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation)) return;
      ok = ok && !state.failed;
    }
    // A failed asynchronous publication can have reached some programs. It is
    // not a successful transaction or a proven rollback; force a fresh retry.
    if (!ok) wormholeRevisionByContainer.clear();
    auto ready = std::move(ringWaiters);
    ringWaiters.clear();
    for (auto& [id, completion] : ready) { (void)id; completion(ok); }
  }

  void preparePendingRings()
  {
    if (ringPreparationInFlight || resettingRings || ringPreparationQuiescing) return;
    std::vector<SwitchboardMaglevRingPrepareRequest> requests;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation))
      {
        requests.push_back({state.generation, state.datacenterPrefix, state.endpoints});
        if (requests.size() == 8) break; // bound one worker/completion batch
      }
    }
    if (requests.empty()) { settleRingWaiters(); return; }
    if (!ringPreparation) ringPreparation = ProdigyArtifactIO::startOwned();
    auto failed = [this]() {
      ringPreparationInFlight = false;
      for (auto& [portal, state] : portalRings)
      {
        (void)portal;
        if (!state.prepared || state.prepared->generation != state.generation) state.failed = true;
      }
      basics_log("Switchboard ring preparation failed ifidx=%u\n", eth.ifidx);
      requestRuntimeRoutingReconciliation();
      settleRingWaiters();
    };
    if (!ringPreparation) { failed(); return; }
    const std::weak_ptr<uint8_t> lifetime = ringPreparationLifetime;
    ringPreparationInFlight = true;
    if (!switchboardPrepareMaglevRingsAsync(*ringPreparation, std::move(requests),
        switchboardDefaultMaglevMapBackend(),
        [this, lifetime](std::vector<SwitchboardMaglevRingPrepareResult>&& results) {
          if (lifetime.expired()) return;
          ringPreparationInFlight = false;
          for (auto& result : results)
          {
            for (auto& [portal, state] : portalRings)
            {
              if (state.generation != result.generation) continue;
              if (!result.prepared())
              {
                state.failed = true;
                basics_log("Switchboard inner ring preparation failed ifidx=%u slot=%u error=%u errno=%d\n",
                           eth.ifidx, unsigned(portal->slot), unsigned(result.error), result.errorNumber);
                break;
              }
              auto prepared = std::make_shared<SwitchboardMaglevRingPrepareResult>(std::move(result));
              state.prepared = prepared;
              break;
            }
          }
          // A failure must wake the routing barrier too: QUIC may already
          // have completed while the worker was still preparing this batch.
          requestRuntimeRoutingReconciliation();
          preparePendingRings();
        },
        [lifetime, failed](std::exception_ptr) { if (!lifetime.expired()) failed(); })) failed();
  }


  // Portal slots cross the machine boundary in overlay packets.  They must
  // therefore depend on the portal set, not on each node's replay order.
  bool assignDeterministicPortalSlots(void)
  {
    if (!retainedWorkerWormholeOwners.empty())
    {
      std::array<bool, MAX_PORTALS> occupied = {};
      for (const auto* portal : portals)
      {
        if (!portal || portal->slot >= MAX_PORTALS || occupied[portal->slot]) return false;
        occupied[portal->slot] = true;
      }
      portalSlots.clear();
      for (uint32_t slot = 0; slot < MAX_PORTALS; ++slot)
        if (!occupied[slot]) portalSlots.push_back(slot);
      return true;
    }
    Vector<SwitchboardPortal *> ordered = {};
    ordered.reserve(portals.size());
    for (SwitchboardPortal *portal : portals)
    {
      if (portal != nullptr)
      {
        ordered.push_back(portal);
      }
    }
    return switchboardAssignDeterministicPortalSlots(ordered, portalSlots);
  }

#if PRODIGY_DEBUG
  // Debug attach diagnostics go to the process log. Switchboard also runs in
  // unit tests on the host filesystem, so it must never write a file of its own.
  static void appendAttachLogImpl(const char *message)
  {
    if (message == nullptr)
    {
      return;
    }

    basics_log("%s\n", message);
  }

  static void appendAttachLogfImpl(const char *format, ...)
  {
    if (format == nullptr)
    {
      return;
    }

    char line[512] = {};
    va_list args;
    va_start(args, format);
    (void)vsnprintf(line, sizeof(line), format, args);
    va_end(args);

    appendAttachLogImpl(line);
  }
#endif

#if PRODIGY_DEBUG
#define appendAttachLog(...) appendAttachLogImpl(__VA_ARGS__)
#define appendAttachLogf(...) appendAttachLogfImpl(__VA_ARGS__)
#else
#define appendAttachLog(...) ((void)0)
#define appendAttachLogf(...) ((void)0)
#endif

  static __u32 kernelMapIDForFD(int fd)
  {
    if (fd < 0)
    {
      return 0;
    }

    struct bpf_map_info info = {};
    __u32 infoLen = sizeof(info);
    if (bpf_map_get_info_by_fd(fd, &info, &infoLen) != 0)
    {
      return 0;
    }

    return info.id;
  }

  static bool fileReadable(const char *path)
  {
    return (path && path[0] && access(path, R_OK) == 0);
  }

  static bool parseDefaultRouteDevice(String& deviceName)
  {
    FILE *routes = fopen("/proc/net/route", "r");
    if (routes == nullptr)
    {
      return false;
    }

    char line[512] = {};
    if (fgets(line, sizeof(line), routes) == nullptr)
    {
      fclose(routes);
      return false;
    }

    while (fgets(line, sizeof(line), routes) != nullptr)
    {
      char iface[IF_NAMESIZE] = {};
      char destination[32] = {};
      char gateway[32] = {};
      unsigned int flags = 0;

      if (sscanf(line, "%15s %31s %31s %x", iface, destination, gateway, &flags) < 4)
      {
        continue;
      }

      if (strcmp(destination, "00000000") == 0 && (flags & RTF_UP))
      {
        deviceName.assign(iface);
        fclose(routes);
        return true;
      }
    }

    fclose(routes);
    return false;
  }

  static bool resolveBoundaryDevice(String& deviceName)
  {
    if (const char *switchboardNetdev = getenv("SWITCHBOARD_NETDEV"); switchboardNetdev && switchboardNetdev[0])
    {
      deviceName.assign(switchboardNetdev);
      return true;
    }

    if (prodigyGetPrimaryNetworkDeviceOverride(deviceName))
    {
      return true;
    }

    return prodigyResolvePrimaryNetworkDevice(deviceName) || parseDefaultRouteDevice(deviceName);
  }

  static String resolveBalancerObjectPath(void)
  {
    String resolvedPath;

    if (const char *overridePath = getenv("SWITCHBOARD_BALANCER_OBJ"); fileReadable(overridePath))
    {
      resolvedPath.assign(overridePath);
      return resolvedPath;
    }

    String executablePath = {};
    if (prodigyResolveCurrentExecutablePath(executablePath))
    {
      String executableDirectory = {};
      prodigyDirname(executablePath, executableDirectory);
      if (executableDirectory.size() > 0 && executableDirectory[executableDirectory.size() - 1] != '/')
      {
        executableDirectory.append('/');
      }
      executableDirectory.append("balancer.ebpf.o"_ctv);
      if (fileReadable(executableDirectory.c_str()))
      {
        return executableDirectory;
      }
    }

    if (fileReadable("/root/balancer.ebpf.o"))
    {
      resolvedPath.assign("/root/balancer.ebpf.o");
      return resolvedPath;
    }

    if (fileReadable("/root/prodigy/balancer.ebpf.o"))
    {
      resolvedPath.assign("/root/prodigy/balancer.ebpf.o");
      return resolvedPath;
    }

    if (fileReadable("balancer.ebpf.o"))
    {
      resolvedPath.assign("balancer.ebpf.o");
      return resolvedPath;
    }

    resolvedPath.assign("balancer.ebpf.o");
    return resolvedPath;
  }

  static bool usePreattachedXDPProgram(void)
  {
    if (const char *mode = getenv("SWITCHBOARD_USE_PREATTACHED_XDP"); mode && mode[0] == '1' && mode[1] == '\0')
    {
      return true;
    }

    return false;
  }

  static bool detachCurrentXDP(EthDevice& eth)
  {
    constexpr static uint32_t xdpQueryModes[] = {
        XDP_FLAGS_DRV_MODE,
        XDP_FLAGS_SKB_MODE,
        0};

    uint32_t currentProgID = 0;
    uint32_t detachFlags = 0;
    bool foundXDP = false;

    for (uint32_t queryFlags : xdpQueryModes)
    {
      currentProgID = 0;
      int queryResult = bpf_xdp_query_id(eth.ifidx, queryFlags, &currentProgID);
      if (queryResult != 0)
      {
        basics_log("Switchboard detachCurrentXDP query failed ifidx=%u flags=0x%x result=%d errno=%d\n",
                   eth.ifidx,
                   queryFlags,
                   queryResult,
                   errno);
        continue;
      }

      if (currentProgID != 0)
      {
        detachFlags = (queryFlags & XDP_FLAGS_MODES);
        foundXDP = true;
        break;
      }
    }

    if (foundXDP == false)
    {
      return true;
    }

    int detachResult = bpf_xdp_detach(eth.ifidx, detachFlags, nullptr);
    if (detachResult != 0)
    {
      basics_log("Switchboard detachCurrentXDP failed ifidx=%u prog_id=%u flags=0x%x rc=%d errno=%d\n",
                 eth.ifidx,
                 currentProgID,
                 detachFlags,
                 detachResult,
                 errno);
      return false;
    }

    return true;
  }

#if PRODIGY_DEBUG
  static void appendCurrentXDPStateImpl(EthDevice& eth, StringType auto&& balancerObjectPath, const char *stage)
  {
    __u32 drvProgID = 0;
    __u32 skbProgID = 0;
    __u32 anyProgID = 0;
    int drvRC = bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_DRV_MODE, &drvProgID);
    int skbRC = bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_SKB_MODE, &skbProgID);
    int anyRC = bpf_xdp_query_id(eth.ifidx, 0, &anyProgID);
    if (drvRC != 0 || skbRC != 0 || anyRC != 0)
    {
      basics_log("Switchboard XDP state query failed stage=%s ifidx=%u drvRC=%d skbRC=%d anyRC=%d errno=%d\n",
                 (stage ? stage : "unknown"),
                 eth.ifidx,
                 drvRC,
                 skbRC,
                 anyRC,
                 errno);
    }

    appendAttachLogf(
        "Switchboard XDP state stage=%s ifidx=%u path=%s readable=%d drvRC=%d drvProg=%u skbRC=%d skbProg=%u anyRC=%d anyProg=%u errno=%d",
        (stage ? stage : "unknown"),
        eth.ifidx,
        balancerObjectPath.c_str(),
        fileReadable(balancerObjectPath.c_str()) ? 1 : 0,
        drvRC,
        drvProgID,
        skbRC,
        skbProgID,
        anyRC,
        anyProgID,
        errno);
  }
#define appendCurrentXDPState(...) appendCurrentXDPStateImpl(__VA_ARGS__)
#else
#define appendCurrentXDPState(...) ((void)0)
#endif

  static void ensureBPFMemlockLimit(void)
  {
    struct rlimit limit = {};
    limit.rlim_cur = RLIM_INFINITY;
    limit.rlim_max = RLIM_INFINITY;

    if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0)
    {
      basics_log("Switchboard setrlimit(RLIMIT_MEMLOCK) failed errno=%d\n", errno);
      char line[128] = {};
      (void)snprintf(line, sizeof(line), "Switchboard setrlimit memlock failed errno=%d", errno);
      appendAttachLog(line);
    }
  }

  static void buildQuicCidDecryptState(uint128_t keyMaterial, quic_cid_aes_decrypt_state& aesState)
  {
    aesState = {};

    uint8_t key[16] = {};
    wormholeQuicCidExtractKeyBytes(keyMaterial, key);
    if (prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk) == false)
    {
      basics_log("Switchboard OpenSSL decrypt key setup failed\n");
    }
  }

  bool refreshQuicCidDesired(void)
  {
    bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> desired = {};
    for (const SwitchboardPortal *portal : portals)
    {
      if (portal == nullptr || portal->isQuic == false || portal->hasQuicCidKeyState == false)
      {
        continue;
      }
      for (uint8_t keyIndex = 0; keyIndex < 2; ++keyIndex)
      {
        const uint128_t keyMaterial = portal->quicCidKeyMaterialByIndex[keyIndex];
        const uint32_t mapIndex = quicCidPortalDecryptMapIndex(
            portal->slot, wormholeQuicCidKeyMaterialPhase(keyMaterial));
        if (mapIndex >= quicCidMapEntries) continue;
        quic_cid_aes_decrypt_state state = {};
        buildQuicCidDecryptState(keyMaterial, state);
        desired.insert_or_assign(mapIndex, state);
      }
    }

    if (desired.size() == quicCidDesired.size())
    {
      bool unchanged = true;
      for (const auto& [index, state] : desired)
      {
        const auto current = quicCidDesired.find(index);
        if (current == quicCidDesired.end() ||
            std::memcmp(&current->second, &state, sizeof(state)) != 0)
        {
          unchanged = false;
          break;
        }
      }
      if (unchanged) return false;
    }

    quicCidDesired = std::move(desired);
    if (quicCidDesiredGeneration < UINT64_MAX) quicCidDesiredGeneration += 1;
    return true;
  }

  void collectActiveQuicCidPrograms(Vector<BPFProgram *>& programs) const
  {
    auto add = [&programs](BPFProgram *program) {
      if (program != nullptr && std::find(programs.begin(), programs.end(), program) == programs.end())
      {
        programs.push_back(program);
      }
    };
    add(bpf_router);
    add(host_ingress);
    add(host_egress);
    forEachActivePeerProgram([&add](BPFProgram *program) { add(program); });
  }

  bool quicCidProgramConverged(const QuicCidProgramState& state) const
  {
    return state.scanned && !state.failed &&
           state.desiredGeneration == quicCidDesiredGeneration &&
           state.dirtyCursor == state.dirtyIndices.size();
  }

  void refreshQuicCidProgramDirtyIndices(QuicCidProgramState& state)
  {
    if (!state.scanned || state.desiredGeneration == quicCidDesiredGeneration) return;
    state.dirtyIndices.clear();
    for (const auto& [index, desired] : quicCidDesired)
    {
      const auto observed = state.published.find(index);
      if (observed == state.published.end() ||
          std::memcmp(&observed->second, &desired, sizeof(desired)) != 0)
      {
        state.dirtyIndices.push_back(index);
      }
    }
    for (const auto& [index, observed] : state.published)
    {
      (void)observed;
      if (quicCidDesired.contains(index)) continue;
      if (inheritedRuntimeAdopting && state.adopted.contains(index)) continue;
      state.dirtyIndices.push_back(index);
    }
    state.dirtyCursor = 0;
    state.desiredGeneration = quicCidDesiredGeneration;
  }

  bool reconcileQuicCidProgram(BPFProgram *program,
                               RoutingReconcileBudget& budget,
                               bytell_hash_set<uint32_t>& activeMapIDs)
  {
    if (program == nullptr) return true;
    if (!budget.available()) return false;
    bool complete = false;
    uint32_t resolvedMapID = 0;
    program->openMap("quic_cid_dec"_ctv, [this, &complete, &resolvedMapID, &budget, &activeMapIDs](int mapFD) {
      if (mapFD < 0)
      {
        basics_log("Switchboard missing quic_cid_dec during reconciliation ifidx=%u\n", eth.ifidx);
        quicCidDiscoveryFailed = true;
        complete = true;
        return;
      }
      if (!budget.take()) return; // map-ID metadata lookup
      const uint32_t mapID = kernelMapIDForFD(mapFD);
      if (mapID == 0)
      {
        basics_log("Switchboard quic_cid_dec identity lookup failed ifidx=%u fd=%d\n", eth.ifidx, mapFD);
        quicCidDiscoveryFailed = true;
        complete = true;
        return;
      }
      resolvedMapID = mapID;
      QuicCidProgramState& state = quicCidPrograms[mapID];
      while (state.scanned == false && budget.take())
      {
        quic_cid_aes_decrypt_state observed = {};
        errno = 0;
        if (bpf_map_lookup_elem(mapFD, &state.scanCursor, &observed) != 0)
        {
          basics_log("Switchboard quic_cid_dec read failed ifidx=%u map=%u index=%u errno=%d\n",
                     eth.ifidx, mapID, state.scanCursor, errno);
          state.failed = true;
          return;
        }
        const quic_cid_aes_decrypt_state empty = {};
        if (std::memcmp(&observed, &empty, sizeof(empty)) != 0)
        {
          state.published.insert_or_assign(state.scanCursor, observed);
          if (inheritedRuntimeAdopting) state.adopted.insert(state.scanCursor);
        }
        state.scanCursor += 1;
        if (state.scanCursor == quicCidMapEntries)
        {
          state.scanned = true;
          refreshQuicCidProgramDirtyIndices(state);
        }
      }
      refreshQuicCidProgramDirtyIndices(state);
      while (state.dirtyCursor < state.dirtyIndices.size() && budget.take())
      {
        const uint32_t index = state.dirtyIndices[state.dirtyCursor];
        const auto desired = quicCidDesired.find(index);
        const quic_cid_aes_decrypt_state empty = {};
        const quic_cid_aes_decrypt_state& expected =
            desired == quicCidDesired.end() ? empty : desired->second;
        errno = 0;
        if (bpf_map_update_elem(mapFD, &index, &expected, BPF_ANY) != 0)
        {
          basics_log("Switchboard quic_cid_dec reconcile update failed ifidx=%u map=%u index=%u errno=%d\n",
                     eth.ifidx, mapID, index, errno);
          state.failed = true;
          return;
        }
        if (desired == quicCidDesired.end()) state.published.erase(index);
        else state.published.insert_or_assign(index, expected);
        state.adopted.erase(index);
        state.dirtyCursor += 1;
      }
    });
    if (resolvedMapID == 0) return complete;
    const auto state = quicCidPrograms.find(resolvedMapID);
    complete = state != quicCidPrograms.end() && quicCidProgramConverged(state->second);
    // A map replaced during its initial scan never joined this completed
    // sweep. Retaining its partial mirror would keep readiness false forever.
    if (complete) activeMapIDs.insert(resolvedMapID);
    return complete;
  }

  bool quicCidProgramStatesConverged(void) const
  {
    if (quicCidDiscoveryFailed || quicCidProgramSweepComplete == false) return false;
    for (const auto& [mapID, state] : quicCidPrograms)
    {
      (void)mapID;
      if (!quicCidProgramConverged(state)) return false;
    }
    return true;
  }

  bool quicCidReconciliationReady(void) const
  {
    return quicCidReconciliationDirty == false && quicCidProgramStatesConverged();
  }

  bool quicCidReconciliationFailed(void) const
  {
    if (quicCidDiscoveryFailed) return true;
    for (const auto& [mapID, state] : quicCidPrograms)
    {
      (void)mapID;
      if (state.failed) return true;
    }
    return false;
  }

  void continueQuicCidReconciliation(void)
  {
    if (resettingRings || ringPreparationQuiescing) return;
    // Timers and control I/O queued by earlier completions must reach the
    // kernel before this callback enters blocking BPF calls. Otherwise their
    // relative timeouts start only after the slow map work, allowing another
    // reconciliation turn to run before the control timer becomes ready.
    Ring::submitPending();
    RoutingReconcileBudget budget;
    quicCidDiscoveryFailed = false;
    if (quicCidDesiredRefreshPending)
    {
      quicCidDesiredRefreshPending = false;
      (void)refreshQuicCidDesired();
    }
    Vector<BPFProgram *> programs = {};
    collectActiveQuicCidPrograms(programs);
    if (quicCidProgramSweepCount != programs.size())
    {
      quicCidProgramSweepCursor = 0;
      quicCidProgramSweepComplete = false;
      quicCidSweepActiveMapIDs.clear();
    }
    quicCidProgramSweepCount = programs.size();
    continueRuntimeRoutingReconciliation(budget);
    while (quicCidProgramSweepCursor < programs.size() && budget.available())
    {
      if (reconcileQuicCidProgram(programs[quicCidProgramSweepCursor], budget,
                                  quicCidSweepActiveMapIDs) == false)
      {
        break;
      }
      quicCidProgramSweepCursor += 1;
      if (quicCidReconciliationFailed()) break;
    }
    if (quicCidProgramSweepCursor == programs.size())
    {
      for (auto it = quicCidPrograms.begin(); it != quicCidPrograms.end();)
      {
        if (quicCidSweepActiveMapIDs.contains(it->first) == false) it = quicCidPrograms.erase(it);
        else ++it;
      }
      quicCidProgramSweepComplete = true;
    }
    quicCidReconciliationDirty = quicCidProgramStatesConverged() == false;
    if ((runtimeRoutingDirty && !runtimeRoutingFailed && !runtimeRoutingWaitingForPreparation()) ||
        (quicCidReconciliationReady() == false && quicCidReconciliationFailed() == false))
    {
      if (quicCidReconcileWake == nullptr)
      {
        quicCidReconcileWake = new QuicCidReconcileWake(this, quicCidReconcileWakeLifetime);
        quicCidReconcileWake->packet.setTimeoutUs(1);
        Ring::queueTimeout(&quicCidReconcileWake->packet);
      }
    }
    settleRingWaiters();
  }

  void requestQuicCidReconciliation(void)
  {
    if (!retainedWorkerWormholeOwners.empty()) return;
    // A fresh runtime-routing request is the explicit retry boundary for a
    // prior map failure.  Timer-driven continuation deliberately leaves a
    // failure sticky, so a bad map cannot busy-loop BPF syscalls.  Re-scan on
    // a new request because the active map may have been replaced meanwhile.
    if (quicCidReconciliationFailed())
    {
      quicCidDiscoveryFailed = false;
      for (auto& [mapID, state] : quicCidPrograms)
      {
        (void)mapID;
        if (state.failed == false) continue;
        state = {};
      }
    }
    quicCidDesiredRefreshPending = true;
    quicCidReconciliationDirty = true;
    quicCidProgramSweepCursor = 0;
    quicCidProgramSweepCount = 0;
    quicCidProgramSweepComplete = false;
    quicCidSweepActiveMapIDs.clear();
    if (resettingRings || ringPreparationQuiescing || quicCidReconcileWake != nullptr) return;
    quicCidReconcileWake = new QuicCidReconcileWake(this, quicCidReconcileWakeLifetime);
    quicCidReconcileWake->packet.setTimeoutUs(1);
    Ring::queueTimeout(&quicCidReconcileWake->packet);
  }

  void requestRuntimeRoutingReconciliation()
  {
    if (resettingRings || ringPreparationQuiescing || !retainedWorkerWormholeOwners.empty()) return;
    if (runtimeRoutingFailed)
    {
      for (auto& [id, state] : runtimeMaps)
      { (void)id; if (state.failed) state = {}; }
      runtimeRoutingFailed = false;
    }
    runtimeRoutingDirty = runtimeDesiredPending = true;
    runtimeProgramCursor = runtimeMapCursor = 0;
    runtimeActiveMapIDs.clear();
    requestQuicCidReconciliation();
  }

  void refreshRuntimeRoutingDesired()
  {
    std::array<RuntimeEntries, size_t(RuntimeMap::count)> desired;
    for (auto *portal : portals)
    {
      const auto ring = portalRings.find(portal);
      if (ring == portalRings.end() || ring->second.failed || !ring->second.prepared ||
          ring->second.prepared->generation != ring->second.generation) continue;
      // The generation disambiguates an inner FD recycled after an older
      // prepared ring is released. Only the FD prefix is passed to BPF.
      std::string ringValue = routingBytes(ring->second.prepared->innerMapFD);
      ringValue += routingBytes(ring->second.generation);
      desired[size_t(RuntimeMap::rings)].emplace(routingBytes(portal->slot), std::move(ringValue));
      portal_meta meta = {};
      meta.flags = portal->isQuic ? F_QUIC_PORTAL : 0;
      meta.slot = portal->slot;
      desired[size_t(RuntimeMap::portals)].emplace(routingBytes(portal->generatePortalDefinition()), routingBytes(meta));
    }
    for (const auto& [containerID, wormholes] : wormholesByContainer)
    {
      (void)containerID;
      for (const auto *wormhole : wormholes)
      {
        if (!wormhole || !wormhole->portal || wormhole->retired) continue;
        switchboard_wormhole_target_key key = {};
        // A target row always names a real port; retirement deletes the row.
        if (wormhole->port == 0 || !buildWormholeTargetKey(wormhole->portal, wormhole->containerID, key))
        { runtimeRoutingFailed = true; return; }
        const __u16 port = htons(wormhole->port);
        desired[size_t(RuntimeMap::targets)].insert_or_assign(routingBytes(key), routingBytes(port));
      }
    }
    Vector<SwitchboardWormholeEgressBindingEntry> egress = {};
    Vector<SwitchboardWormholeEgress4BindingEntry> egress4 = {};
    collectWormholeEgressBindingEntries(egress, egress4);
    for (const auto& entry : egress)
      desired[size_t(RuntimeMap::egress)].insert_or_assign(routingBytes(entry.key), routingBytes(entry.binding));
    // All members of one IPv4 portal share the external address, container
    // port, and transport but receive distinct endpoint generations.  The
    // published egress4 generation is the portal's existing five-tuple owner;
    // replacing it while adding a canary strands live rows under the prior
    // generation.  Retain the actual adopted value when every active map
    // agrees.  A newly created group chooses one member only after proving the
    // members differ in no field other than endpoint generation.
    auto sameIPv4PortalBinding = [](const switchboard_wormhole_egress_binding& lhs,
                                    const switchboard_wormhole_egress_binding& rhs) {
      return lhs.owner_generation && rhs.owner_generation && lhs.is_ipv6 == 0 && rhs.is_ipv6 == 0 &&
             lhs.addr4 == rhs.addr4 && lhs.port == rhs.port &&
             lhs.proto == rhs.proto && lhs.reserved_admission_profile == 0 && rhs.reserved_admission_profile == 0 &&
             lhs.reserved_admission == 0 && rhs.reserved_admission == 0;
    };
    RuntimeEntries egress4Candidates = {};
    for (const auto& entry : egress4)
    {
      const std::string key = routingBytes(entry.key);
      const std::string value = routingBytes(entry.binding);
      const auto [it, inserted] = egress4Candidates.emplace(key, value);
      if (!inserted)
      {
        switchboard_wormhole_egress_binding prior = {};
        if (it->second.size() != sizeof(prior))
        {
          runtimeRoutingFailed = true;
          return;
        }
        std::memcpy(&prior, it->second.data(), sizeof(prior));
        if (sameIPv4PortalBinding(prior, entry.binding) == false)
        {
          runtimeRoutingFailed = true;
          return;
        }
        // Cold creation has no adopted value.  Pick a stable bytewise minimum
        // rather than the incidental hash-table iteration order.
        if (value < it->second) it->second = value;
      }
    }
    for (const auto& [key, candidate] : egress4Candidates)
    {
      std::string adopted = {};
      bool haveAdopted = false;
      auto consider = [&](const std::string& value) {
        if (value.size() != sizeof(switchboard_wormhole_egress_binding))
        {
          runtimeRoutingFailed = true;
          return;
        }
        switchboard_wormhole_egress_binding binding = {};
        switchboard_wormhole_egress_binding member = {};
        std::memcpy(&binding, value.data(), sizeof(binding));
        std::memcpy(&member, candidate.data(), sizeof(member));
        if (sameIPv4PortalBinding(binding, member) == false ||
            (haveAdopted && adopted != value))
        {
          runtimeRoutingFailed = true;
          return;
        }
        adopted = value;
        haveAdopted = true;
      };
      for (uint32_t id : runtimeActiveMapIDs)
      {
        const auto& state = runtimeMaps.at(id);
        if (const auto observed = state.published.find(key); observed != state.published.end()) consider(observed->second);
      }
      if (runtimeRoutingFailed) return;
      if (!haveAdopted)
        if (const auto prior = runtimeDesired[size_t(RuntimeMap::egress4)].find(key);
            prior != runtimeDesired[size_t(RuntimeMap::egress4)].end())
          consider(prior->second);
      if (runtimeRoutingFailed) return;
      // A cold group legitimately has no published owner yet.  Its first
      // publication uses the stable candidate chosen above; a reattach must
      // populate runtimeMaps before this point so an existing kernel value is
      // adopted above.
      desired[size_t(RuntimeMap::egress4)].emplace(key, haveAdopted ? std::move(adopted) : candidate);
    }
    if (desired != runtimeDesired)
    {
      runtimeDesired = std::move(desired);
      ++runtimeGeneration;
    }
  }

  struct RuntimeProgram {
    static constexpr uint8_t ingress = 1;
    static constexpr uint8_t egress = 2;
    BPFProgram *program;
    uint8_t directions;
  };

  void collectActiveRuntimePrograms(std::vector<RuntimeProgram>& programs) const
  {
    auto add = [&programs](BPFProgram *program, uint8_t directions) {
      if (!program) return;
      for (auto& entry : programs)
        if (entry.program == program) { entry.directions |= directions; return; }
      programs.push_back({program, directions});
    };
    // A reopened program exposes only maps referenced by its BPF instructions.
    // The balancer selects ingress targets; egress bindings belong to routers.
    // Host egress also resolves portals, so this machine's own sockets reach a
    // wormhole served elsewhere straight from here.
    add(bpf_router, RuntimeProgram::ingress);
    add(host_ingress, RuntimeProgram::ingress | RuntimeProgram::egress);
    add(host_egress, RuntimeProgram::ingress | RuntimeProgram::egress);
    if (!thisNeuron) return;
    for (const auto& [id, container] : thisNeuron->containers)
    {
      (void)id;
      if (!container || container->plan.useHostNetworkNamespace || !container->netdevs.areActive()) continue;
      add(container->peer_program, RuntimeProgram::ingress | RuntimeProgram::egress);
      add(container->primary_program, RuntimeProgram::egress);
    }
  }

  bool reconcileRuntimeMap(BPFProgram *program, RuntimeMap kind, RoutingReconcileBudget& budget, bool adoptOnly = false)
  {
    if (!budget.available()) return false;
    const bool rings = kind == RuntimeMap::rings;
    const bool retiringPortals = kind == RuntimeMap::retiredPortals;
    const char *mapName = kind == RuntimeMap::retiredPortals || kind == RuntimeMap::portals ? "ext_portals" :
        kind == RuntimeMap::targets ? "wh_targets" :
        kind == RuntimeMap::egress ? "wh_egress" :
        kind == RuntimeMap::egress4 ? "wh_egress4" : "cid_rings";
    const size_t keySize = kind == RuntimeMap::targets ? sizeof(switchboard_wormhole_target_key) :
        kind == RuntimeMap::egress ? sizeof(switchboard_wormhole_egress_key) :
        kind == RuntimeMap::egress4 ? sizeof(switchboard_wormhole_egress4_key) :
        rings ? sizeof(uint32_t) : sizeof(portal_definition);
    const size_t valueSize = kind == RuntimeMap::targets ? sizeof(__u16) :
        kind == RuntimeMap::egress || kind == RuntimeMap::egress4 ? sizeof(switchboard_wormhole_egress_binding) :
        rings ? sizeof(uint32_t) : sizeof(portal_meta);
    const __u32 expectedMapType = rings ? BPF_MAP_TYPE_ARRAY_OF_MAPS : BPF_MAP_TYPE_HASH;
    bool complete = false, opened = false;
    auto reconcile = [&](int fd) {
      opened = true;
      if (!budget.take()) return;
      bpf_map_info info = {};
      __u32 length = sizeof(info);
      int infoResult = -1;
      int infoErrno = 0;
      if (fd >= 0)
      {
        infoResult = bpf_map_get_info_by_fd(fd, &info, &length);
        if (infoResult != 0) infoErrno = errno;
      }
      const bool schemaMatches = info.id != 0 && info.key_size == keySize && info.value_size == valueSize &&
                                 info.type == expectedMapType;
      if (fd < 0 || infoResult != 0 || schemaMatches == false)
      {
        std::fprintf(stderr,
                     "Switchboard routing map identity/schema failed ifidx=%u map=%s expectedKind=%u fd=%d getInfoResult=%d getInfoErrno=%d mapID=%u mapType=%u mapKeySize=%u mapValueSize=%u expectedType=%u expectedKeySize=%u expectedValueSize=%u\n",
                     eth.ifidx, mapName, unsigned(kind), fd, infoResult, infoErrno, info.id, info.type,
                     info.key_size, info.value_size, expectedMapType, unsigned(keySize), unsigned(valueSize));
        runtimeRoutingFailed = true;
        return;
      }
      auto& state = runtimeMaps[info.id];
      if (kind == RuntimeMap::egress4)
      {
        if (state.kind != RuntimeMap::count && state.kind != RuntimeMap::egress4)
        {
          runtimeRoutingFailed = true;
          return;
        }
        state.kind = RuntimeMap::egress4;
      }
      const auto& desired = runtimeDesired[size_t(retiringPortals ? RuntimeMap::portals : kind)];
      auto fail = [&]() {
        std::fprintf(stderr, "Switchboard routing reconciliation failed ifidx=%u kind=%u map=%u errno=%d\n",
                   eth.ifidx, unsigned(kind), info.id, errno);
        state.failed = runtimeRoutingFailed = true;
      };
      if (state.failed) { runtimeRoutingFailed = true; return; }
      // Old unreachable inner slots are inert without ext_portals. Publish
      // every desired slot on adoption; never enumerate 1,024 empty slots.
      if (rings) state.scanned = true;
      // Keep enumeration and its value read together so yielding never loses
      // an adopted key. A syscall (or this two-call pair) is not preemptible;
      // check elapsed time before starting the next bounded unit of work.
      while (!state.scanned && budget.take(2))
      {
        std::string next(keySize, '\0');
        if (bpf_map_get_next_key(fd, state.scanKey.empty() ? nullptr : state.scanKey.data(), next.data()) != 0)
        {
          if (errno != ENOENT) { fail(); return; }
          ++budget.remaining; // No value lookup followed end-of-map.
          state.scanned = true;
          break;
        }
        std::string value(valueSize, '\0');
        if (bpf_map_lookup_elem(fd, next.data(), value.data()) != 0)
        { fail(); return; }
        if (state.published.contains(next) || state.published.size() >= info.max_entries)
        { errno = ELOOP; fail(); return; }
        if (inheritedRuntimeAdopting)
        {
          state.adopted.insert(next);
          if (kind == RuntimeMap::targets) noteInheritedRuntimeTarget(next);
        }
        state.published.emplace(next, std::move(value));
        state.scanKey = std::move(next);
      }
      if (!state.scanned) return;
      if (adoptOnly)
      {
        runtimeActiveMapIDs.insert(info.id);
        complete = true;
        return;
      }
      if (state.generation != runtimeGeneration || state.removingPortals != retiringPortals)
      {
        state.dirty.clear();
        if (!retiringPortals)
          for (const auto& [key, value] : desired)
          {
            const auto observed = state.published.find(key);
            if (observed == state.published.end() || observed->second != value) state.dirty.push_back(key);
          }
        for (const auto& [key, value] : state.published)
        {
          const auto expected = desired.find(key);
          if (expected == desired.end() || (retiringPortals && expected->second != value)) state.dirty.push_back(key);
        }
        state.cursor = 0;
        state.generation = runtimeGeneration;
        state.removingPortals = retiringPortals;
      }
      while (state.cursor < state.dirty.size() && budget.take())
      {
        const auto& key = state.dirty[state.cursor];
        const auto expected = desired.find(key);
        if (retiringPortals || expected == desired.end())
        {
          if (expected == desired.end() && inheritedRuntimeRowRetained(kind, state, key))
          {
            ++state.cursor;
            continue;
          }
          if (bpf_map_delete_elem(fd, key.data()) != 0 && errno != ENOENT) { fail(); return; }
          state.published.erase(key);
          state.adopted.erase(key);
        }
        else
        {
          if (bpf_map_update_elem(fd, key.data(), expected->second.data(), BPF_ANY) != 0) { fail(); return; }
          state.published.insert_or_assign(key, expected->second);
          state.adopted.erase(key);
        }
        ++state.cursor;
      }
      complete = state.cursor == state.dirty.size();
      if (complete) runtimeActiveMapIDs.insert(info.id);
    };
    switch (kind)
    {
      case RuntimeMap::retiredPortals: program->openMap("ext_portals"_ctv, reconcile); break;
      case RuntimeMap::targets: program->openMap("wh_targets"_ctv, reconcile); break;
      case RuntimeMap::egress: program->openMap("wh_egress"_ctv, reconcile); break;
      case RuntimeMap::egress4: program->openMap("wh_egress4"_ctv, reconcile); break;
      case RuntimeMap::rings: program->openMap("cid_rings"_ctv, reconcile); break;
      case RuntimeMap::portals: program->openMap("ext_portals"_ctv, reconcile); break;
      default: break;
    }
    if (!opened) runtimeRoutingFailed = true;
    return complete;
  }

  bool runtimeRoutingWaitingForPreparation() const
  {
    if (ringPreparationInFlight) return true;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation)) return true;
    }
    return false;
  }

  void continueRuntimeRoutingReconciliation(RoutingReconcileBudget& budget)
  {
    if (!runtimeRoutingDirty || runtimeRoutingFailed) return;
    std::vector<RuntimeProgram> programs;
    collectActiveRuntimePrograms(programs);
    std::vector<std::pair<uintptr_t, uint8_t>> identities;
    for (const auto& entry : programs)
      identities.emplace_back(reinterpret_cast<uintptr_t>(entry.program), entry.directions);
    if (identities != runtimeProgramIdentities)
    {
      runtimeProgramIdentities = std::move(identities);
      runtimeDesiredPending = true;
      runtimeProgramCursor = runtimeMapCursor = 0;
      runtimeActiveMapIDs.clear();
    }
    if (runtimeDesiredPending)
    {
      if (runtimeRoutingWaitingForPreparation()) return;
      // Before computing a shared portal generation, identify and adopt every
      // current egress map through the same bounded scanner used for publication.
      while (runtimeProgramCursor < programs.size())
      {
        const auto& entry = programs[runtimeProgramCursor];
        if ((entry.directions & RuntimeProgram::egress) &&
            !reconcileRuntimeMap(entry.program, RuntimeMap::egress4, budget, true)) return;
        ++runtimeProgramCursor;
      }
      refreshRuntimeRoutingDesired();
      if (runtimeRoutingFailed)
      {
        for (uint32_t id : runtimeActiveMapIDs) runtimeMaps.at(id).failed = true;
        return;
      }
      runtimeDesiredPending = false;
      runtimeProgramCursor = 0;
    }
    while (runtimeProgramCursor < programs.size() && budget.available())
    {
      const auto& entry = programs[runtimeProgramCursor];
      const auto kind = RuntimeMap(runtimeMapCursor);
      const bool egress = kind == RuntimeMap::egress || kind == RuntimeMap::egress4;
      if (entry.directions & (egress ? RuntimeProgram::egress : RuntimeProgram::ingress))
        if (!reconcileRuntimeMap(entry.program, kind, budget)) return;
      if (++runtimeMapCursor == size_t(RuntimeMap::count))
      { runtimeMapCursor = 0; ++runtimeProgramCursor; }
    }
    if (runtimeProgramCursor != programs.size()) return;
    for (auto it = runtimeMaps.begin(); it != runtimeMaps.end();)
      if (!runtimeActiveMapIDs.contains(it->first)) it = runtimeMaps.erase(it);
      else ++it;
    runtimeRoutingDirty = false;
    releaseInheritedRuntimeIfAccounted();
  }

  void noteInheritedRuntimeTarget(const std::string& key)
  {
    if (key.size() != sizeof(switchboard_wormhole_target_key)) return;
    switchboard_wormhole_target_key target = {};
    std::memcpy(&target, key.data(), sizeof(target));
    // Inverse of buildContainerIDStruct: container[0] is the datacenter.
    const uint32_t containerID = (uint32_t(target.container[4]) << 24) | (uint32_t(target.container[1]) << 16) |
                                 (uint32_t(target.container[2]) << 8) | uint32_t(target.container[3]);
    if (containerID != 0) inheritedRuntimeContainers.insert(containerID);
  }

  void noteRuntimeContainerAccounted(uint32_t containerID)
  {
    if (inheritedRuntimeAdopting && containerID != 0) accountedRuntimeContainers.insert(containerID);
  }

  // An adopted row absent from desired state stays in service while adoption
  // lasts. A definition whose slot now carries another desired portal's ring
  // is the exception: it would select that portal's backends, so it is
  // withdrawn before the ring is replaced, as for any reassigned slot.
  bool inheritedRuntimeRowRetained(RuntimeMap kind, const RuntimeMapState& state, const std::string& key) const
  {
    if (!inheritedRuntimeAdopting || !state.adopted.contains(key)) return false;
    if (kind != RuntimeMap::retiredPortals && kind != RuntimeMap::portals) return true;
    const auto published = state.published.find(key);
    if (published == state.published.end() || published->second.size() != sizeof(portal_meta)) return false;
    portal_meta adoptedMeta = {};
    std::memcpy(&adoptedMeta, published->second.data(), sizeof(adoptedMeta));
    for (const auto& [definition, value] : runtimeDesired[size_t(RuntimeMap::portals)])
    {
      (void)definition;
      portal_meta desiredMeta = {};
      if (value.size() != sizeof(desiredMeta)) return false;
      std::memcpy(&desiredMeta, value.data(), sizeof(desiredMeta));
      if (desiredMeta.slot == adoptedMeta.slot) return false;
    }
    return true;
  }

  // Adoption ends once a complete pass has run with every adopted container
  // reopened or closed by its owner. The next pass withdraws what remains.
  void releaseInheritedRuntimeIfAccounted(void)
  {
    if (!inheritedRuntimeAdopting || !retainedWorkerWormholeOwners.empty()) return;
    for (uint32_t containerID : inheritedRuntimeContainers)
      if (!accountedRuntimeContainers.contains(containerID)) return;
    inheritedRuntimeAdopting = false;
    inheritedRuntimeContainers.clear();
    accountedRuntimeContainers.clear();
    for (auto& [id, state] : runtimeMaps) { (void)id; state.adopted.clear(); }
    for (auto& [id, state] : quicCidPrograms) { (void)id; state.adopted.clear(); }
    ++runtimeGeneration;
    if (quicCidDesiredGeneration < UINT64_MAX) quicCidDesiredGeneration += 1;
    requestRuntimeRoutingReconciliation();
  }

  template <typename Callback>
  void forEachActivePeerProgram(Callback&& callback) const
  {
    if (thisNeuron == nullptr)
    {
      return;
    }

    for (const auto& [uuid, container] : thisNeuron->containers)
    {
      (void)uuid;

      if (container == nullptr || container->plan.useHostNetworkNamespace || container->netdevs.areActive() == false || container->peer_program == nullptr)
      {
        continue;
      }

      callback(container->peer_program);
    }
  }

  void syncAllPortalQuicCidDecryptStates(void)
  {
    requestQuicCidReconciliation();
  }

  bool buildContainerIDStruct(uint32_t containerKey, container_id& id) const
  {
    if (containerKey == 0)
    {
      id = {};
      return false;
    }

    id = {};
    id.hasID = true;
    id.value[0] = subnet.dpfx;
    id.value[1] = static_cast<uint8_t>((containerKey >> 16) & 0xFF);
    id.value[2] = static_cast<uint8_t>((containerKey >> 8) & 0xFF);
    id.value[3] = static_cast<uint8_t>(containerKey & 0xFF);
    id.value[4] = static_cast<uint8_t>((containerKey >> 24) & 0xFF);
    return true;
  }

  bool buildWormholeTargetKey(const SwitchboardPortal *portal, uint32_t containerKey, switchboard_wormhole_target_key& key) const
  {
    if (portal == nullptr)
    {
      key = {};
      return false;
    }

    container_id id = {};
    if (buildContainerIDStruct(containerKey, id) == false)
    {
      key = {};
      return false;
    }

    key = {};
    key.slot = portal->slot;
    std::memcpy(key.container, id.value, sizeof(key.container));
    return true;
  }

  bool buildWormholeEgressKey(uint32_t containerKey, uint16_t containerPort, uint8_t proto, switchboard_wormhole_egress_key& key, bool ipv4) const
  {
    container_id id = {};
    if (buildContainerIDStruct(containerKey, id) == false || containerPort == 0 || proto == 0)
    {
      key = {};
      return false;
    }

    // Zero the whole key, including its reserved byte, so userspace map
    // updates byte-match the BPF-side lookup key.
    std::memset(&key, 0, sizeof(key));
    std::memcpy(key.container, id.value, sizeof(key.container));
    key.ipv4 = ipv4;
    key.port = htons(containerPort);
    key.proto = proto;
    return true;
  }

  bool buildWormholeEgress4Key(const IPAddress& externalAddress,
                               uint16_t containerPort,
                               uint8_t proto,
                               switchboard_wormhole_egress4_key& key) const
  {
    if (externalAddress.is6 || externalAddress.v4 == 0 || containerPort == 0 || proto == 0)
    {
      key = {};
      return false;
    }

    key = {};
    key.addr = externalAddress.v4;
    key.port = htons(containerPort);
    key.proto = proto;
    return true;
  }

  void collectWormholeEgressBindingEntries(Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                           Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings4)
  {
    desiredBindings.clear();
    desiredBindings4.clear();

    for (const auto& [containerID, wormholes] : wormholesByContainer)
    {
      (void)containerID;

      for (switchboard_runtime::Wormhole *wormhole : wormholes)
      {
        if (wormhole == nullptr || wormhole->portal == nullptr)
        {
          continue;
        }

        SwitchboardWormholeEgressBindingEntry desired = {};
        if (buildWormholeEgressKey(wormhole->containerID, wormhole->port, wormhole->proto, desired.key, !wormhole->portal->address.is6) == false || switchboardBuildWormholeEgressBinding(wormhole->portal->address,
                                                                                                                                                          wormhole->portal->port,
                                                                                                                                                          wormhole->proto,
                                                                                                                                                          wormhole->ownerGeneration,
                                                                                                                                                          desired.binding) == false)
        {
          continue;
        }

        desiredBindings.push_back(desired);

        SwitchboardWormholeEgress4BindingEntry desired4 = {};
        if (buildWormholeEgress4Key(wormhole->portal->address,
                                    wormhole->port,
                                    wormhole->proto,
                                    desired4.key) &&
            switchboardBuildWormholeEgressBinding(wormhole->portal->address,
                                                  wormhole->portal->port,
                                                  wormhole->proto,
                                                  wormhole->ownerGeneration,
                                                  desired4.binding))
        {
          desiredBindings4.push_back(desired4);
        }
      }
    }
  }

  bool validateWormholeTargetBinding(const SwitchboardPortal *portal,
                                      const switchboard_runtime::Wormhole *wormhole,
                                      const Wormhole& requestedWormhole) const
  {
    if (!bpf_router || !host_egress || !portal || !wormhole) return false;
    switchboard_wormhole_target_key targetKey = {};
    switchboard_wormhole_egress_key egressKey = {};
    switchboard_wormhole_egress_binding binding = {};
    return buildWormholeTargetKey(portal, wormhole->containerID, targetKey) &&
           buildWormholeEgressKey(wormhole->containerID, wormhole->port, requestedWormhole.layer4, egressKey, !wormholeSwitchboardAddress(requestedWormhole).is6) &&
           switchboardBuildWormholeEgressBinding(wormholeSwitchboardAddress(requestedWormhole),
                                                requestedWormhole.externalPort,
                                                requestedWormhole.layer4,
                                                wormhole->ownerGeneration, binding);
  }

  void syncBoundaryMaps(void)
  {
    if (bpf_router == nullptr || !retainedWorkerWormholeOwners.empty())
    {
      return;
    }

    appendAttachLogf("Switchboard syncBoundaryMaps ifidx=%u dpfx=%u mpfx=%u.%u.%u",
                     eth.ifidx,
                     unsigned(subnet.dpfx),
                     unsigned(subnet.mpfx[0]),
                     unsigned(subnet.mpfx[1]),
                     unsigned(subnet.mpfx[2]));

    uint32_t zeroidx = 0;

    bpf_router->openMap("lc_subnet"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing lc_subnet\n");
        appendAttachLogf("Switchboard missing lc_subnet ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, &subnet, BPF_ANY) != 0)
      {
        basics_log("Switchboard lc_subnet update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard lc_subnet update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        struct local_container_subnet6 observed = {};
        if (bpf_map_lookup_elem(map_fd, &zeroidx, &observed) != 0)
        {
          basics_log("Switchboard lc_subnet lookup failed ifidx=%u errno=%d\n", eth.ifidx, errno);
        }
        appendAttachLogf("Switchboard lc_subnet updated ifidx=%u map_id=%u wrote=%u.%u.%u.%u read=%u.%u.%u.%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd),
                         unsigned(subnet.dpfx),
                         unsigned(subnet.mpfx[0]),
                         unsigned(subnet.mpfx[1]),
                         unsigned(subnet.mpfx[2]),
                         unsigned(observed.dpfx),
                         unsigned(observed.mpfx[0]),
                         unsigned(observed.mpfx[1]),
                         unsigned(observed.mpfx[2]));
      }
    });

    bpf_router->openMap("mac_map"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing mac_map\n");
        appendAttachLogf("Switchboard missing mac_map ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, eth.mac, BPF_ANY) != 0)
      {
        basics_log("Switchboard mac_map update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard mac_map update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        appendAttachLogf("Switchboard mac_map updated ifidx=%u map_id=%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd));
      }
    });

    bpf_router->openMap("gw_mac_map"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing gw_mac_map\n");
        appendAttachLogf("Switchboard missing gw_mac_map ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, eth.gateway_mac, BPF_ANY) != 0)
      {
        basics_log("Switchboard gw_mac_map update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard gw_mac_map update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        appendAttachLogf("Switchboard gw_mac_map updated ifidx=%u map_id=%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd));
      }
    });

    syncOwnedRoutablePrefixMaps();
    syncAllPortalQuicCidDecryptStates();
  }

  static void applyPortalQuicCidStateFromWormhole(SwitchboardPortal *portal, const Wormhole& wormhole)
  {
    if (portal == nullptr || wormholeUsesQuicCidEncryption(wormhole) == false || wormhole.hasQuicCidKeyState == false)
    {
      return;
    }

    portal->hasQuicCidKeyState = true;
    portal->quicCidKeyMaterialByIndex[0] = wormhole.quicCidKeyState.keyMaterialByIndex[0];
    portal->quicCidKeyMaterialByIndex[1] = wormhole.quicCidKeyState.keyMaterialByIndex[1];
  }

  static bool ownedRoutablePrefix4KeyLess(const switchboard_owned_routable_prefix4_key& lhs, const switchboard_owned_routable_prefix4_key& rhs)
  {
    if (lhs.prefixlen != rhs.prefixlen)
    {
      return lhs.prefixlen < rhs.prefixlen;
    }

    return lhs.addr < rhs.addr;
  }

  static bool ownedRoutablePrefix6KeyLess(const switchboard_owned_routable_prefix6_key& lhs, const switchboard_owned_routable_prefix6_key& rhs)
  {
    if (lhs.prefixlen != rhs.prefixlen)
    {
      return lhs.prefixlen < rhs.prefixlen;
    }

    return std::memcmp(lhs.addr, rhs.addr, sizeof(lhs.addr)) < 0;
  }

  template <typename Key, typename Less>
  void syncOwnedRoutablePrefixMap(StringType auto&& mapName, Vector<Key>& installedKeys, const Vector<Key>& desiredKeys, Less&& less)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    bool reconciled = false;
    bpf_router->openMap(mapName, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing map %s\n", mapName.c_str());
        appendAttachLogf("Switchboard missing map ifidx=%u map=%s",
                         eth.ifidx,
                         mapName.c_str());
        return;
      }

      appendAttachLogf("Switchboard syncOwnedRoutablePrefixMap ifidx=%u map=%s map_id=%u desired=%u installed=%u",
                       eth.ifidx,
                       mapName.c_str(),
                       kernelMapIDForFD(map_fd),
                       unsigned(desiredKeys.size()),
                       unsigned(installedKeys.size()));

      reconciled = switchboardReconcileOwnedRoutablePrefixKeys(
          installedKeys,
          desiredKeys,
          less,
          [&](const Key& key) -> bool {
            IPPrefix prefix = {};
            prefix.cidr = key.prefixlen;
            prefix.network.is6 = sizeof(key.addr) == 16;
            std::memcpy(prefix.network.v6, &key.addr, sizeof(key.addr));
            const __u8 policy = switchboardOwnedRoutablePrefixPolicy(prefix, routableSubnets, hostedIngressPrefixes, dedicatedHostedAddresses);
            if (bpf_map_update_elem(map_fd, &key, &policy, BPF_ANY) == 0)
            {
              return true;
            }

            basics_log("Switchboard owned-routable update failed map=%s ifidx=%u errno=%d\n",
                       mapName.c_str(),
                       eth.ifidx,
                       errno);
            appendAttachLogf("Switchboard owned-routable update failed ifidx=%u map=%s errno=%d",
                             eth.ifidx,
                             mapName.c_str(),
                             errno);
            return false;
          },
          [&](const Key& key) -> bool {
            if (bpf_map_delete_elem(map_fd, &key) == 0 || errno == ENOENT)
            {
              return true;
            }

            basics_log("Switchboard owned-routable delete failed map=%s ifidx=%u errno=%d\n",
                       mapName.c_str(),
                       eth.ifidx,
                       errno);
            appendAttachLogf("Switchboard owned-routable delete failed ifidx=%u map=%s errno=%d",
                             eth.ifidx,
                             mapName.c_str(),
                             errno);
            return false;
          },
          /*refreshExisting=*/true);
    });

    if (reconciled)
    {
      installedKeys = desiredKeys;
    }
  }

  void syncOwnedRoutablePrefixMaps(void)
  {
    if (!retainedWorkerWormholeOwners.empty()) return;
    Vector<IPPrefix> desiredPrefixes = {};
    desiredPrefixes.reserve(routableSubnets.size() + hostedIngressPrefixes.size());
    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      desiredPrefixes.push_back(distributableExternalSubnetSwitchboardSubnet(subnet));
    }
    for (const IPPrefix& prefix : hostedIngressPrefixes)
    {
      desiredPrefixes.push_back(prefix);
    }

    Vector<switchboard_owned_routable_prefix4_key> desiredPrefixes4;
    Vector<switchboard_owned_routable_prefix6_key> desiredPrefixes6;
    switchboardBuildOwnedRoutablePrefixKeys(desiredPrefixes, desiredPrefixes4, desiredPrefixes6);

    syncOwnedRoutablePrefixMap("owned_pfx4"_ctv,
                               installedOwnedRoutablePrefixes4,
                               desiredPrefixes4,
                               ownedRoutablePrefix4KeyLess);

    syncOwnedRoutablePrefixMap("owned_pfx6"_ctv,
                               installedOwnedRoutablePrefixes6,
                               desiredPrefixes6,
                               ownedRoutablePrefix6KeyLess);
  }

  template <typename Equals>
  static bool whiteholeBindingKeyPresent(const Vector<portal_definition>& keys, const portal_definition& needle, Equals&& equals)
  {
    for (const portal_definition& candidate : keys)
    {
      if (equals(candidate, needle))
      {
        return true;
      }
    }

    return false;
  }

  void syncWhiteholeBindingsMap(void)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredEntries = {};
    Vector<portal_definition> desiredKeys = {};

    for (const auto& [containerID, bindings] : whiteholesByContainer)
    {
      (void)containerID;
      for (switchboard_runtime::Whitehole *binding : bindings)
      {
        if (binding == nullptr)
        {
          continue;
        }

        portal_definition key = {};
        switchboard_whitehole_binding value = {};
        Whitehole whitehole = {};
        whitehole.address = binding->address;
        whitehole.sourcePort = binding->port;
        whitehole.transport = (binding->proto == IPPROTO_UDP) ? ExternalAddressTransport::quic : ExternalAddressTransport::tcp;
        whitehole.bindingNonce = binding->nonce;
        if (switchboardBuildWhiteholeBinding(whitehole, binding->containerID, subnet, key, value) == false)
        {
          continue;
        }

        desiredEntries.emplace_back(key, value);
        desiredKeys.push_back(key);
      }
    }

    bpf_router->openMap("whiteholes"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing whiteholes map\n");
        return;
      }

      for (const portal_definition& existing : installedWhiteholeBindingKeys)
      {
        if (whiteholeBindingKeyPresent(desiredKeys, existing, switchboardPortalDefinitionEquals) == false)
        {
          if (bpf_map_delete_elem(map_fd, &existing) != 0)
          {
            basics_log("Switchboard whiteholes delete failed ifidx=%u errno=%d\n", eth.ifidx, errno);
          }
        }
      }

      for (const auto& entry : desiredEntries)
      {
        if (bpf_map_update_elem(map_fd, &entry.first, &entry.second, BPF_ANY) != 0)
        {
          basics_log("Switchboard whiteholes update failed ifidx=%u errno=%d\n", eth.ifidx, errno);
        }
      }
    });

    installedWhiteholeBindingKeys = desiredKeys;
  }

  struct RetainedPrimaryBalancerMap { bpf_map_info info = {}; int fd = -1; };

  static void closeRetainedPrimaryBalancerMaps(Vector<RetainedPrimaryBalancerMap>& maps)
  {
    for (auto& map : maps) if (map.fd >= 0) ::close(map.fd);
    maps.clear();
  }

  static bool readRetainedPrimaryBalancerMaps(int programFD, Vector<RetainedPrimaryBalancerMap>& maps,
                                               String *failureReport)
  {
    bpf_prog_info program = {}; __u32 bytes = sizeof(program);
    if (programFD < 0 || bpf_prog_get_info_by_fd(programFD, &program, &bytes) != 0 ||
        program.type != BPF_PROG_TYPE_XDP || program.nr_map_ids == 0 ||
        std::strncmp(reinterpret_cast<const char *>(program.name), "bal_ingress", BPF_OBJ_NAME_LEN) != 0)
    {
      if (failureReport) failureReport->assign("attached primary balancer has no readable XDP map inventory"_ctv);
      return false;
    }
    Vector<__u32> ids = {};
    if (!readProgramMapIDs(programFD, ids) || ids.empty())
    {
      if (failureReport) failureReport->snprintf<"attached primary balancer map list read failed, errno {itoa}"_ctv>(uint32_t(errno));
      return false;
    }
    for (__u32 id : ids)
    {
      RetainedPrimaryBalancerMap map = {};
      map.fd = bpf_map_get_fd_by_id(id);
      // The kernel checks the input tail of this in/out ABI. Request every
      // field used for compatibility without sending unused hash fields or
      // userspace struct padding.
      __u32 mapBytes = offsetof(bpf_map_info, map_extra) + sizeof(map.info.map_extra);
      const char *failure = nullptr;
      if (map.fd < 0) failure = "cannot open kernel map";
      else if (bpf_obj_get_info_by_fd(map.fd, &map.info, &mapBytes) != 0) failure = "cannot read kernel map metadata";
      else if (map.info.id != id || !map.info.name[0]) failure = "kernel map identity is missing";
      if (failure)
      {
        if (failureReport) failureReport->snprintf<"primary balancer map {itoa}: {}, errno {itoa}"_ctv>(
            id, String(failure), uint32_t(errno));
        if (map.fd >= 0) ::close(map.fd);
        closeRetainedPrimaryBalancerMaps(maps);
        return false;
      }
      maps.push_back(map);
    }
    std::sort(maps.begin(), maps.end(), [](const auto& a, const auto& b) {
      return std::strncmp(reinterpret_cast<const char *>(a.info.name), reinterpret_cast<const char *>(b.info.name), BPF_OBJ_NAME_LEN) < 0;
    });
    for (size_t i = 1; i < maps.size(); ++i)
      if (std::strncmp(reinterpret_cast<const char *>(maps[i - 1].info.name), reinterpret_cast<const char *>(maps[i].info.name), BPF_OBJ_NAME_LEN) == 0)
      {
        if (failureReport) failureReport->assign("attached primary balancer has two maps with the same name"_ctv);
        closeRetainedPrimaryBalancerMaps(maps);
        return false;
      }
    return true;
  }

  // BTF IDs describe types only within one BTF object. Shared reply maps
  // retain the host TCX object's IDs when the balancer opens the same map.
  static bool retainedPrimaryBalancerBTFTypeMatches(const btf *left, uint32_t leftID,
                                                     const btf *right, uint32_t rightID,
                                                     unsigned depth = 0)
  {
    if (left == nullptr || right == nullptr || leftID == 0 || rightID == 0 || depth == 16) return false;
    const int resolvedLeft = btf__resolve_type(left, leftID);
    const int resolvedRight = btf__resolve_type(right, rightID);
    if (resolvedLeft <= 0 || resolvedRight <= 0) return false;
    const btf_type *a = btf__type_by_id(left, resolvedLeft);
    const btf_type *b = btf__type_by_id(right, resolvedRight);
    if (a == nullptr || b == nullptr || btf_kind(a) != btf_kind(b)) return false;
    if (btf_is_int(a))
    {
      return a->size == b->size && btf_int_bits(a) == btf_int_bits(b) &&
          btf_int_offset(a) == btf_int_offset(b) && btf_int_encoding(a) == btf_int_encoding(b);
    }
    if (btf_is_array(a))
    {
      const auto *arrayA = btf_array(a);
      const auto *arrayB = btf_array(b);
      return arrayA->nelems == arrayB->nelems &&
          retainedPrimaryBalancerBTFTypeMatches(left, arrayA->index_type, right, arrayB->index_type, depth + 1) &&
          retainedPrimaryBalancerBTFTypeMatches(left, arrayA->type, right, arrayB->type, depth + 1);
    }
    if (!(btf_is_struct(a) || btf_is_union(a)) || a->size != b->size || btf_vlen(a) != btf_vlen(b)) return false;
    for (uint16_t index = 0; index < btf_vlen(a); ++index)
    {
      const auto& memberA = btf_members(a)[index];
      const auto& memberB = btf_members(b)[index];
      const char *nameA = btf__name_by_offset(left, memberA.name_off);
      const char *nameB = btf__name_by_offset(right, memberB.name_off);
      if (nameA == nullptr || nameB == nullptr || std::strcmp(nameA, nameB) != 0 ||
          btf_member_bit_offset(a, index) != btf_member_bit_offset(b, index) ||
          btf_member_bitfield_size(a, index) != btf_member_bitfield_size(b, index) ||
          !retainedPrimaryBalancerBTFTypeMatches(left, memberA.type, right, memberB.type, depth + 1)) return false;
    }
    return true;
  }

  static bool retainedPrimaryBalancerMapMatches(const RetainedPrimaryBalancerMap& retained,
                                                  const bpf_map *candidate, const btf *candidateBTF,
                                                  uint32_t pinnedReplyMapID)
  {
    const auto& info = retained.info;
    if (candidate == nullptr || info.type == BPF_MAP_TYPE_STRUCT_OPS || info.btf_vmlinux_value_type_id != 0 ||
        info.type != bpf_map__type(candidate) || info.key_size != bpf_map__key_size(candidate) ||
        info.value_size != bpf_map__value_size(candidate) || info.max_entries != bpf_map__max_entries(candidate) ||
        info.map_flags != bpf_map__map_flags(candidate) || info.map_extra != bpf_map__map_extra(candidate)) return false;
    if (std::strcmp(bpf_map__name(candidate), "white_replies") == 0 && pinnedReplyMapID != 0)
    {
      if (info.id != pinnedReplyMapID || info.btf_id == 0) return false;
      btf *retainedBTF = btf__load_from_kernel_by_id(info.btf_id);
      if (libbpf_get_error(retainedBTF) || retainedBTF == nullptr) return false;
      const bool compatible =
          retainedPrimaryBalancerBTFTypeMatches(retainedBTF, info.btf_key_type_id, candidateBTF, bpf_map__btf_key_type_id(candidate)) &&
          retainedPrimaryBalancerBTFTypeMatches(retainedBTF, info.btf_value_type_id, candidateBTF, bpf_map__btf_value_type_id(candidate));
      btf__free(retainedBTF);
      return compatible;
    }
    return info.btf_key_type_id == bpf_map__btf_key_type_id(candidate) &&
           info.btf_value_type_id == bpf_map__btf_value_type_id(candidate);
  }

  static bool retainedPrimaryBalancerImmutableMapMatches(const RetainedPrimaryBalancerMap& retained, const bpf_map *candidate)
  {
    if ((retained.info.map_flags & BPF_F_RDONLY_PROG) == 0) return true;
    size_t size = 0; const void *initial = bpf_map__initial_value(candidate, &size); const __u32 key = 0;
    if (!initial || retained.info.type != BPF_MAP_TYPE_ARRAY || retained.info.max_entries != 1 || size != retained.info.value_size) return false;
    std::vector<uint8_t> observed(size);
    return bpf_map_lookup_elem(retained.fd, &key, observed.data()) == 0 && std::memcmp(initial, observed.data(), size) == 0;
  }

  static std::unique_ptr<BPFProgram> loadRetainedPrimaryBalancerCandidate(int priorFD, uint32_t ifindex,
                                                                          StringType auto&& objectPath,
                                                                          String *failureReport = nullptr)
  {
    const auto reject = [failureReport](const char *reason) {
      if (failureReport && failureReport->empty()) failureReport->assign(reason);
      return std::unique_ptr<BPFProgram>{};
    };
    Vector<RetainedPrimaryBalancerMap> maps = {};
    if (!readRetainedPrimaryBalancerMaps(priorFD, maps, failureReport))
      return reject("running primary balancer map IDs could not be opened");
    String replyPin = {};
    switchboardWhiteholeReplyFlowPinPath(replyPin, ifindex);
    const int replyFD = bpf_obj_get(replyPin.c_str());
    const int pinError = errno;
    const uint32_t pinnedReplyMapID = switchboardKernelMapID(replyFD);
    if (replyFD >= 0) ::close(replyFD);
    if ((replyFD < 0 && pinError != ENOENT) || (replyFD >= 0 && pinnedReplyMapID == 0))
    {
      closeRetainedPrimaryBalancerMaps(maps);
      return reject("primary balancer shared reply map pin could not be opened");
    }

    bool reusable = true;
    auto candidate = std::make_unique<BPFProgram>();
    const bool loaded = candidate->load(objectPath, "bal_ingress"_ctv, [&](bpf_object *object, Vector<int>& retainedFDs) {
      switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
      const btf *candidateBTF = bpf_object__btf(object);
      size_t count = 0; bpf_map *map = nullptr;
      bpf_object__for_each_map(map, object) {
        const auto found = std::lower_bound(maps.begin(), maps.end(), bpf_map__name(map), [](const auto& entry, const char *name) {
          return std::strncmp(reinterpret_cast<const char *>(entry.info.name), name, BPF_OBJ_NAME_LEN) < 0;
        });
        const bool named = found != maps.end() && std::strncmp(reinterpret_cast<const char *>(found->info.name), bpf_map__name(map), BPF_OBJ_NAME_LEN) == 0;
        if (!named) continue; // object-only maps are rejected by program-ID equality below if selected.
        const char *failure = nullptr;
        if (!retainedPrimaryBalancerMapMatches(*found, map, candidateBTF, pinnedReplyMapID))
          failure = "map shape, type, or pinned identity differs";
        else if (!retainedPrimaryBalancerImmutableMapMatches(*found, map))
          failure = "read-only map contents differ";
        else if (bpf_map__reuse_fd(map, found->fd) != 0)
          failure = "libbpf refused the retained map";
        if (failure)
        {
          if (failureReport)
            failureReport->snprintf<"primary balancer map {}: {}"_ctv>(
                String(bpf_map__name(map)), String(failure));
          reusable = false;
          return;
        }
        retainedFDs.push_back(found->fd); const_cast<RetainedPrimaryBalancerMap&>(*found).fd = -1; ++count;
      }
      if (count != maps.size()) reusable = false;
    });
    closeRetainedPrimaryBalancerMaps(maps);
    const uint32_t targetID = loaded && reusable ? kernelProgramID(candidate.get()) : 0;
    if (!reusable) return reject("primary balancer candidate does not name every retained map");
    if (!targetID) return reject("primary balancer candidate program could not be loaded");
    if (!programMapIDsEqual(priorFD, candidate->prog_fd))
      return reject("primary balancer candidate program map IDs differ from the attached program");
    return candidate;
  }

  bool handoffRetainedPrimaryBalancer(uint32_t flags, uint32_t priorID, StringType auto&& objectPath)
  {
    const int priorFD = bpf_prog_get_fd_by_id(priorID);
    if (priorFD < 0) return false;
    auto candidate = loadRetainedPrimaryBalancerCandidate(priorFD, eth.ifidx, objectPath);
    uint32_t predecessorID = 0, targetID = 0;
    uint64_t predecessorTag = 0, targetTag = 0;
    if (!candidate || !primaryBalancerProgramIdentity(priorFD, predecessorID, predecessorTag) ||
        predecessorID != priorID || !primaryBalancerProgramIdentity(candidate->prog_fd, targetID, targetTag) ||
        targetTag != predecessorTag)
    {
      ::close(priorFD);
      return false;
    }
    bpf_xdp_attach_opts replace = {}; replace.sz = sizeof(replace); replace.old_prog_fd = priorFD;
    const uint32_t mode = flags & XDP_FLAGS_MODES;
    __u32 observed = 0;
    const bool replaced = bpf_xdp_attach(eth.ifidx, candidate->prog_fd, mode, &replace) == 0;
    if (replaced &&
        bpf_xdp_query_id(eth.ifidx, mode, &observed) == 0 && observed == targetID)
    {
      ::close(priorFD); retainedPrimaryBalancerProgram = std::move(candidate); retainedPrimaryBalancerXDPFlags = mode;
      bpf_router = retainedPrimaryBalancerProgram.get(); return true;
    }
    // The predecessor FD remains open: rollback is itself an expected-successor CAS.
    if (replaced) { bpf_xdp_attach_opts rollback = {}; rollback.sz = sizeof(rollback); rollback.old_prog_fd = candidate->prog_fd;
      (void)bpf_xdp_attach(eth.ifidx, priorFD, mode, &rollback); }
    ::close(priorFD); return false;
  }

  uint32_t attachedPrimaryBalancerID(uint32_t flags) const
  { __u32 id = 0; return bpf_xdp_query_id(eth.ifidx, flags & XDP_FLAGS_MODES, &id) == 0 ? id : 0; }

  bool ensureBoundaryRouterConfigured(void)
  {
    if (subnet.dpfx == 0)
    {
      appendAttachLog("Switchboard missing local subnet");
      return false;
    }

    if (eth.ifidx == 0)
    {
      String boundaryDevice;
      if (resolveBoundaryDevice(boundaryDevice) == false)
      {
        basics_log("Switchboard unable to resolve boundary netdev\n");
        appendAttachLog("Switchboard resolveBoundaryDevice failed");
        return false;
      }

      eth.setDevice(boundaryDevice);
    }

    if (eth.ifidx == 0)
    {
      appendAttachLog("Switchboard eth.ifidx=0");
      return false;
    }

    // Recovery can own the pins even if the two attachments could not
    // both be reconciled. Only that operation may finish the exchange.
    if (!bpf_router && retainedPrimaryBalancerHandoffOperationID != 0) return false;

    if (!retainedWorkerWormholeOwners.empty())
    {
      // Open the already-attached program for exact map readback. Normal
      // boundary setup may replace the program or publish empty state.
      if (!bpf_router)
        bpf_router = eth.loadPreattachedProgram(BPF_XDP, resolveBalancerObjectPath());
      return bpf_router != nullptr;
    }

    if (bpf_router == nullptr)
    {
      String balancerObjectPath = resolveBalancerObjectPath();
      bool preattachedMode = usePreattachedXDPProgram();

      // Capture before attachBalancer replaces the primary XDP program. A
      // retained secondary ingress may still reference that exact program
      // after an ordinary exec; an older orphan must pass the strict family
      // proof in configureAdditionalIngress before the same CAS replacement.
      captureRetainedAdditionalIngressWitness();

      auto attachBalancer = [&](uint32_t flags) -> BPFProgram * {
        auto attachedProgramID = [&](void) -> __u32 {
          __u32 prog_id = 0;
          const uint32_t queryFlags = (flags & XDP_FLAGS_MODES);
          int queryResult = bpf_xdp_query_id(eth.ifidx, queryFlags, &prog_id);
          if (queryResult != 0)
          {
            basics_log("Switchboard bpf_xdp_query_id failed ifidx=%u flags=0x%x result=%d errno=%d\n",
                       eth.ifidx,
                       queryFlags,
                       queryResult,
                       errno);
            return 0;
          }
          if (prog_id == 0)
          {
            return 0;
          }

          return prog_id;
        };

        BPFProgram *program = eth.attachXDP(balancerObjectPath, "bal_ingress"_ctv, flags,
                                            [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                              switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
                                              int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(container_id), RING_SIZE, nullptr);
                                              if (inner_map_fd < 0)
                                              {
                                                basics_log("Switchboard cid_rings inner map create failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                return;
                                              }

                                              struct bpf_map *ringsMap = bpf_object__find_map_by_name(obj, "cid_rings");
                                              if (ringsMap == nullptr)
                                              {
                                                basics_log("Switchboard missing cid_rings map while seeding balancer ifidx=%u\n", eth.ifidx);
                                                ::close(inner_map_fd);
                                                return;
                                              }
                                              if (bpf_map__set_inner_map_fd(ringsMap, inner_map_fd) != 0)
                                              {
                                                basics_log("Switchboard cid_rings inner fd setup failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                ::close(inner_map_fd);
                                                return;
                                              }

                                              inner_map_fds.push_back(inner_map_fd);

                                              String pinPath = {};
                                              switchboardWhiteholeReplyFlowPinPath(pinPath, eth.ifidx);
                                              int pinnedWhiteholeReplyFD = bpf_obj_get(pinPath.c_str());
                                              if (pinnedWhiteholeReplyFD >= 0)
                                              {
                                                if (struct bpf_map *replyMap = bpf_object__find_map_by_name(obj, "white_replies"))
                                                {
                                                  if (bpf_map__reuse_fd(replyMap, pinnedWhiteholeReplyFD) != 0)
                                                  {
                                                    basics_log("Switchboard white_replies reuse fd failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                    ::close(pinnedWhiteholeReplyFD);
                                                    return;
                                                  }
                                                }
                                                else
                                                {
                                                  basics_log("Switchboard missing white_replies map while seeding balancer ifidx=%u\n", eth.ifidx);
                                                  ::close(pinnedWhiteholeReplyFD);
                                                  return;
                                                }

                                                inner_map_fds.push_back(pinnedWhiteholeReplyFD);
                                              }
                                              else
                                              {
                                                basics_log("Switchboard white_replies pinned map unavailable ifidx=%u path=%s errno=%d\n",
                                                           eth.ifidx,
                                                           pinPath.c_str(),
                                                           errno);
                                              }
                                            });

        if (program == nullptr)
        {
          return attachedProgramID() ? eth.loadPreattachedProgram(BPF_XDP, balancerObjectPath) : nullptr;
        }

        // Some kernels report generic XDP only when queried with
        // XDP_FLAGS_SKB_MODE. Validate against the attach mode; otherwise a
        // successful generic attach can be mistaken for failure and leave
        // the live balancer without Switchboard-managed routing maps.
        if (attachedProgramID() == 0)
        {
          eth.detachXDP();
          return nullptr;
        }

        return program;
      };

      if (preattachedMode)
      {
        appendCurrentXDPState(eth, balancerObjectPath, "before-preattached-load");
        bpf_router = eth.loadPreattachedProgram(BPF_XDP, balancerObjectPath);
        if (bpf_router == nullptr)
        {
          basics_log("Switchboard failed to load preattached balancer XDP program ifidx=%u path=%s errno=%d\n",
                     eth.ifidx,
                     balancerObjectPath.c_str(),
                     errno);
          appendCurrentXDPState(eth, balancerObjectPath, "after-preattached-load-failure");
          appendAttachLog("Switchboard failed to load preattached balancer XDP program");
          return false;
        }
      }
      else if (bpf_router == nullptr)
      {
        ensureBPFMemlockLimit();

        appendCurrentXDPState(eth, balancerObjectPath, "before-managed-attach");
        const uint32_t retainedDriverID = attachedPrimaryBalancerID(XDP_FLAGS_DRV_MODE);
        const uint32_t retainedGenericID = retainedDriverID ? 0 : attachedPrimaryBalancerID(XDP_FLAGS_SKB_MODE);
        if (retainedDriverID || retainedGenericID)
        {
          const uint32_t mode = retainedDriverID ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
          const uint32_t predecessor = retainedDriverID ? retainedDriverID : retainedGenericID;
          if (!handoffRetainedPrimaryBalancer(mode, predecessor, balancerObjectPath))
          {
            appendCurrentXDPState(eth, balancerObjectPath, "after-managed-handoff-failure");
            return false;
          }
        }
        else
        {
          bpf_router = attachBalancer(XDP_FLAGS_DRV_MODE);
          if (bpf_router == nullptr)
          {
            appendCurrentXDPState(eth, balancerObjectPath, "after-managed-attach-drv-failure");
            bpf_router = attachBalancer(XDP_FLAGS_SKB_MODE);
          }
          if (bpf_router == nullptr)
          {
            appendCurrentXDPState(eth, balancerObjectPath, "after-managed-attach-skb-failure");
            appendAttachLog("Switchboard failed to attach balancer XDP program");
            return false;
          }
        }
      }

      installedOwnedRoutablePrefixes4.clear();
      installedOwnedRoutablePrefixes6.clear();
    }

    syncBoundaryMaps();
    return true;
  }

  void maybeDetachBoundaryRouter(void)
  {
    if (bpf_router == nullptr || !retainedWorkerWormholeOwners.empty() ||
        retainedPrimaryBalancerHandoffOperationID != 0)
    {
      return;
    }

    // A configured secondary ingress is itself a boundary-router consumer.
    // Resetting portals must not leave it attached to an old program/map set
    // while a subsequent wormhole recreates only the primary router.
    if (additionalIngressEth != nullptr || !portals.empty())
    {
      return;
    }

    if (whiteholesByContainer.isEmpty() == false)
    {
      return;
    }

    if (!announcingPrefixes.empty())
    {
      return;
    }

    eth.detachXDP();
    bpf_router = nullptr;
    installedOwnedRoutablePrefixes4.clear();
    installedOwnedRoutablePrefixes6.clear();
    installedWhiteholeBindingKeys.clear();
  }

  bool generateRingForPortalOnProgram(BPFProgram *program, SwitchboardPortal *portal)
  {
    if (portal == nullptr || program == nullptr || resettingRings || ringPreparationQuiescing) return false;
    std::vector<MaglevHashV2::Endpoint> endpoints;
    std::vector<uint64_t> stateFingerprints;
    endpoints.reserve(portal->wormholes.size());
    stateFingerprints.reserve(portal->wormholes.size());
    for (const auto *wormhole : portal->wormholes)
    {
      // hash() is the machine-independent Maglev identity. Owner and routing
      // changes that keep that identity are tracked by the fingerprint.
      // Draining backends keep serving established flows but leave the ring
      // so new TCP SYNs no longer select them. A local container that has not
      // proven healthy stays out the same way.
      if (!wormholeAdmitsNewFlows(wormhole)) continue;
      endpoints.push_back({wormhole->containerID, wormhole->weight ? wormhole->weight : 1, wormhole->hash()});
      stateFingerprints.push_back(wormhole->ringStateFingerprint());
    }
    auto& state = portalRings[portal];
    if (state.generation == 0 || state.datacenterPrefix != subnet.dpfx ||
        !sameRingEndpoints(state.endpoints, endpoints) || state.stateFingerprints != stateFingerprints || state.failed)
    {
      state.generation = nextRingGeneration++;
      state.datacenterPrefix = subnet.dpfx;
      state.endpoints = std::move(endpoints);
      state.stateFingerprints = std::move(stateFingerprints);
      state.failed = false;
    }
    if (state.prepared && state.prepared->generation == state.generation)
    {
      requestRuntimeRoutingReconciliation();
      return true;
    }
    preparePendingRings();
    // This is admission only. Neuron waits for whenRingsReady before sending
    // an applied receipt; no incomplete inner map is ever published.
    return !state.failed;
  }

  bool generateRingForPortal(SwitchboardPortal *portal)
  {
    return generateRingForPortalOnProgram(bpf_router, portal);
  }

  void syncPeerProgramRuntimeRouting(BPFProgram *program)
  {
    if (program) requestRuntimeRoutingReconciliation();
  }

  // Every active entry point converges before whenRingsReady emits a receipt.
  void syncHostIngressPortalRouting(void)
  {
    if (host_ingress) requestRuntimeRoutingReconciliation();
  }

  void syncAllPeerProgramRuntimeRouting(void)
  { requestRuntimeRoutingReconciliation(); }

  void syncAllContainerProgramRuntimeState(void)
  { requestRuntimeRoutingReconciliation(); }

  void closeWormhole(switchboard_runtime::Wormhole *wormhole)
  {
    if (wormhole == nullptr)
    {
      return;
    }

    SwitchboardPortal *portal = wormhole->portal;
    wormholesByContainer.eraseEntry(wormhole->containerID, wormhole);
    portal->wormholes.erase(wormhole);

    if (portal->wormholes.empty())
    {
      portals.erase(portal);
      portalRings.erase(portal);
      delete portal;
      requestQuicCidReconciliation();
      if (assignDeterministicPortalSlots())
      {
        syncPeerProgramRuntimeRouting(bpf_router);
        syncAllPeerProgramRuntimeRouting();
      }
    }
    else
    {
      generateRingForPortal(portal);
    }

    syncAllContainerProgramRuntimeState();
    syncHostIngressPortalRouting();
    delete wormhole;
  }

  void replaceTrackedRoutableSubnets(const Vector<DistributableExternalSubnet>& desiredSubnets)
  {
    routableSubnets.clear();

    for (const DistributableExternalSubnet& subnet : desiredSubnets)
    {
      routableSubnets.push_back(subnet);
    }

    rebuildAnnouncingPrefixes();
  }

  void rebuildAnnouncingPrefixes(void)
  {
    announcingPrefixes.clear();

    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      announcingPrefixes.push_back(distributableExternalSubnetSwitchboardSubnet(subnet));
    }

    for (const IPPrefix& prefix : hostedIngressPrefixes)
    {
      announcingPrefixes.push_back(prefix);
    }
  }

public:

  // Neuron fsyncs the receipt before the first CAS. The pins hold the exact
  // predecessor and successor alive even if Neuron exits between attachments.
  static String primaryBalancerHandoffPin(uint128_t operationID, const char *leaf)
  {
    String root;
    root.assign("/sys/fs/bpf/prodigy-primary-balancer-"_ctv);
    String operation;
    operation.assignItoh(operationID);
    root.append(operation);
    root.append(leaf);
    return root;
  }

  struct PrimaryBalancerProgramFD {
    int fd;
    ~PrimaryBalancerProgramFD() { if (fd >= 0) (void)::close(fd); }
  };

  static bool primaryBalancerProgramIdentity(int fd, uint32_t& id, uint64_t& tag)
  {
    bpf_prog_info info = {};
    __u32 bytes = sizeof(info);
    if (fd < 0 || bpf_prog_get_info_by_fd(fd, &info, &bytes) != 0 || info.id == 0 ||
        info.type != BPF_PROG_TYPE_XDP ||
        std::strncmp(reinterpret_cast<const char *>(info.name), "bal_ingress", BPF_OBJ_NAME_LEN) != 0) return false;
    static_assert(sizeof(tag) == sizeof(info.tag));
    id = info.id;
    std::memcpy(&tag, info.tag, sizeof(tag));
    return true;
  }

  static bool primaryBalancerProgramMatches(int fd, uint32_t id, uint64_t tag)
  {
    uint32_t observedID = 0;
    uint64_t observedTag = 0;
    return primaryBalancerProgramIdentity(fd, observedID, observedTag) && observedID == id && observedTag == tag;
  }

  bool preparePrimaryBalancerHandoff(uint128_t operationID, const String& operationBindingSHA256,
                                     String sourcePath, const String& sourceSHA256,
                                     String targetPath, const String& targetSHA256,
                                     PrimaryBalancerHandoffReceipt& receipt, String *failureReport = nullptr)
  {
    auto reject = [&](const char *reason) {
      if (failureReport && failureReport->empty()) failureReport->assign(reason);
      return false;
    };
    if (retainedPrimaryBalancerHandoffOperationID != 0)
      return reject("a primary balancer handoff still owns the pins");
    String sourceDigest, targetDigest;
    struct statfs bpffs = {};
    if (operationID == 0 || !prodigyIsSHA256HexDigest(operationBindingSHA256) ||
        !prodigyIsSHA256HexDigest(sourceSHA256) || !prodigyIsSHA256HexDigest(targetSHA256) ||
        sourceSHA256 == targetSHA256 || bpf_router == nullptr ||
        ::statfs("/sys/fs/bpf", &bpffs) != 0 || bpffs.f_type != BPF_FS_MAGIC ||
        !prodigyComputeFileSHA256Hex(sourcePath, sourceDigest, failureReport) || sourceDigest != sourceSHA256 ||
        !prodigyComputeFileSHA256Hex(targetPath, targetDigest, failureReport) || targetDigest != targetSHA256)
      return reject("primary balancer handoff artifact or kernel boundary differs");

    const uint32_t driver = attachedPrimaryBalancerID(XDP_FLAGS_DRV_MODE);
    const uint32_t generic = attachedPrimaryBalancerID(XDP_FLAGS_SKB_MODE);
    const uint32_t predecessor = driver ? driver : generic;
    const uint32_t mode = driver ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
    uint32_t predecessorID = 0;
    uint64_t predecessorTag = 0;
    if ((!driver && !generic) || (driver && generic) ||
        !primaryBalancerProgramIdentity(bpf_router->prog_fd, predecessorID, predecessorTag) || predecessorID != predecessor)
      return reject("the running primary balancer is not the expected owner");

    const auto source = loadRetainedPrimaryBalancerCandidate(bpf_router->prog_fd, eth.ifidx, sourcePath, failureReport);
    uint32_t sourceID = 0;
    uint64_t sourceTag = 0;
    if (!source || !primaryBalancerProgramIdentity(source->prog_fd, sourceID, sourceTag) || sourceTag != predecessorTag)
      return reject("the running primary balancer differs from the approved predecessor object");

    const auto target = loadRetainedPrimaryBalancerCandidate(bpf_router->prog_fd, eth.ifidx, targetPath, failureReport);
    uint32_t successorID = 0;
    uint64_t successorTag = 0;
    if (!target || !primaryBalancerProgramIdentity(target->prog_fd, successorID, successorTag))
      return reject("the approved successor does not reuse the primary balancer maps");

    receipt = {};
    receipt.operationID = operationID;
    receipt.operationBindingSHA256 = operationBindingSHA256;
    receipt.targetObjectSHA256 = targetSHA256;
    receipt.primaryIfindex = eth.ifidx;
    receipt.primaryXDPFlags = mode;
    receipt.predecessorPrimaryProgramID = predecessorID;
    receipt.successorPrimaryProgramID = successorID;
    receipt.predecessorTag = predecessorTag;
    receipt.successorTag = successorTag;
    if (additionalIngressEth)
    {
      __u32 secondary = 0;
      if (!additionalIngressXDPAttached || additionalIngressIfidx != additionalIngressEth->ifidx ||
          bpf_xdp_query_id(additionalIngressIfidx, XDP_FLAGS_SKB_MODE, &secondary) != 0 || secondary != predecessorID ||
          secondary != additionalIngressXDPProgramID)
        return reject("the running secondary balancer does not share the approved predecessor");
      receipt.secondaryOwned = true;
      receipt.secondaryIfindex = additionalIngressIfidx;
      receipt.predecessorSecondaryProgramID = predecessorID;
      receipt.successorSecondaryProgramID = successorID;
    }
    String root = primaryBalancerHandoffPin(operationID, "");
    String oldPin = primaryBalancerHandoffPin(operationID, "/predecessor");
    String newPin = primaryBalancerHandoffPin(operationID, "/successor");
    if (::mkdir(root.c_str(), 0700) != 0) return reject("primary balancer handoff pin directory already exists or is unavailable");
    if (bpf_obj_pin(bpf_router->prog_fd, oldPin.c_str()) != 0 || bpf_obj_pin(target->prog_fd, newPin.c_str()) != 0)
    {
      (void)::unlink(oldPin.c_str());
      (void)::unlink(newPin.c_str());
      (void)::rmdir(root.c_str());
      return reject("primary balancer handoff pins could not be created");
    }
    retainedPrimaryBalancerHandoffOperationID = operationID;
    return true;
  }

  static bool primaryBalancerAttachmentMatches(uint32_t ifindex, uint32_t mode, uint32_t expected)
  {
    __u32 observed = 0;
    return ifindex != 0 && expected != 0 && bpf_xdp_query_id(ifindex, mode, &observed) == 0 && observed == expected;
  }

  static bool transitionPrimaryBalancerAttachment(uint32_t ifindex, uint32_t mode,
                                                   uint32_t fromID, int fromFD, uint32_t toID, int toFD)
  {
    if (primaryBalancerAttachmentMatches(ifindex, mode, toID)) return true;
    if (!primaryBalancerAttachmentMatches(ifindex, mode, fromID)) return false;
    bpf_xdp_attach_opts replace = {};
    replace.sz = sizeof(replace);
    replace.old_prog_fd = fromFD;
    return bpf_xdp_attach(ifindex, toFD, mode, &replace) == 0 &&
        primaryBalancerAttachmentMatches(ifindex, mode, toID);
  }

  bool verifyPrimaryBalancerHandoff(const PrimaryBalancerHandoffReceipt& receipt, bool expectTarget,
                                   String *failureReport = nullptr) const
  {
    const auto expected = expectTarget ? receipt.successorPrimaryProgramID : receipt.predecessorPrimaryProgramID;
    const auto secondary = expectTarget ? receipt.successorSecondaryProgramID : receipt.predecessorSecondaryProgramID;
    const bool valid = receipt.operationID != 0 && receipt.primaryIfindex == eth.ifidx &&
        (!retainedPrimaryBalancerHandoffOperationID || retainedPrimaryBalancerHandoffOperationID == receipt.operationID) &&
        (receipt.primaryXDPFlags == XDP_FLAGS_DRV_MODE || receipt.primaryXDPFlags == XDP_FLAGS_SKB_MODE) &&
        primaryBalancerAttachmentMatches(eth.ifidx, receipt.primaryXDPFlags, expected) &&
        (!receipt.secondaryOwned || (secondary == expected &&
          primaryBalancerAttachmentMatches(receipt.secondaryIfindex, XDP_FLAGS_SKB_MODE, secondary)));
    if (!valid && failureReport) failureReport->assign("primary or secondary balancer readback differs from the handoff"_ctv);
    return valid;
  }

  bool reconcilePrimaryBalancerHandoff(PrimaryBalancerHandoffReceipt& receipt, bool useTarget,
                                      String installedObjectPath, String *failureReport = nullptr)
  {
    using Phase = PrimaryBalancerHandoffReceipt::Phase;
    auto reject = [&](const char *reason) {
      if (failureReport && failureReport->empty()) failureReport->assign(reason);
      return false;
    };
    if (retainedPrimaryBalancerHandoffOperationID != 0 &&
        retainedPrimaryBalancerHandoffOperationID != receipt.operationID)
      return reject("another primary balancer handoff owns the pins");
    if (receipt.operationID == 0 || receipt.primaryIfindex != eth.ifidx ||
        (receipt.primaryXDPFlags != XDP_FLAGS_DRV_MODE && receipt.primaryXDPFlags != XDP_FLAGS_SKB_MODE) ||
        (receipt.secondaryOwned && (receipt.secondaryIfindex == eth.ifidx ||
           receipt.predecessorPrimaryProgramID != receipt.predecessorSecondaryProgramID ||
           receipt.successorPrimaryProgramID != receipt.successorSecondaryProgramID)))
      return reject("primary balancer handoff attachment identities are invalid");

    String oldPin = primaryBalancerHandoffPin(receipt.operationID, "/predecessor");
    String newPin = primaryBalancerHandoffPin(receipt.operationID, "/successor");
    const PrimaryBalancerProgramFD oldProgram{bpf_obj_get(oldPin.c_str())};
    const PrimaryBalancerProgramFD newProgram{bpf_obj_get(newPin.c_str())};
    if (!primaryBalancerProgramMatches(oldProgram.fd, receipt.predecessorPrimaryProgramID, receipt.predecessorTag) ||
        !primaryBalancerProgramMatches(newProgram.fd, receipt.successorPrimaryProgramID, receipt.successorTag) ||
        !programMapIDsEqual(oldProgram.fd, newProgram.fd))
      return reject("primary balancer handoff pins or map identities are stale");

    // Claim the operation before changing either hook. A partial exchange
    // still needs both pins and must survive an intervening empty reset.
    retainedPrimaryBalancerHandoffOperationID = receipt.operationID;
    const uint32_t fromID = useTarget ? receipt.predecessorPrimaryProgramID : receipt.successorPrimaryProgramID;
    const uint32_t toID = useTarget ? receipt.successorPrimaryProgramID : receipt.predecessorPrimaryProgramID;
    const int fromFD = useTarget ? oldProgram.fd : newProgram.fd;
    const int toFD = useTarget ? newProgram.fd : oldProgram.fd;
    auto liveOwner = std::make_unique<BPFProgram>();
    if (!liveOwner->loadPreattached(BPF_XDP, eth.ifidx, toID, installedObjectPath))
      return reject("primary balancer handoff program owner could not be opened");

    const auto primary = [&] {
      return transitionPrimaryBalancerAttachment(eth.ifidx, receipt.primaryXDPFlags, fromID, fromFD, toID, toFD);
    };
    const auto secondary = [&] {
      return !receipt.secondaryOwned ||
          transitionPrimaryBalancerAttachment(receipt.secondaryIfindex, XDP_FLAGS_SKB_MODE, fromID, fromFD, toID, toFD);
    };
    // Try both expected-successor rollbacks even when one interface has a
    // foreign owner. That interface stays untouched, while the other can
    // still return safely to its predecessor.
    const bool secondaryRolledBack = useTarget || secondary();
    const bool primaryReady = primary();
    const bool secondaryReady = useTarget ? (primaryReady && secondary()) : secondaryRolledBack;
    if (!primaryReady || !secondaryReady || !verifyPrimaryBalancerHandoff(receipt, useTarget, failureReport))
      return reject("primary balancer handoff exchange or rollback was incomplete");

    retainedPrimaryBalancerProgram = std::move(liveOwner);
    retainedPrimaryBalancerXDPFlags = receipt.primaryXDPFlags;
    bpf_router = retainedPrimaryBalancerProgram.get();
    if (receipt.secondaryOwned && additionalIngressXDPAttached &&
        additionalIngressIfidx == receipt.secondaryIfindex) additionalIngressXDPProgramID = toID;
    receipt.phase = useTarget ? Phase::verified : Phase::rolledBack;
    return true;
  }

  bool releasePrimaryBalancerHandoff(const PrimaryBalancerHandoffReceipt& receipt, String *failureReport = nullptr)
  {
    using Phase = PrimaryBalancerHandoffReceipt::Phase;
    if ((receipt.phase != Phase::rolledBack && receipt.phase != Phase::committed) ||
        !verifyPrimaryBalancerHandoff(receipt, receipt.phase == Phase::committed, failureReport)) return false;
    String root = primaryBalancerHandoffPin(receipt.operationID, "");
    String oldPin = primaryBalancerHandoffPin(receipt.operationID, "/predecessor");
    String newPin = primaryBalancerHandoffPin(receipt.operationID, "/successor");
    if ((::unlink(oldPin.c_str()) != 0 && errno != ENOENT) ||
        (::unlink(newPin.c_str()) != 0 && errno != ENOENT) ||
        (::rmdir(root.c_str()) != 0 && errno != ENOENT))
    {
      if (failureReport) failureReport->assign("primary balancer handoff pins could not be retired"_ctv);
      return false;
    }
    if (retainedPrimaryBalancerHandoffOperationID == receipt.operationID)
      retainedPrimaryBalancerHandoffOperationID = 0;
    return true;
  }

  // The retirement marker's transitions apply only to an already-applied
  // endpoint revision. An absent or reused fragment never succeeds.
  bool retirementMatchesAppliedRevision(uint32_t containerID, const SwitchboardWormholeDesiredState& desired)
  {
    SwitchboardWormholeDesiredState prior = {};
    prior.wormholes = desired.wormholes;
    String bytes = {}, revision = {};
    auto applied = wormholeRevisionByContainer.find(containerID);
    return applied != wormholeRevisionByContainer.end() && wormholesByContainer.find(containerID) != wormholesByContainer.end() &&
           prodigyEncodeWormholeDesiredState(prior, bytes) &&
           prodigyComputeWormholeDesiredStateRevision(containerID, bytes, revision) &&
           applied->second.equals(revision);
  }

  // Drain: remove a retiring source's TCP and UDP endpoints from new-flow
  // rings. Target and egress ownership stay for its established flows; the
  // completion is the routing publication ACK.
  void drainRetiringWormholes(uint32_t containerID, const SwitchboardWormholeDesiredState& desired,
                              std::function<void(bool)> completion)
  {
    if (!retirementMatchesAppliedRevision(containerID, desired)) { completion(false); return; }
    auto existing = wormholesByContainer.find(containerID);
    Vector<SwitchboardPortal *> affected = {};
    for (auto *endpoint : existing->second)
    {
      if (!endpoint || (endpoint->proto != IPPROTO_TCP && endpoint->proto != IPPROTO_UDP)) continue;
      auto *portal = endpoint->portal;
      if (!portal || std::none_of(portal->wormholes.begin(), portal->wormholes.end(), [&](const auto *candidate) {
          return candidate && candidate->containerID != containerID && candidate->proto == endpoint->proto &&
              wormholeAdmitsNewFlows(candidate);
        }))
      {
        completion(false);
        return;
      }
      if (std::find(affected.begin(), affected.end(), portal) == affected.end()) affected.push_back(portal);
    }
    if (affected.empty()) { completion(false); return; }
    for (auto *endpoint : existing->second)
      if (endpoint && (endpoint->proto == IPPROTO_TCP || endpoint->proto == IPPROTO_UDP)) endpoint->draining = true;
    // A duplicate can arrive while preparation or publication is pending.
    // Reuse the same generation and wait for the same kernel convergence.
    for (auto *portal : affected)
      if (!generateRingForPortal(portal)) { completion(false); return; }
    whenRingsReady(containerID, std::move(completion));
  }

  // Restore: the successor was lost before the stop, so the source returns
  // to every new-flow ring. A retired target is never re-added: retirement
  // happens only at the stop, which a restore cannot follow.
  void restoreRetiringWormholes(uint32_t containerID, const SwitchboardWormholeDesiredState& desired,
                                std::function<void(bool)> completion)
  {
    if (!retirementMatchesAppliedRevision(containerID, desired)) { completion(false); return; }
    auto existing = wormholesByContainer.find(containerID);
    Vector<SwitchboardPortal *> affected = {};
    for (auto *endpoint : existing->second)
    {
      if (!endpoint || !endpoint->portal) continue;
      if (endpoint->retired) { completion(false); return; }
      endpoint->draining = false;
      if (std::find(affected.begin(), affected.end(), endpoint->portal) == affected.end()) affected.push_back(endpoint->portal);
    }
    for (auto *portal : affected)
      if (!generateRingForPortal(portal)) { completion(false); return; }
    whenRingsReady(containerID, std::move(completion));
  }

  // Phase 2, on the drained source's own machine, where its UDP flow rows
  // live: delete its plain UDP targets so the next datagram of each flow is
  // claimed by the successor. Deleting the row is the one representation of
  // a retired target. Egress bindings stay so the source can still answer
  // what it already received.
  void retireDrainedUDPTargets(uint32_t containerID, std::function<void(bool)> completion)
  {
    // A source with no endpoints here has nothing to retire.
    auto existing = wormholesByContainer.find(containerID);
    if (existing == wormholesByContainer.end()) { completion(true); return; }
    bool changed = false;
    for (auto *endpoint : existing->second)
    {
      // QUIC connections keep their connection-ID route to the source until
      // it stops, as TCP connections do; only plain UDP flows pass on.
      if (!endpoint || endpoint->proto != IPPROTO_UDP || !endpoint->portal || endpoint->portal->isQuic) continue;
      if (!endpoint->draining) { completion(false); return; }
      changed = changed || !endpoint->retired;
      endpoint->retired = true;
    }
    if (!changed)
    {
      completion(true);
      return;
    }
    whenRingsReady(containerID, std::move(completion), RingConsumer::retirement);
  }

  void whenRingsReady(uint32_t containerID, std::function<void(bool)> completion,
                      RingConsumer consumer = RingConsumer::brainReceipt)
  {
    const uint64_t key = uint64_t(containerID) | (uint64_t(consumer) << 32);
    if (ringPreparationQuiescing || resettingRings ||
        (ringWaiters.size() >= 2 * MAX_CONTAINERS_PER_PORTAL + 1 && !ringWaiters.contains(key)))
    { completion(false); return; }
    // Each consumer retains only its latest request. Application refreshes
    // must not replace the Brain's independent routing acknowledgment.
    ringWaiters.insert_or_assign(key, std::move(completion));
    requestRuntimeRoutingReconciliation();
    settleRingWaiters();
  }

  bool quiesceRingPreparationForExec()
  {
    ringPreparationQuiescing = true;
    ringWaiters.clear();
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    const bool preparationQuiesced = !ringPreparation || ringPreparation->quiesceForExec();
    return preparationQuiesced && quicCidReconcileWakeLifetime->pending == 0;
  }

  explicit Switchboard(EthDevice& thisEth, bytell_hash_set<uint32_t> retainedWorkerOwners = {})
      : eth(thisEth), retainedWorkerWormholeOwners(std::move(retainedWorkerOwners))
  {
    portalSlots.reserve(MAX_PORTALS);
    for (uint32_t i = 0; i < MAX_PORTALS; i++)
    {
      portalSlots.push_back(i);
    }
  }

  ~Switchboard()
  {
    detachAdditionalIngress();
    closePrivateOverlayHostRouting();
    ringPreparationLifetime.reset();
    ringPreparationQuiescing = true;
    ringWaiters.clear();
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    ringPreparation.reset();
    resetState();
  }

  void setHostEgressRouter(BPFProgram *program)
  {
    host_egress = program;
    requestRuntimeRoutingReconciliation();
  }

  void setHostIngressRouter(BPFProgram *program)
  {
    host_ingress = program;
    requestRuntimeRoutingReconciliation();
  }

  // This single TCX link shares the primary host ingress program, but has
  // no egress counterpart. Retain the link itself across exec, just as for
  // the primary pair. Its program can change through link-update CAS.
  static String additionalIngressLinkPin(uint32_t ifindex)
  {
    String path;
    path.snprintf<"/sys/fs/bpf/prodigy_additional_ingress_{itoa}"_ctv>(ifindex);
    return path;
  }

  void detachAdditionalIngress(void)
  {
    if (additionalIngressTCXLink >= 0)
    {
      String path = additionalIngressLinkPin(additionalIngressIfidx);
      const int pinned = bpf_obj_get(path.c_str());
      if (pinned >= 0)
      {
        uint32_t ownedID = 0, pinnedID = 0;
        if (tcxLinkMatches(additionalIngressTCXLink, additionalIngressIfidx, BPF_TCX_INGRESS, additionalIngressTCXProgramID, &ownedID) &&
            tcxLinkMatches(pinned, additionalIngressIfidx, BPF_TCX_INGRESS, additionalIngressTCXProgramID, &pinnedID) &&
            ownedID == pinnedID)
          (void)::unlink(path.c_str());
        ::close(pinned);
      }
      (void)bpf_link_detach(additionalIngressTCXLink);
      ::close(additionalIngressTCXLink);
      additionalIngressTCXLink = -1;
    }
    if (additionalIngressXDPAttached && additionalIngressIfidx != 0)
    {
      __u32 currentID = 0;
      if (bpf_xdp_query_id(additionalIngressIfidx, XDP_FLAGS_SKB_MODE, &currentID) == 0 &&
          currentID == additionalIngressXDPProgramID)
      {
        const int oldProgramFD = bpf_prog_get_fd_by_id(additionalIngressXDPProgramID);
        if (oldProgramFD >= 0)
        {
          struct bpf_xdp_attach_opts options = {};
          options.sz = sizeof(options);
          options.old_prog_fd = oldProgramFD;
          (void)bpf_xdp_attach(additionalIngressIfidx, -1, XDP_FLAGS_SKB_MODE, &options);
          ::close(oldProgramFD);
        }
      }
    }
    additionalIngressXDPAttached = false;
    additionalIngressIfidx = 0;
    additionalIngressXDPProgramID = 0;
    additionalIngressTCXProgramID = 0;
    additionalIngressEth = nullptr;
  }

  // Both newly created links and exact pre-existing links are owned by this
  // Switchboard after configuration. A different pre-existing program is
  // rejected before its link FD can become part of this runtime state.
  void closePrivateOverlayHostRouting(void)
  {
    if (privateOverlayIngressTCXLink >= 0) ::close(privateOverlayIngressTCXLink);
    if (privateOverlayEgressTCXLink >= 0) ::close(privateOverlayEgressTCXLink);
    privateOverlayIngressTCXLink = -1; privateOverlayEgressTCXLink = -1;
    privateOverlayIfidx = 0; privateOverlayIngressProgramID = 0; privateOverlayEgressProgramID = 0; privateOverlayEth = nullptr;
  }

  bool configurePrivateOverlayHostRouting(EthDevice& overlay, BPFProgram *ingressProgram, BPFProgram *egressProgram, String *failureReport = nullptr)
  {
    if (overlay.ifidx == 0 || ingressProgram == nullptr || egressProgram == nullptr) { if (failureReport) failureReport->assign("private overlay host routing programs unavailable"_ctv); return false; }
    const uint32_t ingressID = kernelProgramID(ingressProgram), egressID = kernelProgramID(egressProgram);
    if (ingressID == 0 || egressID == 0) { if (failureReport) failureReport->assign("private overlay host routing program identity unavailable"_ctv); return false; }
    if (privateOverlayEth && (privateOverlayEth != &overlay || privateOverlayIfidx != overlay.ifidx)) { if (failureReport) failureReport->assign("private overlay host routing interface changed during runtime"_ctv); return false; }
    privateOverlayEth = &overlay; privateOverlayIfidx = overlay.ifidx;
    auto ensure = [&](BPFProgram *program, uint32_t programID, enum bpf_attach_type type,
                      int& owned, uint32_t& attached, bool *created) -> bool {
      if (owned >= 0) return attached == programID;
      if (created) *created = false;
      BPFProgram::TCXIdentity existing = {};
      if (BPFProgram::openTCXIdentity(overlay.ifidx, type, 0, existing)) {
        if (existing.programID != programID) { BPFProgram::closeTCXIdentity(existing); return false; }
        owned = existing.linkFD;
        existing.linkFD = -1;
        BPFProgram::closeTCXIdentity(existing);
        attached = programID;
        return true;
      }
      __u32 queriedProgramID = 0;
      struct bpf_prog_query_opts query = {};
      query.sz = sizeof(query);
      query.prog_ids = &queriedProgramID;
      query.prog_cnt = 1;
      if (bpf_prog_query_opts(overlay.ifidx, type, &query) != 0 || query.prog_cnt != 0) return false;
      owned = bpf_link_create(program->prog_fd, overlay.ifidx, type, nullptr);
      if (owned < 0) return false;
      attached = programID;
      if (created) *created = true;
      return true;
    };
    bool ingressCreated = false;
    if (!ensure(ingressProgram, ingressID, BPF_TCX_INGRESS, privateOverlayIngressTCXLink, privateOverlayIngressProgramID, &ingressCreated)) { if (failureReport) failureReport->snprintf<"private overlay ingress TCX attach failed ifidx={itoa} errno={itoa}"_ctv>(overlay.ifidx, uint32_t(errno)); return false; }
    if (!ensure(egressProgram, egressID, BPF_TCX_EGRESS, privateOverlayEgressTCXLink, privateOverlayEgressProgramID, nullptr)) {
      if (privateOverlayIngressTCXLink >= 0) {
        if (ingressCreated) (void)bpf_link_detach(privateOverlayIngressTCXLink);
        ::close(privateOverlayIngressTCXLink);
        privateOverlayIngressTCXLink = -1;
        privateOverlayIngressProgramID = 0;
      }
      if (failureReport) failureReport->snprintf<"private overlay egress TCX attach failed ifidx={itoa} errno={itoa}"_ctv>(overlay.ifidx, uint32_t(errno)); return false;
    }
    return true;
  }

  static uint32_t kernelProgramID(int programFD)
  {
    if (programFD < 0) return 0;
    struct bpf_prog_info info = {};
    __u32 length = sizeof(info);
    return bpf_prog_get_info_by_fd(programFD, &info, &length) == 0 ? info.id : 0;
  }

  static uint32_t kernelProgramID(BPFProgram *program)
  {
    return program ? kernelProgramID(program->prog_fd) : 0;
  }

  static bool retainedAdditionalIngressProgramInfoMatches(const RetainedAdditionalIngressXDPWitness& witness,
                                                          uint32_t programID,
                                                          const struct bpf_prog_info& info)
  {
    return witness.valid && programID != 0 && programID == witness.programID &&
           info.id == programID && info.type == BPF_PROG_TYPE_XDP &&
           info.nr_map_ids == witness.mapCount && info.nr_map_ids != 0 &&
           strncmp(reinterpret_cast<const char *>(info.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           memcmp(info.tag, witness.tag, sizeof(witness.tag)) == 0;
  }

  static bool retainedAdditionalIngressProgramMatchesCurrentFamily(uint32_t programID,
                                                                    const struct bpf_prog_info& candidate,
                                                                    const struct bpf_prog_info& current)
  {
    return candidate.id == programID && candidate.type == BPF_PROG_TYPE_XDP &&
           current.type == BPF_PROG_TYPE_XDP && candidate.nr_map_ids != 0 &&
           candidate.nr_map_ids == current.nr_map_ids &&
           strncmp(reinterpret_cast<const char *>(candidate.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           strncmp(reinterpret_cast<const char *>(current.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           memcmp(candidate.tag, current.tag, sizeof(candidate.tag)) == 0;
  }

  struct RetainedAdditionalIngressMapShape {
    char name[BPF_OBJ_NAME_LEN] = {};
    __u32 type = 0;
    __u32 keySize = 0;
    __u32 valueSize = 0;
    __u32 maxEntries = 0;
    __u32 mapFlags = 0;
  };

  static bool readProgramMapIDs(int programFD, Vector<__u32>& ids)
  {
    bpf_prog_info info = {};
    __u32 bytes = sizeof(info);
    if (programFD < 0 || bpf_prog_get_info_by_fd(programFD, &info, &bytes) != 0) return false;
    ids.resize(info.nr_map_ids);
    if (ids.empty()) return true;
    // Use a fresh request. The first response includes instruction lengths
    // whose corresponding output buffers would otherwise be null.
    bpf_prog_info request = {};
    request.nr_map_ids = info.nr_map_ids;
    request.map_ids = reinterpret_cast<__u64>(ids.data());
    bytes = sizeof(request);
    return bpf_prog_get_info_by_fd(programFD, &request, &bytes) == 0 && request.nr_map_ids == ids.size();
  }

  static bool readRetainedAdditionalIngressMapShapes(uint32_t programID,
                                                      Vector<RetainedAdditionalIngressMapShape>& shapes,
                                                      int *localSubnetFD = nullptr)
  {
    int programFD = bpf_prog_get_fd_by_id(programID);
    if (programFD < 0) return false;
    Vector<__u32> mapIDs = {};
    const bool readIDs = readProgramMapIDs(programFD, mapIDs);
    ::close(programFD);
    if (!readIDs || mapIDs.empty()) return false;

    int retainedLocalSubnetFD = -1;
    for (__u32 mapID : mapIDs)
    {
      int mapFD = bpf_map_get_fd_by_id(mapID);
      if (mapFD < 0)
      {
        if (retainedLocalSubnetFD >= 0) ::close(retainedLocalSubnetFD);
        return false;
      }
      struct bpf_map_info mapInfo = {};
      __u32 mapInfoLength = sizeof(mapInfo);
      if (bpf_obj_get_info_by_fd(mapFD, &mapInfo, &mapInfoLength) != 0)
      {
        ::close(mapFD);
        if (retainedLocalSubnetFD >= 0) ::close(retainedLocalSubnetFD);
        return false;
      }
      RetainedAdditionalIngressMapShape shape = {};
      memcpy(shape.name, mapInfo.name, sizeof(shape.name));
      shape.type = mapInfo.type;
      shape.keySize = mapInfo.key_size;
      shape.valueSize = mapInfo.value_size;
      shape.maxEntries = mapInfo.max_entries;
      shape.mapFlags = mapInfo.map_flags;
      shapes.push_back(shape);
      if (strncmp(reinterpret_cast<const char *>(mapInfo.name), "lc_subnet", BPF_OBJ_NAME_LEN) == 0)
      {
        if (retainedLocalSubnetFD >= 0)
        {
          ::close(mapFD);
          ::close(retainedLocalSubnetFD);
          return false;
        }
        retainedLocalSubnetFD = mapFD;
      }
      else
      {
        ::close(mapFD);
      }
    }
    std::sort(shapes.begin(), shapes.end(), [](const auto& lhs, const auto& rhs) {
      return memcmp(&lhs, &rhs, sizeof(lhs)) < 0;
    });
    if (localSubnetFD)
    {
      *localSubnetFD = retainedLocalSubnetFD;
    }
    else if (retainedLocalSubnetFD >= 0)
    {
      ::close(retainedLocalSubnetFD);
    }
    return retainedLocalSubnetFD >= 0;
  }

  bool validateRetainedAdditionalIngressProgram(uint32_t programID)
  {
    if (bpf_router == nullptr) return false;
    int candidateFD = bpf_prog_get_fd_by_id(programID);
    if (candidateFD < 0) return false;
    struct bpf_prog_info candidate = {};
    __u32 candidateLength = sizeof(candidate);
    const bool readCandidate = bpf_prog_get_info_by_fd(candidateFD, &candidate, &candidateLength) == 0;
    ::close(candidateFD);
    const uint32_t currentProgramID = kernelProgramID(bpf_router);
    int currentFD = currentProgramID ? bpf_prog_get_fd_by_id(currentProgramID) : -1;
    struct bpf_prog_info current = {};
    __u32 currentLength = sizeof(current);
    const bool readCurrent = currentFD >= 0 && bpf_prog_get_info_by_fd(currentFD, &current, &currentLength) == 0;
    if (currentFD >= 0) ::close(currentFD);
    const bool witnessedPrimary = readCandidate &&
                                  retainedAdditionalIngressProgramInfoMatches(retainedAdditionalIngressXDPWitness,
                                                                              programID, candidate);
    const bool compiledFamily = readCandidate && readCurrent &&
                                retainedAdditionalIngressProgramMatchesCurrentFamily(programID, candidate, current);
    if (witnessedPrimary == false && compiledFamily == false)
    {
      return false;
    }

    Vector<RetainedAdditionalIngressMapShape> candidateShapes = {};
    Vector<RetainedAdditionalIngressMapShape> currentShapes = {};
    int localSubnetFD = -1;
    const bool readCandidateMaps = readRetainedAdditionalIngressMapShapes(programID, candidateShapes, &localSubnetFD);
    const bool readCurrentMaps = compiledFamily && readRetainedAdditionalIngressMapShapes(currentProgramID, currentShapes);
    if (readCandidateMaps == false ||
        (compiledFamily && (readCurrentMaps == false || candidateShapes.size() != currentShapes.size() ||
                            memcmp(candidateShapes.data(), currentShapes.data(), candidateShapes.size() * sizeof(RetainedAdditionalIngressMapShape)) != 0)))
    {
      if (localSubnetFD >= 0) ::close(localSubnetFD);
      return false;
    }
    const auto localSubnetShape = std::find_if(candidateShapes.begin(), candidateShapes.end(), [](const auto& shape) {
      return strncmp(shape.name, "lc_subnet", BPF_OBJ_NAME_LEN) == 0;
    });
    if (localSubnetShape == candidateShapes.end() || localSubnetShape->type != BPF_MAP_TYPE_ARRAY ||
        localSubnetShape->keySize != sizeof(uint32_t) ||
        localSubnetShape->valueSize != sizeof(local_container_subnet6) || localSubnetShape->maxEntries < 1)
    {
      ::close(localSubnetFD);
      return false;
    }
    uint32_t zero = 0;
    struct local_container_subnet6 observed = {};
    const bool matchingSubnet = bpf_map_lookup_elem(localSubnetFD, &zero, &observed) == 0 &&
                                memcmp(&observed, &subnet, sizeof(subnet)) == 0;
    ::close(localSubnetFD);
    // The compiled-family comparison repairs a pre-existing orphan such as an
    // older exec's additional attachment.  An exact primary witness permits a
    // normal immediate-predecessor migration across a balancer code change;
    // it still proves the candidate map inventory and local subnet above.
    return matchingSubnet && (witnessedPrimary || compiledFamily);
  }

  void captureRetainedAdditionalIngressWitness(void)
  {
    retainedAdditionalIngressXDPWitness = {};
    __u32 programID = 0;
    static constexpr uint32_t xdpQueryModes[] = {
        XDP_FLAGS_DRV_MODE,
        XDP_FLAGS_SKB_MODE,
        0};
    for (uint32_t flags : xdpQueryModes)
    {
      programID = 0;
      if (bpf_xdp_query_id(eth.ifidx, flags, &programID) == 0 && programID != 0)
      {
        break;
      }
    }
    if (programID == 0)
    {
      return;
    }

    int programFD = bpf_prog_get_fd_by_id(programID);
    if (programFD < 0)
    {
      return;
    }
    struct bpf_prog_info info = {};
    __u32 infoLength = sizeof(info);
    const bool readableInfo = bpf_prog_get_info_by_fd(programFD, &info, &infoLength) == 0;
    ::close(programFD);
    if (readableInfo == false || info.type != BPF_PROG_TYPE_XDP || info.nr_map_ids == 0 ||
        strncmp(reinterpret_cast<const char *>(info.name), "bal_ingress", BPF_OBJ_NAME_LEN) != 0)
    {
      return;
    }

    retainedAdditionalIngressXDPWitness.programID = programID;
    retainedAdditionalIngressXDPWitness.mapCount = info.nr_map_ids;
    memcpy(retainedAdditionalIngressXDPWitness.tag, info.tag, sizeof(info.tag));
    retainedAdditionalIngressXDPWitness.valid = true;
  }

  static bool tcxLinkMatches(int linkFD, uint32_t ifindex, enum bpf_attach_type type,
                             uint32_t programID, uint32_t *linkID = nullptr)
  {
    bpf_link_info info = {};
    __u32 bytes = sizeof(info);
    if (linkFD < 0 || bpf_link_get_info_by_fd(linkFD, &info, &bytes) != 0 ||
        info.type != BPF_LINK_TYPE_TCX || !info.id || info.tcx.ifindex != ifindex ||
        info.tcx.attach_type != type || info.prog_id != programID) return false;
    if (linkID) *linkID = info.id;
    return true;
  }

  static bool replaceTCXLinkCAS(int linkFD, uint32_t ifindex, enum bpf_attach_type attachType,
                                int oldProgramFD, uint32_t oldProgramID,
                                int targetProgramFD, uint32_t targetProgramID,
                                uint32_t *stableLinkID = nullptr)
  {
    uint32_t linkID = 0;
    if (oldProgramFD < 0 || targetProgramFD < 0 || oldProgramID == 0 || targetProgramID == 0 ||
        !tcxLinkMatches(linkFD, ifindex, attachType, oldProgramID, &linkID)) return false;
    struct bpf_link_update_opts update = {};
    update.sz = sizeof(update);
    update.flags = BPF_F_REPLACE;
    update.old_prog_fd = oldProgramFD;
    const bool updated = bpf_link_update(linkFD, targetProgramFD, &update) == 0;
    uint32_t observedLinkID = 0;
    if (updated && tcxLinkMatches(linkFD, ifindex, attachType, targetProgramID, &observedLinkID) && observedLinkID == linkID)
    {
      if (stableLinkID) *stableLinkID = linkID;
      return true;
    }
    if (updated)
    {
      struct bpf_link_update_opts rollback = {};
      rollback.sz = sizeof(rollback);
      rollback.flags = BPF_F_REPLACE;
      rollback.old_prog_fd = targetProgramFD;
      (void)bpf_link_update(linkFD, oldProgramFD, &rollback);
      // A concurrent replacement is never detached by this rollback.
    }
    return false;
  }

  static bool programMapIDsEqual(int firstProgramFD, int secondProgramFD)
  {
    Vector<__u32> first = {}, second = {};
    if (!readProgramMapIDs(firstProgramFD, first) || !readProgramMapIDs(secondProgramFD, second) ||
        first.size() != second.size()) return false;
    std::sort(first.begin(), first.end());
    std::sort(second.begin(), second.end());
    return std::equal(first.begin(), first.end(), second.begin());
  }

  // The retained link, rather than a detach/create sequence, is the single
  // atomic ownership boundary for an additional-ingress TCX replacement.
  bool replaceAdditionalIngressTCX(EthDevice& ingress, int targetProgramFD,
                                   uint32_t desiredProgramID, String *failureReport)
  {
    if (targetProgramFD < 0 || desiredProgramID == 0)
    {
      if (failureReport) failureReport->assign("additional ingress TCX target unavailable"_ctv);
      return false;
    }
    if (additionalIngressTCXLink < 0)
    {
      const int link = bpf_link_create(targetProgramFD, ingress.ifidx, BPF_TCX_INGRESS, nullptr);
      if (link < 0) return false;
      additionalIngressTCXLink = link;
      if (tcxLinkMatches(additionalIngressTCXLink, ingress.ifidx, BPF_TCX_INGRESS, desiredProgramID))
      {
        additionalIngressTCXProgramID = desiredProgramID;
        return true;
      }
      (void)bpf_link_detach(link);
      ::close(link);
      additionalIngressTCXLink = -1;
      return false;
    }

    uint32_t linkID = 0;
    const uint32_t priorProgramID = additionalIngressTCXProgramID;
    if (priorProgramID == desiredProgramID)
      return tcxLinkMatches(additionalIngressTCXLink, ingress.ifidx, BPF_TCX_INGRESS, desiredProgramID, &linkID);
    if (priorProgramID == 0 || !tcxLinkMatches(additionalIngressTCXLink, ingress.ifidx, BPF_TCX_INGRESS, priorProgramID, &linkID)) return false;

    const int priorProgramFD = bpf_prog_get_fd_by_id(priorProgramID);
    if (priorProgramFD < 0) return false;
    if (!programMapIDsEqual(priorProgramFD, targetProgramFD))
    {
      ::close(priorProgramFD);
      if (failureReport) failureReport->assign("additional ingress TCX replacement map identities differ"_ctv);
      return false;
    }
    const bool verified = replaceTCXLinkCAS(additionalIngressTCXLink, ingress.ifidx, BPF_TCX_INGRESS,
                                            priorProgramFD, priorProgramID, targetProgramFD, desiredProgramID,
                                            &linkID);
    ::close(priorProgramFD);
    if (!verified)
    {
      if (failureReport) failureReport->snprintf<"additional ingress TCX replacement failed ifidx={itoa} link={itoa} errno={itoa}"_ctv>(
          ingress.ifidx, linkID, uint32_t(errno));
      return false;
    }
    additionalIngressTCXProgramID = desiredProgramID;
    return true;
  }

  // The tunnel endpoint is an Ethernet veth peer, so the existing XDP and TCX
  // programs can process it unchanged.  Attaching the same program FDs means
  // the authoritative maps and their reconciliation stay singular.
  bool configureAdditionalIngress(EthDevice& ingress, BPFProgram *ingressProgram, String *failureReport = nullptr)
  {
    if (ingress.ifidx == 0 || ingressProgram == nullptr || ensureBoundaryRouterConfigured() == false || bpf_router == nullptr)
    {
      if (failureReport) failureReport->assign("additional ingress routing programs unavailable"_ctv);
      return false;
    }
    if (additionalIngressEth && (additionalIngressEth != &ingress || additionalIngressIfidx != ingress.ifidx))
      detachAdditionalIngress();
    String path = additionalIngressLinkPin(ingress.ifidx);
    bool adopted = false;
    if (additionalIngressTCXLink < 0)
    {
      const int pinned = bpf_obj_get(path.c_str());
      if (pinned >= 0)
      {
        const uint32_t desired = kernelProgramID(ingressProgram);
        if (!desired || !tcxLinkMatches(pinned, ingress.ifidx, BPF_TCX_INGRESS, desired))
        {
          ::close(pinned);
          if (failureReport) failureReport->assign("additional ingress retained link identity mismatch"_ctv);
          return false;
        }
        additionalIngressTCXLink = pinned;
        additionalIngressTCXProgramID = desired;
        adopted = true;
      }
      else if (errno != ENOENT)
      {
        if (failureReport) failureReport->assign("cannot inspect additional ingress retained link"_ctv);
        return false;
      }
    }
    const bool created = additionalIngressTCXLink < 0;
    if (!configureAdditionalIngressHooks(ingress, bpf_router->prog_fd, ingressProgram->prog_fd, failureReport))
    {
      if (adopted)
      {
        ::close(additionalIngressTCXLink);
        additionalIngressTCXLink = -1;
        additionalIngressTCXProgramID = 0;
      }
      return false;
    }
    if (created && bpf_obj_pin(additionalIngressTCXLink, path.c_str()) != 0)
    {
      detachAdditionalIngress();
      if (failureReport) failureReport->assign("cannot retain additional ingress TCX link"_ctv);
      return false;
    }
    requestRuntimeRoutingReconciliation();
    return true;
  }

  bool configureAdditionalIngressHooks(EthDevice& ingress, int xdpFD, int tcxFD, String *failureReport)
  {
    const uint32_t desiredXDPProgramID = kernelProgramID(xdpFD);
    const uint32_t desiredTCXProgramID = kernelProgramID(tcxFD);
    if (desiredXDPProgramID == 0 || desiredTCXProgramID == 0)
    {
      if (failureReport) failureReport->assign("additional ingress program identity unavailable"_ctv);
      return false;
    }
    if (additionalIngressEth && (additionalIngressEth != &ingress || additionalIngressIfidx != ingress.ifidx))
    {
      detachAdditionalIngress();
    }
    __u32 currentXDPProgramID = 0;
    if (bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &currentXDPProgramID) != 0 ||
        (additionalIngressXDPAttached && currentXDPProgramID != 0 && currentXDPProgramID != additionalIngressXDPProgramID))
    {
      if (failureReport) failureReport->assign("additional ingress XDP identity changed before replacement"_ctv);
      return false;
    }

    // The common live-hook path changes only TCX. Preflight XDP without
    // touching its cached owner, then make the one-link atomic replacement.
    if (currentXDPProgramID == desiredXDPProgramID)
    {
      if (!replaceAdditionalIngressTCX(ingress, tcxFD, desiredTCXProgramID, failureReport)) return false;
      additionalIngressEth = &ingress;
      additionalIngressXDPAttached = true;
      additionalIngressIfidx = ingress.ifidx;
      additionalIngressXDPProgramID = desiredXDPProgramID;
      return true;
    }

    int priorXDPProgramFD = -1;
    bool changedXDP = true;
    if (currentXDPProgramID != 0)
    {
      if ((!additionalIngressXDPAttached && !validateRetainedAdditionalIngressProgram(currentXDPProgramID)) ||
          (priorXDPProgramFD = bpf_prog_get_fd_by_id(currentXDPProgramID)) < 0)
      {
        if (failureReport) failureReport->assign("additional ingress XDP is not Switchboard-owned"_ctv);
        return false;
      }
      // A live, owned hook must retain its map authorities. After a cold
      // process restart the separate retained-primary witness above owns adoption.
      if (additionalIngressXDPAttached && !programMapIDsEqual(priorXDPProgramFD, xdpFD))
      {
        ::close(priorXDPProgramFD);
        if (failureReport) failureReport->assign("additional ingress XDP replacement map identities differ"_ctv);
        return false;
      }
      struct bpf_xdp_attach_opts replace = {};
      replace.sz = sizeof(replace);
      replace.old_prog_fd = priorXDPProgramFD;
      if (bpf_xdp_attach(ingress.ifidx, xdpFD, XDP_FLAGS_SKB_MODE, &replace) != 0)
      {
        ::close(priorXDPProgramFD);
        if (failureReport) failureReport->assign("additional ingress XDP replacement failed"_ctv);
        return false;
      }
    }
    else
    {
      const int result = bpf_xdp_attach(ingress.ifidx, xdpFD, XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, nullptr);
      if (result != 0 && result != -EEXIST)
      {
        if (failureReport) failureReport->assign("additional ingress XDP attach failed"_ctv);
        return false;
      }
      // Another caller can win the initial attach. Adopt only the exact
      // requested program on readback and never undo that caller's attach.
      changedXDP = result == 0;
    }

    __u32 observedXDPProgramID = 0;
    const bool xdpUpdated = bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &observedXDPProgramID) == 0 &&
                            observedXDPProgramID == desiredXDPProgramID;
    const bool tcxUpdated = xdpUpdated && replaceAdditionalIngressTCX(ingress, tcxFD, desiredTCXProgramID, failureReport);
    if (!tcxUpdated)
    {
      bool xdpRestored = !changedXDP;
      if (changedXDP)
      {
        struct bpf_xdp_attach_opts rollback = {};
        rollback.sz = sizeof(rollback);
        rollback.old_prog_fd = xdpFD;
        // -1 restores a previously empty hook. Guard either operation with
        // the exact new FD so a third party's replacement cannot be detached.
        (void)bpf_xdp_attach(ingress.ifidx, priorXDPProgramFD, XDP_FLAGS_SKB_MODE, &rollback);
        xdpRestored = bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &observedXDPProgramID) == 0 &&
                      observedXDPProgramID == currentXDPProgramID;
      }
      if (priorXDPProgramFD >= 0) ::close(priorXDPProgramFD);
      if (failureReport && !xdpRestored) failureReport->assign("additional ingress XDP rollback was unverified"_ctv);
      else if (failureReport && !xdpUpdated) failureReport->assign("additional ingress XDP readback failed"_ctv);
      else if (failureReport && failureReport->empty()) failureReport->assign("additional ingress TCX replacement failed"_ctv);
      return false;
    }
    if (priorXDPProgramFD >= 0) ::close(priorXDPProgramFD);
    additionalIngressEth = &ingress;
    additionalIngressXDPAttached = true;
    additionalIngressIfidx = ingress.ifidx;
    additionalIngressXDPProgramID = desiredXDPProgramID;
    return true;
  }

  void syncContainerProgramRuntimeState(BPFProgram *peerProgram, BPFProgram *primaryProgram)
  {
    if (peerProgram || primaryProgram) requestRuntimeRoutingReconciliation();
  }

  BPFProgram *boundaryRouterProgram(void)
  {
    return bpf_router;
  }

  bool primaryBoundaryRouterAttached(void) const
  {
    const uint32_t expected = kernelProgramID(bpf_router);
    if (expected == 0 || eth.ifidx == 0) return false;
    uint32_t programID = 0;
    return (bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_DRV_MODE, &programID) == 0 && programID == expected) ||
           (bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_SKB_MODE, &programID) == 0 && programID == expected);
  }

  void setLocalContainerSubnet(const struct local_container_subnet6& newSubnet)
  {
    if (std::memcmp(&subnet, &newSubnet, sizeof(subnet)) == 0) return;
    subnet = newSubnet;
    appendAttachLogf("Switchboard setLocalContainerSubnet ifidx=%u dpfx=%u mpfx=%u.%u.%u",
                     eth.ifidx,
                     unsigned(subnet.dpfx),
                     unsigned(subnet.mpfx[0]),
                     unsigned(subnet.mpfx[1]),
                     unsigned(subnet.mpfx[2]));
    syncBoundaryMaps();

    for (SwitchboardPortal *portal : portals)
    {
      if (generateRingForPortal(portal) == false)
      {
        basics_log("Switchboard setLocalContainerSubnet cid_rings refresh failed ifidx=%u slot=%u\n",
                   eth.ifidx,
                   portal ? unsigned(portal->slot) : 0);
      }
    }

    syncHostIngressPortalRouting();
    syncAllPeerProgramRuntimeRouting();
  }

  bool canRetainLocalWormholes(const SwitchboardLocalWormholeSnapshot& snapshot,
      const std::function<SwitchboardLocalWormholeOwner(const SwitchboardLocalWormholeSnapshot::Owner&)>& currentOwner,
      const Vector<SwitchboardLocalWormholeSnapshot::Owner>& replicatedOwners = {},
      const Vector<RetainedWormholeEndpoint> *sealedEndpoints = nullptr, bool verifyAllMaps = false)
  {
    const size_t ownerCount = snapshot.owners.size() + replicatedOwners.size();
    if (snapshot.protocolVersion != SwitchboardLocalWormholeSnapshot::version || !ownerCount ||
        ownerCount != wormholesByContainer.size() || resettingRings || ringPreparationQuiescing ||
        runtimeRoutingDirty || runtimeRoutingFailed || !ringWaiters.empty()) return false;
    bytell_hash_set<uint32_t> seen;
    Vector<std::pair<switchboard_runtime::Wormhole *, SwitchboardLocalWormholeOwner>> rebind;
    size_t checkedEndpoints = 0;
    for (const auto& expected : snapshot.owners)
    {
      const auto endpoints = wormholesByContainer.find(expected.containerID);
      const auto revision = wormholeRevisionByContainer.find(expected.containerID);
      if (!expected.containerID || !expected.containerUUID || expected.revision.size() != 64 ||
          !seen.insert(expected.containerID).second || endpoints == wormholesByContainer.end() ||
          revision == wormholeRevisionByContainer.end() || !revision->second.equals(expected.revision)) return false;
      const auto current = currentOwner(expected);
      if (current.containerUUID != expected.containerUUID || !current.controlGeneration ||
          current.controlConnection.expired()) return false;
      for (auto *endpoint : endpoints->second)
      {
        if (!endpoint || !endpoint->portal || endpoint->draining ||
            !workerRetainableWormhole(endpoint->definition)) return false;
        const bool sameControl = endpoint->localOwner.sameLiveOwner(current);
        if (sameControl && !endpoint->portal->isQuic && !verifyAllMaps) continue;
        // The sealed carrier binds a new control stream to the same process.
        // QUIC also rechecks both live decrypt phases before a retaining reset.
        if (!sealedEndpoints || !thisNeuron || !endpoint->localOwner.sameRuntimeOwner(current)) return false;
        const auto owner = thisNeuron->containers.find(expected.containerUUID);
        if (owner == thisNeuron->containers.end() ||
            !sealedEndpointMapsMatch(*sealedEndpoints, *endpoint, expected.revision, owner->second)) return false;
        ++checkedEndpoints;
        if (!sameControl) rebind.push_back({endpoint, current});
      }
    }
    for (const auto& expected : replicatedOwners)
    {
      const auto endpoints = wormholesByContainer.find(expected.containerID);
      const auto revision = wormholeRevisionByContainer.find(expected.containerID);
      if (!expected.containerID || !expected.containerUUID || expected.revision.size() != 64 ||
          !seen.insert(expected.containerID).second || endpoints == wormholesByContainer.end() ||
          revision == wormholeRevisionByContainer.end() || revision->second != expected.revision) return false;
      for (const auto *endpoint : endpoints->second)
      {
        if (!endpoint || !endpoint->portal || endpoint->draining ||
            !workerRetainableWormhole(endpoint->definition) ||
            endpoint->localOwner.containerUUID) return false;
        if ((verifyAllMaps || endpoint->portal->isQuic) &&
            (!sealedEndpoints || !sealedEndpointMapsMatch(*sealedEndpoints, *endpoint, expected.revision, nullptr)))
          return false;
        ++checkedEndpoints;
      }
    }
    if (verifyAllMaps && (!sealedEndpoints || checkedEndpoints != sealedEndpoints->size())) return false;
    for (const auto& [endpoint, owner] : rebind) endpoint->localOwner = owner;
    return true;
  }

  // Validate map schema as well as the value.  Reusing a map merely because a
  // program gave it the same name can reinterpret a stale userspace object.
  static uint32_t retainedMapEntryID(BPFProgram *program, auto name, const auto& key, const auto& expected,
                                     uint32_t type = BPF_MAP_TYPE_HASH, uint32_t entries = 0)
  {
    if (!program) return 0;
    uint32_t id = 0;
    program->openMap(name, [&](int fd) {
      bpf_map_info info = {};
      uint32_t size = sizeof(info);
      std::remove_cvref_t<decltype(expected)> actual = {};
      if (fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &size) == 0 &&
          info.type == type && (!entries || info.max_entries == entries) &&
          info.key_size == sizeof(key) && info.value_size == sizeof(actual) &&
          bpf_map_lookup_elem(fd, &key, &actual) == 0 && std::memcmp(&actual, &expected, sizeof(actual)) == 0)
        id = info.id;
    });
    return id;
  }

  static bool workerRetainableWormhole(const Wormhole& wormhole)
  {
    if (wormhole.layer4 == IPPROTO_TCP) return !wormhole.isQuic;
    if (!wormholeUsesQuicCidEncryption(wormhole) || !wormhole.hasQuicCidKeyState) return false;
    const auto& phases = wormhole.quicCidKeyState.keyMaterialByIndex;
    return phases[0] && phases[1] && wormholeQuicCidKeyMaterialPhase(phases[0]) == 0 &&
        wormholeQuicCidKeyMaterialPhase(phases[1]) == 1;
  }

  bool readRetainedQuicCidMaps(RetainedWormholeEndpoint& row, const Wormhole& wormhole) const
  {
    if (!bpf_router || !host_ingress) return false;
    Vector<BPFProgram *> programs;
    collectActiveQuicCidPrograms(programs);
    if (programs.size() > RetainedWormholeEndpoint::maximumDecryptMaps) return false;

    quic_cid_aes_decrypt_state expected[2] = {};
    for (uint8_t phase = 0; phase < 2; ++phase)
      buildQuicCidDecryptState(wormhole.quicCidKeyState.keyMaterialByIndex[phase], expected[phase]);

    // The route revision covers both key phases in the authoritative desired
    // state. Check the derived live values without sealing key material.
    for (auto *program : programs)
    {
      uint32_t mapID = 0;
      for (uint8_t phase = 0; phase < 2; ++phase)
      {
        const uint32_t index = quicCidPortalDecryptMapIndex(row.portalSlot, phase);
        const uint32_t id = retainedMapEntryID(program, "quic_cid_dec"_ctv, index, expected[phase],
                                               BPF_MAP_TYPE_ARRAY, quicCidMapEntries);
        if (!id || (mapID && mapID != id)) return false;
        mapID = id;
      }
      row.quicDecryptMapIDs.push_back(mapID);
    }
    std::sort(row.quicDecryptMapIDs.begin(), row.quicDecryptMapIDs.end());
    row.quicDecryptMapIDs.erase(std::unique(row.quicDecryptMapIDs.begin(), row.quicDecryptMapIDs.end()),
                                row.quicDecryptMapIDs.end());
    return !row.quicDecryptMapIDs.empty();
  }

  // Identity and address shape of a retained endpoint. A public portal may be
  // IPv4 or IPv6; QUIC decrypt retention is proven only for IPv6 portals.
  bool retainedEndpointRowValid(const RetainedWormholeEndpoint& row, const Wormhole& wormhole) const
  {
    return workerRetainableWormhole(wormhole) && row.protocol == wormhole.layer4 &&
        row.ownerGeneration && !row.externalAddress.isNull() &&
        (row.externalAddress.is6 || (row.externalAddress.v4 != 0 && !wormhole.isQuic)) &&
        row.datacenterFragment == subnet.dpfx && row.portalSlot < MAX_PORTALS &&
        prodigyIsSHA256HexDigest(row.revision);
  }

  // Members of one IPv4 portal share a published binding whose generation
  // can belong to any member. Ingress classification and reply NAT read it
  // before they accept the endpoint's own binding.
  bool retainedIPv4PortalBindingCurrent(BPFProgram *program, const RetainedWormholeEndpoint& row) const
  {
    switchboard_wormhole_egress4_key key = {};
    if (!program || !buildWormholeEgress4Key(row.externalAddress, row.containerPort, row.protocol, key)) return false;
    bool current = false;
    program->openMap("wh_egress4"_ctv, [&](int fd) {
      bpf_map_info info = {};
      uint32_t size = sizeof(info);
      switchboard_wormhole_egress_binding published = {};
      current = fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &size) == 0 && info.type == BPF_MAP_TYPE_HASH &&
          info.key_size == sizeof(key) && info.value_size == sizeof(published) &&
          bpf_map_lookup_elem(fd, &key, &published) == 0 && published.owner_generation != 0 &&
          published.is_ipv6 == 0 && published.addr4 == row.externalAddress.v4 &&
          published.port == htons(row.externalPort) && published.proto == row.protocol;
    });
    return current;
  }

  // Boundary and container map entries of a retained endpoint: map roles 2-5
  // of mapIDs. Roles 0-1 are the pinned host TCX flow maps.
  bool readRetainedBoundaryMapIDs(RetainedWormholeEndpoint& row, const Wormhole& wormhole,
                                  Container *container, bool local) const
  {
    auto& ids = row.mapIDs;
    ids[2] = ids[3] = ids[4] = ids[5] = 0;
    const bool ipv4 = !row.externalAddress.is6;
    SwitchboardPortal portal = {};
    portal.address = row.externalAddress;
    portal.port = row.externalPort;
    portal.proto = row.protocol;
    portal.isQuic = wormhole.isQuic;
    portal.slot = row.portalSlot;
    switchboard_wormhole_egress_key egressKey = {};
    switchboard_wormhole_egress_binding binding = {};
    switchboard_wormhole_target_key targetKey = {};
    if ((local && !container) || !buildWormholeEgressKey(row.containerID, row.containerPort, row.protocol, egressKey, ipv4) ||
        !switchboardBuildWormholeEgressBinding(row.externalAddress, row.externalPort, row.protocol,
                                               row.ownerGeneration, binding) ||
        !buildWormholeTargetKey(&portal, row.containerID, targetKey)) return false;
    portal_meta meta = {};
    meta.slot = row.portalSlot;
    meta.flags = portal.isQuic ? F_QUIC_PORTAL : 0;
    ids[2] = retainedMapEntryID(host_ingress, "wh_egress"_ctv, egressKey, binding);
    if (local) ids[3] = retainedMapEntryID(container->peer_program, "wh_egress"_ctv, egressKey, binding);
    ids[4] = retainedMapEntryID(bpf_router, "ext_portals"_ctv, portal.generatePortalDefinition(), meta);
    ids[5] = retainedMapEntryID(bpf_router, "wh_targets"_ctv, targetKey, htons(row.containerPort));
    return ids[2] && (!local || ids[3]) && ids[4] && ids[5] &&
        (!ipv4 || (retainedIPv4PortalBindingCurrent(host_ingress, row) &&
                   (!local || retainedIPv4PortalBindingCurrent(container->peer_program, row))));
  }

  bool readRetainedEndpointMaps(RetainedWormholeEndpoint& row, const Wormhole& wormhole,
                                Container *container) const
  {
    auto& ids = row.mapIDs;
    ids = {};
    row.quicDecryptMapIDs.clear();
    if (!thisNeuron || !retainedEndpointRowValid(row, wormhole)) return false;
    container_id id = {};
    if (!buildContainerIDStruct(row.containerID, id)) return false;
    const bool local = std::memcmp(id.value + 1, subnet.mpfx, sizeof(subnet.mpfx)) == 0;
    if (local)
    {
      if (!container || !row.containerUUID || row.containerUUID != container->plan.uuid ||
          id.value[4] != container->plan.fragment || container->pidfd < 0 || container->pid <= 0 ||
          container->pendingDestroy || !container->netdevs.areActive() || container->plan.useHostNetworkNamespace ||
          container->plan.wormholes.empty() ||
          container->replacementTCPDrainPublished ||
          (row.protocol == IPPROTO_TCP && !container->wormholeFlowMapsShared())) return false;
    }
    else if (container || row.containerUUID) return false;
    uint32_t targets = 0;
    if (!switchboardHostTCXReadPinnedMapIDs("/sys/fs/bpf"_ctv, eth.ifidx, ids[0], ids[1], targets)) return false;
    auto sharesTargets = [targets](BPFProgram *program) {
      bool shared = false;
      if (program) program->openMap("wh_targets"_ctv, [&](int fd) { shared = switchboardKernelMapID(fd) == targets; });
      return shared;
    };
    return sharesTargets(host_ingress) && (!local || sharesTargets(container->peer_program)) &&
        readRetainedBoundaryMapIDs(row, wormhole, container, local) &&
        (!wormhole.isQuic || readRetainedQuicCidMaps(row, wormhole));
  }

  bool retainedEndpointMapsMatch(const RetainedWormholeEndpoint& row, const Wormhole& wormhole,
                                 Container *container) const
  {
    auto observed = row;
    return readRetainedEndpointMaps(observed, wormhole, container) && observed.mapIDs == row.mapIDs &&
        observed.quicDecryptMapIDs == row.quicDecryptMapIDs;
  }

  static const RetainedWormholeEndpoint *matchingRetainedEndpoint(
      const Vector<RetainedWormholeEndpoint>& rows, uint32_t containerID, const Wormhole& requested)
  {
    if (!workerRetainableWormhole(requested)) return nullptr;
    const RetainedWormholeEndpoint *found = nullptr;
    for (const auto& row : rows)
    {
      if (row.containerID != containerID || row.protocol != requested.layer4 ||
          row.containerPort != requested.containerPort ||
          row.externalPort != requested.externalPort ||
          !row.externalAddress.equals(wormholeSwitchboardAddress(requested))) continue;
      if (found) return nullptr;
      found = &row;
    }
    return found;
  }

  bool sealedEndpointMapsMatch(const Vector<RetainedWormholeEndpoint>& rows,
                               const switchboard_runtime::Wormhole& endpoint,
                               const String& revision, Container *container) const
  {
    const auto *row = matchingRetainedEndpoint(rows, endpoint.containerID, endpoint.definition);
    return row && row->containerUUID == endpoint.localOwner.containerUUID &&
        row->revision == revision && row->portalSlot == endpoint.portal->slot &&
        row->ownerGeneration == endpoint.ownerGeneration &&
        retainedEndpointMapsMatch(*row, endpoint.definition, container);
  }

  bool retainedEndpointSetMatches(uint32_t containerID, const SwitchboardWormholeDesiredState& desired,
                                  const String& revision, const Vector<RetainedWormholeEndpoint>& rows) const
  {
    if (!thisNeuron || rows.empty() || rows.size() != desired.wormholes.size() ||
        desired.retiring()) return false;
    const uint128_t ownerUUID = rows.front().containerUUID;
    Container *container = nullptr;
    if (ownerUUID)
    {
      const auto owner = thisNeuron->containers.find(ownerUUID);
      if (owner == thisNeuron->containers.end() || !owner->second) return false;
      container = owner->second;
    }
    for (const auto& wormhole : desired.wormholes)
    {
      const auto *row = matchingRetainedEndpoint(rows, containerID, wormhole);
      if (!row || row->containerUUID != ownerUUID || row->revision != revision ||
          !retainedEndpointMapsMatch(*row, wormhole, container)) return false;
    }
    return true;
  }

  bool captureRetainedWormholeEndpoints(Vector<RetainedWormholeEndpoint>& out,
                                         Vector<RetainedWormholeEndpoint>& replicated)
  {
    out.clear();
    replicated.clear();
    if (!thisNeuron || resettingRings || runtimeRoutingFailed || runtimeRoutingDirty || ringPreparationInFlight ||
        !ringWaiters.empty()) return false;
    Vector<RetainedWormholeEndpoint> rows;
    bytell_hash_set<uint32_t> capturedOwners;
    auto capture = [&](const auto *endpoint, uint32_t id, const String& revision, Container *container,
                       Vector<RetainedWormholeEndpoint>& destination) {
      if (!endpoint || !endpoint->portal || endpoint->containerID != id ||
          !workerRetainableWormhole(endpoint->definition) || endpoint->proto != endpoint->definition.layer4 ||
          endpoint->portal->isQuic != endpoint->definition.isQuic ||
          (endpoint->portal->isQuic && !quicCidReconciliationReady()) ||
          endpoint->draining ||
          rows.size() + replicated.size() + (container ? destination.size() : 0) >=
              SwitchboardWormholeDesiredState::maximumWormholes) return false;
      RetainedWormholeEndpoint row;
      row.containerUUID = container ? container->plan.uuid : 0;
      row.containerID = id;
      row.portalSlot = endpoint->portal->slot;
      row.datacenterFragment = subnet.dpfx;
      row.protocol = endpoint->proto;
      row.containerPort = endpoint->port;
      row.externalPort = endpoint->portal->port;
      row.externalAddress = endpoint->portal->address;
      row.revision = revision;
      row.ownerGeneration = endpoint->ownerGeneration;
      if (!readRetainedEndpointMaps(row, endpoint->definition, container)) return false;
      destination.push_back(std::move(row));
      return true;
    };
    for (const auto& [uuid, container] : thisNeuron->containers)
    {
      if (!container || uuid != container->plan.uuid) return false;
      const auto& plan = container->plan;
      if (plan.wormholes.empty()) continue;
      const auto id = (uint32_t(plan.fragment) << 24) | (uint32_t(subnet.mpfx[0]) << 16) |
                      (uint32_t(subnet.mpfx[1]) << 8) | subnet.mpfx[2];
      const auto entries = wormholesByContainer.find(id);
      const auto revision = wormholeRevisionByContainer.find(id);
      if (entries == wormholesByContainer.end() || revision == wormholeRevisionByContainer.end() ||
          entries->second.size() != plan.wormholes.size() || !capturedOwners.insert(id).second) return false;
      SwitchboardWormholeDesiredState desired = {};
      desired.wormholes = plan.wormholes;
      String encoded, canonicalRevision;
      if (!prodigyWormholeDesiredStateValid(desired) || !prodigyEncodeWormholeDesiredState(desired, encoded) ||
          !prodigyComputeWormholeDesiredStateRevision(id, encoded, canonicalRevision) ||
          !revision->second.equals(canonicalRevision)) return false;
      Vector<RetainedWormholeEndpoint> ownerRows;
      for (const auto *endpoint : entries->second)
        if (!capture(endpoint, id, revision->second, container, ownerRows)) return false;
      for (const auto& wormhole : desired.wormholes)
        if (!matchingRetainedEndpoint(ownerRows, id, wormhole)) return false;
      rows.insert(rows.end(), ownerRows.begin(), ownerRows.end());
    }
    // Replicated routes also participate in this router's portal table.
    // They carry the router's actual map rows and no local process identity.
    for (const auto& [id, endpoints] : wormholesByContainer)
    {
      if (capturedOwners.contains(id)) continue;
      const auto revision = wormholeRevisionByContainer.find(id);
      if (endpoints.empty() || revision == wormholeRevisionByContainer.end()) return false;
      for (const auto *endpoint : endpoints)
        if (!capture(endpoint, id, revision->second, nullptr, replicated)) return false;
      capturedOwners.insert(id);
    }
    if (capturedOwners.size() != wormholeRevisionByContainer.size()) return false;
    std::sort(replicated.begin(), replicated.end(), [](const auto& lhs, const auto& rhs) {
      return std::tie(lhs.containerID, lhs.containerPort, lhs.protocol) <
          std::tie(rhs.containerID, rhs.containerPort, rhs.protocol);
    });
    std::sort(rows.begin(), rows.end(), [](const auto& lhs, const auto& rhs) {
      return std::tie(lhs.containerUUID, lhs.containerPort, lhs.protocol) <
          std::tie(rhs.containerUUID, rhs.containerPort, rhs.protocol);
    });
    out = std::move(rows);
    return true;
  }

  void resetState(bool retainLocalWormholes = false)
  {
    // The exec carrier has already proved the pending endpoint set. Some
    // owners can be adopted before the last one, so keep the claimed objects
    // and the live maps together until publication can resume.
    if (!ringPreparationQuiescing && !retainedWorkerWormholeOwners.empty()) retainLocalWormholes = true;
    const bool reconcile = retainLocalWormholes || wormholesByContainer.size() != 0 || host_ingress || host_egress;
    resettingRings = true;
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    runtimeMaps.clear();
    for (auto& desired : runtimeDesired) desired.clear();
    runtimeProgramIdentities.clear();
    runtimeActiveMapIDs.clear();
    runtimeProgramCursor = runtimeMapCursor = 0;
    runtimeRoutingDirty = runtimeDesiredPending = runtimeRoutingFailed = false;
    quicCidPrograms.clear();
    quicCidDiscoveryFailed = false;
    quicCidReconciliationDirty = false;
    quicCidDesired.clear();
    quicCidDesiredRefreshPending = false;
    quicCidProgramSweepCursor = 0;
    quicCidProgramSweepCount = 0;
    quicCidProgramSweepComplete = false;
    quicCidSweepActiveMapIDs.clear();
    if (!retainLocalWormholes)
    {
      portalRings.clear();
      auto canceled = std::move(ringWaiters);
      ringWaiters.clear();
      for (auto& [id, completion] : canceled) { (void)id; completion(false); }
      while (wormholesByContainer.size() > 0)
      {
        auto it = wormholesByContainer.begin();
        closeWormholesToContainer(it->first);
      }
    }

    while (whiteholesByContainer.size() > 0)
    {
      auto it = whiteholesByContainer.begin();
      closeWhiteholesToContainer(it->first);
    }

    if (!retainLocalWormholes)
    {
      Vector<DistributableExternalSubnet> noSubnets;
      hostedIngressPrefixes.clear();
      dedicatedHostedAddresses.clear();
      replaceTrackedRoutableSubnets(noSubnets);
      maybeDetachBoundaryRouter();
    }
    resettingRings = false;
    // Rescan the maps after either outcome. A surviving hook can still hold
    // stale bindings after withdrawal, even if there is nothing to replay.
    if (reconcile) requestRuntimeRoutingReconciliation();
  }

  void setRoutableSubnets(const Vector<DistributableExternalSubnet>& desiredSubnets)
  {
    replaceTrackedRoutableSubnets(desiredSubnets);
    appendAttachLogf("Switchboard setRoutableSubnets ifidx=%u count=%u announcing=%u",
                     eth.ifidx,
                     unsigned(routableSubnets.size()),
                     unsigned(announcingPrefixes.size()));
    syncOwnedRoutablePrefixMaps();

    maybeDetachBoundaryRouter();
  }

  void confirmedOrdinaryRoutableSubnets(Vector<IPPrefix>& confirmed) const
  {
    confirmed.clear();
    if (!primaryBoundaryRouterAttached()) return;
    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      if (subnet.usage == ExternalSubnetUsage::interCluster || subnet.kind != RoutablePrefixKind::BGP ||
          subnet.routing != ExternalSubnetRouting::switchboardBGP || subnet.ingressScope != RoutableIngressScope::switchboardFleet ||
          subnet.machineUUID) continue;
      const auto& delivery = distributableExternalSubnetSwitchboardSubnet(subnet);
      bool installed;
      if (delivery.network.is6)
      {
        const auto key = switchboardMakeOwnedRoutablePrefix6Key(delivery);
        installed = std::any_of(installedOwnedRoutablePrefixes6.begin(), installedOwnedRoutablePrefixes6.end(),
            [&](const auto& candidate) { return switchboardOwnedRoutablePrefix6Equals(candidate, key); });
      }
      else
      {
        const auto key = switchboardMakeOwnedRoutablePrefix4Key(delivery);
        installed = std::any_of(installedOwnedRoutablePrefixes4.begin(), installedOwnedRoutablePrefixes4.end(),
            [&](const auto& candidate) { return switchboardOwnedRoutablePrefix4Equals(candidate, key); });
      }
      if (installed) confirmed.push_back(subnet.subnet);
    }
  }

  void setHostedIngressPrefixes(const Vector<IPPrefix>& desiredPrefixes, const Vector<IPPrefix>& dedicatedAddresses = {})
  {
    hostedIngressPrefixes = desiredPrefixes;
    dedicatedHostedAddresses = dedicatedAddresses;
    appendAttachLogf("Switchboard setHostedIngressPrefixes ifidx=%u count=%u",
                     eth.ifidx,
                     unsigned(hostedIngressPrefixes.size()));
    rebuildAnnouncingPrefixes();
    syncOwnedRoutablePrefixMaps();
    maybeDetachBoundaryRouter();
  }

  void closeWormholesToContainer(uint32_t containerID)
  {
    noteRuntimeContainerAccounted(containerID);
    for (RingConsumer consumer : {RingConsumer::brainReceipt, RingConsumer::containerRefresh, RingConsumer::retirement})
    {
      const uint64_t key = uint64_t(containerID) | (uint64_t(consumer) << 32);
      if (auto waiting = ringWaiters.find(key); waiting != ringWaiters.end())
      {
        auto completion = std::move(waiting->second);
        ringWaiters.erase(waiting);
        completion(false);
      }
    }
    wormholeRevisionByContainer.erase(containerID);
    if (auto it = wormholesByContainer.find(containerID); it != wormholesByContainer.end())
    {
      Vector<switchboard_runtime::Wormhole *> closingWormholes;
      for (switchboard_runtime::Wormhole *wormhole : it->second)
      {
        closingWormholes.push_back(wormhole);
      }

      wormholesByContainer.erase(it);

      for (switchboard_runtime::Wormhole *wormhole : closingWormholes)
      {
        closeWormhole(wormhole);
      }
    }

    maybeDetachBoundaryRouter();
  }

  void closeWhiteholesToContainer(uint32_t containerID)
  {
    if (auto it = whiteholesByContainer.find(containerID); it != whiteholesByContainer.end())
    {
      for (switchboard_runtime::Whitehole *whitehole : it->second)
      {
        delete whitehole;
      }

      whiteholesByContainer.erase(it);
      syncWhiteholeBindingsMap();
    }

    maybeDetachBoundaryRouter();
  }

  bool openWormhole(uint32_t containerID, const Wormhole& requestedWormhole,
                    const SwitchboardLocalWormholeOwner& localOwner = {},
                    const RetainedWormholeEndpoint *retained = nullptr)
  {
    if (switchboardPacketBudgetExternalIngressUnderlayMTUValid(eth.mtu) == false)
    {
      basics_log("Switchboard openWormhole underlay mtu too small ifidx=%u mtu=%u required=%u containerID=%u\n",
                 eth.ifidx,
                 unsigned(eth.mtu),
                 unsigned(switchboardPacketBudgetExternalIngressRequiredUnderlayMTU()),
                 containerID);
      return false;
    }

    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
    {
      for (const switchboard_runtime::Wormhole *wormhole : existing->second)
      {
        if (wormhole != nullptr && wormhole->port == requestedWormhole.containerPort &&
            wormhole->proto == requestedWormhole.layer4)
        {
          return false;
        }
      }
    }

    uint64_t ownerGeneration = retained ? retained->ownerGeneration : 0;
    if (!retained && switchboardGenerateWormholeOwnerGeneration(ownerGeneration) == false)
    {
      basics_log("Switchboard openWormhole owner generation failed containerID=%u errno=%d\n", containerID, errno);
      return false;
    }

    if (ensureBoundaryRouterConfigured() == false)
    {
      basics_log("Switchboard openWormhole boundary-router-unavailable containerID=%u port=%u proto=%u\n",
                 containerID,
                 unsigned(requestedWormhole.externalPort),
                 unsigned(requestedWormhole.layer4));
      return false;
    }

    SwitchboardPortal *portal = nullptr;
    const IPAddress& switchboardAddress = wormholeSwitchboardAddress(requestedWormhole);
    bool createdPortal = false;

    SwitchboardPortal query;
    query.address = switchboardAddress;
    query.port = requestedWormhole.externalPort;
    query.proto = requestedWormhole.layer4;
    query.isQuic = requestedWormhole.isQuic;

    if (auto it = portals.find(&query); it != portals.end())
    {
      portal = *it;
      applyPortalQuicCidStateFromWormhole(portal, requestedWormhole);
    }
    else
    {
      if (portalSlots.empty() || switchboardPortalCountWithinCapacity(portals.size() + 1) == false)
      {
        basics_log("Switchboard openWormhole portal capacity exhausted containerID=%u ifidx=%u capacity=%u\n",
                   containerID,
                   eth.ifidx,
                   unsigned(MAX_PORTALS));
        return false;
      }
      bool prefixAnnounced = false;
      for (const IPPrefix& prefix : announcingPrefixes)
      {
        if (prefix.containsAddress(switchboardAddress))
        {
          prefixAnnounced = true;
          break;
        }
      }

      if (prefixAnnounced == false && !retained)
      {
        basics_log("Switchboard openWormhole prefix-not-announced containerID=%u port=%u proto=%u announcing=%u\n",
                   containerID,
                   unsigned(requestedWormhole.externalPort),
                   unsigned(requestedWormhole.layer4),
                   unsigned(announcingPrefixes.size()));
        return false;
      }

      const uint32_t slot = retained ? retained->portalSlot : portalSlots.back();
      if (retained && std::find(portalSlots.begin(), portalSlots.end(), slot) == portalSlots.end())
        return false;
      portal = new SwitchboardPortal();
      portal->address = switchboardAddress;
      portal->port = requestedWormhole.externalPort;
      portal->proto = requestedWormhole.layer4;
      portal->isQuic = requestedWormhole.isQuic;
      portal->slot = slot;
      applyPortalQuicCidStateFromWormhole(portal, requestedWormhole);

      portals.insert(portal);
      (void)assignDeterministicPortalSlots();
      createdPortal = true;

      // The definition is published after the prepared ring and target maps,
      // by the same bounded reconciliation that gates the applied receipt.
    }

    if (retained && portal->slot != retained->portalSlot)
    {
      if (createdPortal)
      {
        portals.erase(portal);
        portalRings.erase(portal);
        delete portal;
        (void)assignDeterministicPortalSlots();
        syncPeerProgramRuntimeRouting(bpf_router);
        syncAllPeerProgramRuntimeRouting();
      }
      return false;
    }
    requestQuicCidReconciliation();

    switchboard_runtime::Wormhole *wormhole = new switchboard_runtime::Wormhole();
    wormhole->containerID = containerID;
    wormhole->port = requestedWormhole.containerPort;
    wormhole->proto = requestedWormhole.layer4;
    wormhole->userCapacity = requestedWormhole.userCapacity;
    wormhole->weight = serviceUserCapacityPlanningWeight(requestedWormhole.userCapacity);
    wormhole->ownerGeneration = ownerGeneration;
    wormhole->localOwner = localOwner;
    wormhole->definition = requestedWormhole;
    wormhole->portal = portal;

    if (validateWormholeTargetBinding(portal, wormhole, requestedWormhole) == false)
    {
      basics_log("Switchboard openWormhole failed target/egress admission validation ifidx=%u containerID=%u slot=%u port=%u proto=%u\n",
                 eth.ifidx,
                 containerID,
                 unsigned(portal->slot),
                 unsigned(portal->port),
                 unsigned(portal->proto));
      appendAttachLogf("Switchboard openWormhole failed target/egress admission validation ifidx=%u containerID=%u slot=%u port=%u proto=%u",
                       eth.ifidx,
                       containerID,
                       unsigned(portal->slot),
                       unsigned(portal->port),
                       unsigned(portal->proto));
      if (createdPortal)
      {
        portals.erase(portal);
        portalRings.erase(portal);
        delete portal;
        (void)assignDeterministicPortalSlots();
        syncPeerProgramRuntimeRouting(bpf_router);
        syncAllPeerProgramRuntimeRouting();
      }
      delete wormhole;
      return false;
    }

    wormholesByContainer.emplace(containerID, wormhole);
    portal->wormholes.insert(wormhole);

    if (generateRingForPortal(portal) == false)
    {
      basics_log("Switchboard openWormhole failed required cid_rings install ifidx=%u containerID=%u slot=%u port=%u proto=%u\n",
                 eth.ifidx,
                 containerID,
                 unsigned(portal->slot),
                 unsigned(portal->port),
                 unsigned(portal->proto));
      appendAttachLogf("Switchboard openWormhole failed required cid_rings install ifidx=%u containerID=%u slot=%u port=%u proto=%u",
                       eth.ifidx,
                       containerID,
                       unsigned(portal->slot),
                       unsigned(portal->port),
                       unsigned(portal->proto));
      closeWormhole(wormhole);
      return false;
    }

    if (createdPortal)
    {
      syncPeerProgramRuntimeRouting(bpf_router);
    }
    syncHostIngressPortalRouting();
    syncAllPeerProgramRuntimeRouting();
    return true;
  }

  SwitchboardWormholeOperationStatus openWormholes(uint32_t containerID,
                                                   const Vector<Wormhole>& wormholes)
  {
    SwitchboardWormholeDesiredState desired = {};
    desired.wormholes = wormholes;
    return openWormholes(containerID, desired);
  }

  SwitchboardWormholeOperationStatus openWormholes(uint32_t containerID,
                                                   const SwitchboardWormholeDesiredState& desired,
                                                   const SwitchboardLocalWormholeOwner& localOwner = {},
                                                   const Vector<RetainedWormholeEndpoint> *retained = nullptr)
  {
    appendAttachLogf("Switchboard openWormholes begin ifidx=%u containerID=%u requested=%u announcing=%u dpfx=%u",
                     eth.ifidx, containerID, unsigned(desired.wormholes.size()),
                     unsigned(announcingPrefixes.size()), unsigned(subnet.dpfx));
    if (containerID == 0 || !prodigyWormholeDesiredStateValid(desired))
      return SwitchboardWormholeOperationStatus::rejected;
    String desiredBytes = {};
    String desiredRevision = {};
    if (!prodigyEncodeWormholeDesiredState(desired, desiredBytes) ||
        !prodigyComputeWormholeDesiredStateRevision(containerID, desiredBytes, desiredRevision))
      return SwitchboardWormholeOperationStatus::rejected;
    if (retained)
    {
      if (!retainedWorkerWormholeOwners.contains(containerID) || retained->empty() ||
          retained->front().containerUUID != localOwner.containerUUID ||
          (localOwner.containerUUID && (!localOwner.incarnation || !localOwner.controlGeneration ||
            localOwner.controlConnection.expired() || std::memcmp(&subnet, &localOwner.subnet, sizeof(subnet)) != 0)) ||
          !ensureBoundaryRouterConfigured() || !retainedEndpointSetMatches(containerID, desired, desiredRevision, *retained))
        return SwitchboardWormholeOperationStatus::rejected;
    }
    bool restarted = false;
    if (localOwner.containerUUID)
    {
      if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
        for (const auto *endpoint : existing->second)
        {
          if (!endpoint || !endpoint->localOwner.containerUUID || endpoint->localOwner.sameRuntimeOwner(localOwner)) continue;
          // A normal restart presents a newer incarnation of the same
          // container. An unrelated or superseded owner cannot replace it.
          if (endpoint->localOwner.containerUUID != localOwner.containerUUID ||
              endpoint->localOwner.incarnation >= localOwner.incarnation ||
              std::memcmp(&subnet, &localOwner.subnet, sizeof(subnet)) != 0)
            return SwitchboardWormholeOperationStatus::rejected;
          restarted = true;
        }
    }
    if (auto applied = wormholeRevisionByContainer.find(containerID);
        !restarted && applied != wormholeRevisionByContainer.end() && applied->second.equals(desiredRevision))
      return SwitchboardWormholeOperationStatus::applied;
    if (!retained && !retainedWorkerWormholeOwners.empty())
      return SwitchboardWormholeOperationStatus::rejected;
    // A v1 refresh cannot revoke a recorded v2 retirement.  Keep the old
    // endpoint objects (and their established-flow target ownership) absent
    // from new-flow rings until the terminal lifecycle owner closes them.
    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
      for (const auto *wormhole : existing->second)
        if (wormhole != nullptr && wormhole->draining)
          return SwitchboardWormholeOperationStatus::rejected;

    // Once the process is replaced, a failed open must never roll the
    // routing projection back to its superseded owner.
    if (restarted) closeWormholesToContainer(containerID);
    SwitchboardWormholeDesiredState previous = {};
    SwitchboardLocalWormholeOwner previousOwner;
    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
    {
      for (const switchboard_runtime::Wormhole *wormhole : existing->second)
      {
        if (wormhole == nullptr) continue;
        previousOwner = wormhole->localOwner;
        previous.wormholes.push_back(wormhole->definition);
      }
    }
    if (!prodigyWormholeDesiredStateValid(previous)) return SwitchboardWormholeOperationStatus::rejected;
    String previousRevision = {};
    if (auto applied = wormholeRevisionByContainer.find(containerID); applied != wormholeRevisionByContainer.end())
      previousRevision = applied->second;
    if (previousRevision.empty())
    {
      String previousBytes = {};
      if (!prodigyEncodeWormholeDesiredState(previous, previousBytes) ||
          !prodigyComputeWormholeDesiredStateRevision(containerID, previousBytes, previousRevision))
        return SwitchboardWormholeOperationStatus::rejected;
    }

    auto openFrom = [&](const SwitchboardWormholeDesiredState& state, const Wormhole& wormhole,
                        const SwitchboardLocalWormholeOwner& owner) -> bool {
      const auto *saved = retained && &state == &desired ? matchingRetainedEndpoint(*retained, containerID, wormhole) : nullptr;
      return openWormhole(containerID, wormhole, owner, saved);
    };

    const SwitchboardWormholeOperationStatus status = switchboardReplaceWormholesTransaction(
        previous.wormholes, desired.wormholes,
        [&](const Wormhole& wormhole) -> bool { return openFrom(desired, wormhole, localOwner); },
        [&](const Wormhole& wormhole) -> bool { return openFrom(previous, wormhole, previousOwner); },
        [&]() -> void { closeWormholesToContainer(containerID); });
    if (status != SwitchboardWormholeOperationStatus::applied)
    {
      if (status == SwitchboardWormholeOperationStatus::rejected && !previous.wormholes.empty())
        wormholeRevisionByContainer.insert_or_assign(containerID, std::move(previousRevision));
      if (status == SwitchboardWormholeOperationStatus::rollbackFailed)
        basics_log("Switchboard openWormholes rollback failed containerID=%u previous=%u ifidx=%u\n",
                   containerID, unsigned(previous.wormholes.size()), eth.ifidx);
      return status;
    }
    wormholeRevisionByContainer.insert_or_assign(containerID, std::move(desiredRevision));
    noteRuntimeContainerAccounted(containerID);
    if (retained && retainedWorkerWormholeOwners.erase(containerID) && retainedWorkerWormholeOwners.empty())
    {
      syncBoundaryMaps();
      // The normal reconciliation waits for the complete prepared rings
      // before publishing. Until then the inherited maps remain in service.
      requestRuntimeRoutingReconciliation();
    }
    appendAttachLogf("Switchboard openWormholes done ifidx=%u containerID=%u requested=%u",
                     eth.ifidx, containerID, unsigned(desired.wormholes.size()));
    return SwitchboardWormholeOperationStatus::applied;
  }

  bool openWhitehole(uint32_t containerID, const Whitehole& whitehole)
  {
    if (ensureBoundaryRouterConfigured() == false)
    {
      return false;
    }

    portal_definition key = {};
    switchboard_whitehole_binding binding = {};
    if (switchboardBuildWhiteholeBinding(whitehole, containerID, subnet, key, binding) == false)
    {
      return false;
    }

    bool prefixAnnounced = false;
    for (const IPPrefix& prefix : announcingPrefixes)
    {
      if (prefix.containsAddress(whitehole.address))
      {
        prefixAnnounced = true;
        break;
      }
    }

    if (prefixAnnounced == false)
    {
      return false;
    }

    switchboard_runtime::Whitehole *tracked = new switchboard_runtime::Whitehole();
    tracked->containerID = containerID;
    tracked->address = whitehole.address;
    tracked->port = whitehole.sourcePort;
    tracked->proto = switchboardTransportProtocol(whitehole.transport);
    tracked->nonce = whitehole.bindingNonce;
    whiteholesByContainer.emplace(containerID, tracked);
    syncWhiteholeBindingsMap();
    return true;
  }

  void openWhiteholes(uint32_t containerID, const Vector<Whitehole>& whiteholes)
  {
    if (whiteholesByContainer.contains(containerID))
    {
      closeWhiteholesToContainer(containerID);
    }

    for (const Whitehole& whitehole : whiteholes)
    {
      if (whitehole.hasAddress == false || whitehole.sourcePort == 0 || whitehole.bindingNonce == 0)
      {
        continue;
      }

      (void)openWhitehole(containerID, whitehole);
    }
  }
};

template <typename S>
static void serialize(S&& serializer, Switchboard::RetainedWormholeEndpoint& row)
{
  serializer.value16b(row.containerUUID);
  serializer.value4b(row.containerID);
  serializer.value4b(row.portalSlot);
  serializer.value1b(row.datacenterFragment);
  serializer.value1b(row.protocol);
  serializer.value2b(row.containerPort);
  serializer.value2b(row.externalPort);
  serializer.object(row.externalAddress);
  serializer.text1b(row.revision, 64);
  serializer.value8b(row.ownerGeneration);
  for (auto& id : row.mapIDs) serializer.value4b(id);
  serializer.container(row.quicDecryptMapIDs, Switchboard::RetainedWormholeEndpoint::maximumDecryptMaps,
      [](auto& nested, auto& id) { nested.value4b(id); });
}


#undef appendCurrentXDPState
#undef appendAttachLogf
#undef appendAttachLog
