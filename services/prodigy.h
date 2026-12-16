// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <optional>

#include <services/hash.h>
#include <types/types.containers.h>

#define nShardsPerStatefulApplication 1024

constexpr static uint8_t meshServiceGroupBits = 10;
constexpr static uint16_t nStatefulServiceGroupSlots = uint16_t(1u << meshServiceGroupBits);
static_assert(nShardsPerStatefulApplication == nStatefulServiceGroupSlots);

// MeshServices stores (group + 1) in the group bits: 0 means "no group" and
// the all-ones value is the whole-service prefix.  Only groups whose encoding
// is neither of those reserved values exist, so a stateful deployment can
// never own more than this many shard groups.
constexpr static uint32_t maxStatefulShardGroups = (1u << meshServiceGroupBits) - 2u;
// The last group (max - 1) encodes as max, one below the prefix value; one
// more group would encode as the prefix itself.
static_assert(maxStatefulShardGroups + 1u == (1u << meshServiceGroupBits) - 1u,
              "the whole-service prefix value must stay reserved above the last shard group");
static_assert(maxStatefulShardGroups <= nStatefulServiceGroupSlots,
              "every shard group must be able to own at least one service slot");

// Every generic stateful shard group is exactly this many replicas.
constexpr static uint32_t statefulShardGroupReplicaCount = 3u;
// The largest horizontal base a stateful deployment may declare or reach.
constexpr static uint32_t maxStatefulHorizontalInstances = maxStatefulShardGroups * statefulShardGroupReplicaCount;
static_assert(maxStatefulHorizontalInstances == 3066u);

static uint32_t jump_consistent_hash(uint8_t *key, uint64_t keySize, uint32_t nBuckets)
{
  if (nBuckets == 0)
  {
    return 0;
  }

  // Shard routing must stay stable across threads, brains, and processes.
  uint64_t keyHash = Hasher::hash<Hasher::SeedPolicy::global_shared>(key, keySize);

  int64_t b = -1;
  int64_t j = 0;

  while (j < int64_t(nBuckets))
  {
    b = j;
    keyHash = keyHash * 2'862'933'555'777'941'757ULL + 1;
    j = (b + 1) * (double(1LL << 31) / double((keyHash >> 33) + 1));
  }

  // 0 <= b < nBuckets, so the bucket always fits the uint32_t bucket count.
  return uint32_t(b);
}

static uint16_t jump_consistent_hash(uint8_t *key, uint64_t keySize)
{
  // The bucket is below nStatefulServiceGroupSlots, which itself fits uint16_t.
  static_assert(uint32_t(nStatefulServiceGroupSlots) - 1u <= UINT16_MAX);
  return uint16_t(jump_consistent_hash(key, keySize, nStatefulServiceGroupSlots));
}

static uint32_t statefulServiceGroupOwnerForSlot(uint16_t slot, uint32_t nShardGroups)
{
  return jump_consistent_hash(reinterpret_cast<uint8_t *>(&slot), sizeof(slot), nShardGroups);
}

template <typename Consumer>
static void forEachStatefulServiceSlotOwnedByGroup(uint32_t shardGroup, uint32_t nShardGroups, Consumer&& consumer)
{
  // A cardinality the mesh encoding cannot express owns no slots.
  if (nShardGroups == 0 || nShardGroups > maxStatefulShardGroups || shardGroup >= nShardGroups)
  {
    return;
  }

  for (uint32_t slot = 0; slot < nStatefulServiceGroupSlots; ++slot)
  {
    uint16_t shardSlot = uint16_t(slot);
    if (statefulServiceGroupOwnerForSlot(shardSlot, nShardGroups) == shardGroup)
    {
      consumer(shardSlot);
    }
  }
}

class MeshServices {
private:

  constexpr static uint64_t groupBitmask = (1ull << meshServiceGroupBits) - 1;
  static_assert(uint64_t(maxStatefulShardGroups) + 1u == groupBitmask,
                "the whole-service prefix value must stay reserved above the last shard group");

public:

  static consteval uint64_t generateStatelessService(uint16_t applicationID, uint8_t serviceID)
  {
    return uint64_t(applicationID) << 48 | uint64_t(serviceID) << 40;
  }

  // constexpr, not consteval: Mothership and Brain derive every stateful
  // plan's role prefixes from its runtime application ID.
  static constexpr uint64_t generateStatefulService(uint16_t applicationID, uint8_t serviceID)
  {
    return uint64_t(applicationID) << 48 | uint64_t(serviceID) << 40 | groupBitmask;
  }

  static uint16_t getGroup(uint64_t service)
  {
    return static_cast<uint16_t>(service & groupBitmask) - 1;
  }

  static bool isPrefix(uint64_t service)
  {
    return (groupBitmask == static_cast<uint16_t>(service & groupBitmask));
  }

  static bool isShard(uint64_t service)
  {
    return isPrefix(service) == false && static_cast<uint16_t>(service & groupBitmask) > 0;
  }

  static uint64_t convertShardToPrefix(uint64_t shard)
  {
    return shard | groupBitmask;
  }

  static bool prefixContainsShard(uint64_t prefix, uint64_t service)
  {
    return prefix == convertShardToPrefix(service);
  }

  // A group the encoding cannot express yields 0 (no service) rather than
  // aliasing the whole-service prefix or spilling into the service bits.
  static uint64_t constrainPrefixToGroup(uint64_t prefix, uint32_t group)
  {
    if (group >= maxStatefulShardGroups)
    {
      return 0;
    }

    prefix &= ~groupBitmask;
    return prefix | (uint64_t(group) + 1u);
  }
};

// The one role numbering every stateful application uses.  Deployment plans
// never carry role prefixes: Mothership and Brain derive each as
// MeshServices::generateStatefulService(applicationID, role).  Every stateful
// application takes clients, has siblings and seeds; sharding exists only
// without neverShard.
namespace MeshStatefulRole {
constexpr uint8_t clients = 1;
constexpr uint8_t siblings = 2;
constexpr uint8_t cousins = 3;
constexpr uint8_t seeding = 4;
constexpr uint8_t sharding = 5;
} // namespace MeshStatefulRole

namespace MeshRegistry {
namespace Brain {
constexpr uint16_t applicationID = 0;
} // namespace Brain

namespace DNS {
constexpr uint16_t applicationID = 1;
constexpr uint64_t resolver = MeshServices::generateStatelessService(applicationID, 1);
} // namespace DNS

// A supplied manifest replaces the standalone compatibility export. The
// export is generated from the application owner's manifest. Copy it byte
// for byte when updating the compatibility baseline. Never edit it by hand.
// The manifest is a repeatable include without an include guard. Each
// application precedes its roles. Only declared roles become legacy keys.
#ifdef PRODIGY_MESH_PRESET_MANIFEST
#define PRODIGY_MESH_ACTIVE_PRESETS PRODIGY_MESH_PRESET_MANIFEST
#else
#define PRODIGY_MESH_ACTIVE_PRESETS "mesh.presets.compat.inc"
#endif

// A repeated identifier or numeric reservation must fail at compile time,
// before a map insertion could silently overwrite an earlier reservation.
template <uint16_t> struct ReservedApplicationID;
#define PRODIGY_MESH_APPLICATION(app, id) \
  static_assert((id) > DNS::applicationID && (id) <= UINT16_MAX); \
  template <> struct ReservedApplicationID<id> {}; \
  namespace app { constexpr uint16_t applicationID = id; }
#define PRODIGY_MESH_ROLE(app, role) \
  namespace app { \
  constexpr uint64_t role = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::role); \
  }
// The baseline probe is an operation identity. It does not reserve a mesh
// name or publish a service. Mesh-only manifests inherit the standalone ID.
#define PRODIGY_BASELINE_PROBE(id) \
  static_assert((id) > DNS::applicationID && (id) <= UINT16_MAX); \
  constexpr uint16_t sourceBaselineProbeID{id};
#include PRODIGY_MESH_ACTIVE_PRESETS
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
// A mesh-only manifest inherits the codec's fallback ID without setting
// aside an application number in its own allocation space.
#ifdef PRODIGY_BASELINE_PROBE_PRESENT
// Only an explicitly selected probe must be disjoint from mesh presets.
// Reuse the manifest's duplicate-ID check without publishing a probe name.
template <> struct ReservedApplicationID<sourceBaselineProbeID> {};
constexpr bool sourceBaselineProbeDeclared = true;
#else
constexpr bool sourceBaselineProbeDeclared = false;
#define PRODIGY_MESH_APPLICATION(app, id)
#define PRODIGY_MESH_ROLE(app, role)
#include "mesh.presets.compat.inc"
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
#endif
#undef PRODIGY_BASELINE_PROBE_PRESENT
#undef PRODIGY_BASELINE_PROBE

static inline uint16_t getGroup(uint64_t service)
{
  return MeshServices::getGroup(service);
}

static inline bool prefixContains(uint64_t prefix, uint64_t service)
{
  return MeshServices::prefixContainsShard(prefix, service);
}

static inline bytell_hash_map<String, uint64_t> serviceMappings = [](void) -> auto {
  bytell_hash_map<String, uint64_t> mappings;

  mappings["MeshRegistry::DNS::resolver"] = DNS::resolver;

#define PRODIGY_MESH_APPLICATION(app, id)
#define PRODIGY_MESH_ROLE(app, role) mappings["MeshRegistry::" #app "::" #role] = app::role;
#include PRODIGY_MESH_ACTIVE_PRESETS
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION

  return mappings;
}();

static inline bytell_hash_map<String, uint16_t> applicationIDMappings = [](void) -> auto {
  bytell_hash_map<String, uint16_t> mappings;
  mappings["DNS"_ctv] = DNS::applicationID;
#define PRODIGY_MESH_APPLICATION(app, id) mappings[#app] = app::applicationID;
#define PRODIGY_MESH_ROLE(app, role)
#include PRODIGY_MESH_ACTIVE_PRESETS
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
#undef PRODIGY_MESH_ACTIVE_PRESETS
  return mappings;
}();

// A missing preset must never match an application, including ID zero.
static inline std::optional<uint16_t> presetApplicationID(const String& name)
{
  const auto entry = applicationIDMappings.find(name);
  if (entry == applicationIDMappings.end()) return std::nullopt;
  return entry->second;
}

static inline bytell_hash_map<uint16_t, String> applicationNameMappings = [](void) -> auto {
  bytell_hash_map<uint16_t, String> mappings;
  for (const auto& [name, id] : applicationIDMappings) mappings.emplace(id, name);
  return mappings;
}();
} // namespace MeshRegistry
