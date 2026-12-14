#pragma once

#include <cstdint>
#include <services/prodigy.h>

// The current shard-group count of a stateful deployment, sent to one member.
// The Brain sends it to every existing member before it launches a new group,
// and again whenever a member reaches runtime readiness. The count only grows
// within a deployment; a member ignores a count it already holds. Slot
// ownership, copying and data deletion belong to the database.
struct StatefulShardGroups {
  uint8_t version = 1;
  uint64_t deploymentID = 0;
  // The recipient member's own group.
  uint32_t shardGroup = 0;
  uint32_t groups = 0;

  bool operator==(const StatefulShardGroups&) const = default;
};

inline constexpr uint8_t prodigyStatefulShardGroupsVersion = 1;
// version(1) deploymentID(8) shardGroup(4) groups(4)
inline constexpr uint32_t prodigyStatefulShardGroupsWireBytes = 17;

template <typename S>
static void serialize(S&& s, StatefulShardGroups& f)
{
  s.value1b(f.version);
  s.value8b(f.deploymentID);
  s.value4b(f.shardGroup);
  s.value4b(f.groups);
}

static inline bool prodigyStatefulShardGroupsValid(const StatefulShardGroups& f)
{
  return f.version == prodigyStatefulShardGroupsVersion && f.deploymentID && f.groups &&
      f.groups <= maxStatefulShardGroups && f.shardGroup < f.groups;
}

// The member-facing form, which the Neuron builds from the frame above
// after matching its deploymentID to the recipient. The Neuron sends it only
// to that member, so it carries no application or deployment number.
struct StatefulShardGroupsNotice {
  uint8_t version = 2;
  // The recipient member's own group.
  uint32_t shardGroup = 0;
  uint32_t groups = 0;

  bool operator==(const StatefulShardGroupsNotice&) const = default;
};

inline constexpr uint8_t prodigyStatefulShardGroupsNoticeVersion = 2;
// version(1) shardGroup(4) groups(4)
inline constexpr uint32_t prodigyStatefulShardGroupsNoticeWireBytes = 9;

template <typename S>
static void serialize(S&& s, StatefulShardGroupsNotice& f)
{
  s.value1b(f.version);
  s.value4b(f.shardGroup);
  s.value4b(f.groups);
}

static inline bool prodigyStatefulShardGroupsNoticeValid(const StatefulShardGroupsNotice& f)
{
  return f.version == prodigyStatefulShardGroupsNoticeVersion && f.groups &&
      f.groups <= maxStatefulShardGroups && f.shardGroup < f.groups;
}
