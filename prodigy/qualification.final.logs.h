#pragma once

#if defined(PRODIGY_QUALIFY_FINAL_LOGS) && PRODIGY_QUALIFY_FINAL_LOGS

#include <cstdint>

// One exact surviving cohort. A reply confirms only that its stop commands
// were queued. Terminal process and output evidence is collected separately.
struct ProdigyQualifyFinalLogs {
  struct Member {
    uint128_t uuid = 0;
    uint128_t machineUUID = 0;
    uint32_t pid = 0;
    uint64_t birth = 0;
    bool operator==(const Member&) const = default;
  };

  static constexpr uint32_t wireBytes = 4 + 16 + 8 + 3 * (16 + 16 + 4 + 8) + 1;
  // Preserve the Truth-only v1 wire contract. Older receivers reject Pulse.
  static constexpr uint32_t truthVersion = 1, pulseVersion = 2;
  uint32_t version = truthVersion;
  bool pulse() const { return version == pulseVersion; }
  uint128_t clusterUUID = 0;
  uint64_t deploymentID = 0;
  Member members[3] = {};
  uint8_t dispatched = 0;
  bool operator==(const ProdigyQualifyFinalLogs&) const = default;

  bool validRequest() const
  {
    if ((version != truthVersion && !pulse()) || !clusterUUID || !deploymentID || dispatched) return false;
    for (const auto& member : members)
    {
      if (!member.uuid || !member.machineUUID || !member.pid || member.pid > INT32_MAX || !member.birth) return false;
      for (const auto& other : members)
        if (&other != &member && (other.uuid == member.uuid || other.machineUUID == member.machineUUID)) return false;
    }
    return true;
  }

  bool matchesDispatch(const ProdigyQualifyFinalLogs& request) const
  {
    if (!request.validRequest()) return false;
    auto expected = request;
    expected.dispatched = true;
    return *this == expected;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyQualifyFinalLogs& frame)
{
  serializer.value4b(frame.version);
  serializer.value16b(frame.clusterUUID);
  serializer.value8b(frame.deploymentID);
  for (auto& member : frame.members)
  {
    serializer.value16b(member.uuid);
    serializer.value16b(member.machineUUID);
    serializer.value4b(member.pid);
    serializer.value8b(member.birth);
  }
  serializer.value1b(frame.dispatched);
}
#endif
