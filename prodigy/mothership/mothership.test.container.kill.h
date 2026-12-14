#pragma once

#include <cstdint>
#include <string_view>

#include <prodigy/types.h>
#include <prodigy/mothership/mothership.deployment.selector.h>

// Typed request for `faultTestCluster <cluster> kill <machine> <target> [signal]`.
// It names one container on one admitted test-cluster machine and one signal.
// The fault is pure disruption: the provider signals that container's init
// process and does nothing else. The Neuron owns recovery.
enum class MothershipTestContainerKillSignal : uint8_t
{
  kill = 0,
  term = 1
};

struct MothershipTestContainerKillRequest {
  uint32_t machineIndex = 0;
  // Exactly one target form is set: an exact container UUID, or a stateful
  // member selector `<NAME[@VERSION]|deploymentID>/shardGroup` resolved
  // against the machine. A named deployment leaves deploymentID 0 until
  // Mothership resolves it on the cluster.
  uint128_t containerUUID = 0;
  MothershipDeploymentSelector deployment;
  uint64_t deploymentID = 0;
  uint32_t shardGroup = 0;
  bool bySelector = false;
  MothershipTestContainerKillSignal signal = MothershipTestContainerKillSignal::kill;
};

static inline const char *mothershipTestContainerKillSignalName(MothershipTestContainerKillSignal signal)
{
  return signal == MothershipTestContainerKillSignal::term ? "TERM" : "KILL";
}

static inline bool mothershipParseTestContainerKillDecimal(std::string_view text, uint64_t maximum, uint64_t& value)
{
  value = 0;
  if (text.empty() || text.size() > 20 || (text.size() > 1 && text[0] == '0')) return false;
  for (char c : text)
  {
    if (c < '0' || c > '9') return false;
    const uint64_t digit = uint64_t(c - '0');
    if (digit > maximum || value > (maximum - digit) / 10) return false;
    value = value * 10 + digit;
  }
  return true;
}

static inline bool mothershipParseTestContainerKillUUID(std::string_view text, uint128_t& uuid)
{
  uuid = 0;
  if (text.size() < 3 || text.size() > 34 || text[0] != '0' || text[1] != 'x') return false;
  for (size_t index = 2; index < text.size(); ++index)
  {
    const char c = text[index];
    uint128_t nibble = 0;
    if (c >= '0' && c <= '9') nibble = uint128_t(c - '0');
    else if (c >= 'a' && c <= 'f') nibble = uint128_t(c - 'a' + 10);
    else return false;
    uuid = (uuid << 4) | nibble;
  }
  return uuid != 0;
}

// Validates every operator-supplied field before Mothership touches the
// cluster. machineCount bounds the provider index.
static inline bool mothershipParseTestContainerKillRequest(std::string_view machineText,
                                                           std::string_view targetText,
                                                           std::string_view signalText,
                                                           uint32_t machineCount,
                                                           MothershipTestContainerKillRequest& request,
                                                           String& failure)
{
  request = {};
  uint64_t machineIndex = 0;
  if (machineCount == 0 || !mothershipParseTestContainerKillDecimal(machineText, machineCount, machineIndex) ||
      machineIndex == 0)
  {
    failure.assign("kill requires one admitted machine index"_ctv);
    return false;
  }
  request.machineIndex = uint32_t(machineIndex);

  if (signalText.empty() || signalText == "KILL" || signalText == "SIGKILL")
    request.signal = MothershipTestContainerKillSignal::kill;
  else if (signalText == "TERM" || signalText == "SIGTERM")
    request.signal = MothershipTestContainerKillSignal::term;
  else
  {
    failure.assign("kill signal must be KILL or TERM"_ctv);
    return false;
  }

  if (const size_t slash = targetText.find('/'); slash != std::string_view::npos)
  {
    uint64_t shardGroup = 0;
    String selectorFailure = {};
    if (!mothershipParseDeploymentSelector(targetText.substr(0, slash), request.deployment, selectorFailure) ||
        (request.deployment.deploymentID != 0 && (request.deployment.deploymentID >> 48) == 0) ||
        !mothershipParseTestContainerKillDecimal(targetText.substr(slash + 1), UINT32_MAX - 1, shardGroup))
    {
      request.deployment = {};
      failure.assign("kill selector must be NAME/shardGroup, NAME@VERSION/shardGroup or deploymentID/shardGroup"_ctv);
      return false;
    }
    request.bySelector = true;
    request.deploymentID = request.deployment.deploymentID;
    request.shardGroup = uint32_t(shardGroup);
    return true;
  }
  if (!mothershipParseTestContainerKillUUID(targetText, request.containerUUID))
  {
    failure.assign("kill target must be a 0x container UUID or <NAME[@VERSION]|deploymentID>/shardGroup"_ctv);
    return false;
  }
  return true;
}

// Proves an exact container UUID is placed on the named machine in the live
// cluster report. Mothership never signals a container it cannot place.
static inline bool mothershipTestContainerKillUUIDOnMachine(const ClusterStatusReport& report, uint128_t machineUUID,
                                                            uint128_t containerUUID, String& failure)
{
  uint32_t machines = 0;
  bool placed = false;
  for (const MachineStatusReport& machine : report.machineReports)
  {
    uint128_t uuid = 0;
    if (!mothershipParseTestContainerKillUUID(std::string_view(reinterpret_cast<const char *>(machine.machineUUID.data()), machine.machineUUID.size()), uuid) ||
        uuid != machineUUID) continue;
    machines += 1;
    for (const String& container : machine.deployedContainers)
    {
      uint128_t candidate = 0;
      if (mothershipParseTestContainerKillUUID(std::string_view(reinterpret_cast<const char *>(container.data()), container.size()), candidate) &&
          candidate == containerUUID) placed = true;
    }
  }
  if (machines != 1 || !placed)
  {
    failure.assign("kill target container is not placed on the named machine"_ctv);
    return false;
  }
  return true;
}

// Resolves a stateful member selector to the one member of that shard group
// on the named machine.
static inline bool mothershipResolveTestContainerKillSelector(const DeploymentIdentityReport& identity,
                                                              const MothershipTestContainerKillRequest& request,
                                                              uint128_t clusterUUID, uint128_t machineUUID,
                                                              uint128_t& containerUUID, String& failure)
{
  containerUUID = 0;
  if (!identity.found || !identity.isStateful || identity.deploymentID != request.deploymentID ||
      identity.clusterUUID != clusterUUID)
  {
    failure.assign("kill selector does not name a live stateful deployment"_ctv);
    return false;
  }
  uint32_t matches = 0;
  for (const DeploymentIdentityStatefulMember& member : identity.statefulRuntimeCohort)
  {
    if (member.shardGroup != request.shardGroup || member.machineUUID != machineUUID || member.containerUUID == 0) continue;
    matches += 1;
    containerUUID = member.containerUUID;
  }
  if (matches != 1)
  {
    containerUUID = 0;
    failure.assign("kill selector does not resolve to exactly one member on the named machine"_ctv);
    return false;
  }
  return true;
}

// The provider receives only the workspace, the machine index, the decimal
// container UUID and the signal name.
static inline void mothershipBuildTestContainerKillProviderArguments(const String& workspaceRoot,
                                                                     const MothershipTestContainerKillRequest& request,
                                                                     uint128_t containerUUID,
                                                                     Vector<String>& arguments)
{
  arguments.clear();
  arguments.emplace_back("--fault-kill"_ctv);
  arguments.push_back(workspaceRoot);
  arguments.emplace_back();
  arguments.back().assignItoa(request.machineIndex);
  arguments.emplace_back();
  arguments.back().assignItoa(containerUUID);
  arguments.emplace_back();
  arguments.back().assign(mothershipTestContainerKillSignalName(request.signal));
}
