#pragma once

#include <fcntl.h> /* Definition of O_* and S_* constants */
#include <deque>
#include <grp.h>
#include <services/debug.h>
#include <linux/sched.h> /* Definition of struct clone_args */
#include <linux/magic.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <mntent.h>
#include <sched.h> /* Definition of CLONE_* constants */
#include <simdjson.h>
#include <sys/syscall.h> /* Definition of SYS_* constants */
#include <unistd.h>
#include <signal.h>
#include <sys/capability.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <seccomp.h>
#include <sys/sysmacros.h>
#include <spawn.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <future>
#include <optional>
#include <limits>
#include <string>

#include <ebpf/common/structs.h>
#include <services/memfd.h>
#include <prodigy/application.container.privileges.h>
#include <prodigy/build.identity.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/container.contract.h>
#include <prodigy/container.inplace.update.h>
#include <prodigy/runtime.trace.h>
#include <prodigy/container.mesh.identity.h>
#include <prodigy/container.root.files.h>
#include <prodigy/declared.network.policy.h>
#include <switchboard/common/public.destination.h>
#include <prodigy/machine.hardware.h>
#include <prodigy/wire.h>
#include <prodigy/container.retirement.h>
#include <prodigy/child.process.signal.h>
#include <prodigy/command.capture.h>

#include <prodigy/neuron/container.btrfs.grow.h>
#include <prodigy/neuron/startup.failure.h>
#include <prodigy/neuron/container.memory.limit.h>
#include <prodigy/neuron/container.cpu.quota.h>
#include <prodigy/neuron/resize.adoption.h>
#include <prodigy/neuron/container.storage.layout.h>
#include <prodigy/neuron/container.storage.ownership.h>
#include <prodigy/neuron/container.receive.h>
#include <prodigy/neuron/container.inplace.root.h>
#include <prodigy/neuron/container.default.route.mtu.h>
#include <prodigy/neuron/container.whitehole.addresses.h>
#include <switchboard/overlay.route.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/whitehole.route.h>
#include <switchboard/container.tcp.flow.route.h>
#include <switchboard/container.link.ingress.retention.h>

#define nReservedCores prodigyNeuronReservedLogicalCores
constexpr static int containerStartupFailureExitCode = 125;
constexpr static int containerExecInheritedFDMinimum = 64;
constexpr static auto containerNeuronListenerFDEnvironment = "PRODIGY_NEURON_LISTENER_FD"_ctv;
constexpr static int64_t failedContainerArtifactRetentionMs = 24LL * 60LL * 60LL * 1000LL;
constexpr static int64_t failedContainerArtifactCleanupIntervalMs = 3LL * 60LL * 60LL * 1000LL;

static inline bool prodigyResolveContainerRouterBPFPath(
    ContainerNetworkAccess networkAccess,
    bool ingress,
    String& path,
    String *failureReport = nullptr)
{
  path.clear();

  String executablePath = {};
  if (prodigyResolveCurrentExecutablePath(executablePath) == false)
  {
    if (failureReport)
    {
      failureReport->assign("unable to resolve executable path for bundled container router BPF object"_ctv);
    }
    return false;
  }

  prodigyDirname(executablePath, path);
  if (path.size() > 0 && path[path.size() - 1] != '/')
  {
    path.append('/');
  }

  const bool declared = networkAccess == ContainerNetworkAccess::declaredOnly;
  const char *filename = ingress
                             ? (declared ? "container.ingress.router.declared.ebpf.o"
                                         : "container.ingress.router.ebpf.o")
                             : (declared ? "container.egress.router.declared.ebpf.o"
                                         : "container.egress.router.ebpf.o");
  path.append(filename);

  if (prodigyFileReadable(path))
  {
    return true;
  }

  if (failureReport)
  {
    failureReport->snprintf<"bundled container router BPF object is not readable: {}"_ctv>(path);
  }
  path.clear();
  return false;
}

static inline bool prodigyClearInheritedContainerEnvironment(void)
{
  return clearenv() == 0;
}

static inline uint16_t prodigyContainerReservedCoreCount(uint32_t lcoreCount)
{
  return uint16_t(prodigyNeuronReservedLogicalCoreCount(lcoreCount));
}

struct ProdigyLinuxCPUList {
  std::array<uint8_t, 256> contains = {};
  uint16_t count = 0;
  uint16_t maxPlusOne = 0;
};

static inline bool prodigyParseLinuxCPUList(
    const String& input,
    ProdigyLinuxCPUList& parsed)
{
  parsed = {};
  uint64_t begin = 0;
  uint64_t end = input.size();
  while (begin < end &&
         std::isspace(static_cast<unsigned char>(input[begin])))
  {
    begin += 1;
  }
  while (end > begin &&
         std::isspace(static_cast<unsigned char>(input[end - 1])))
  {
    end -= 1;
  }
  if (begin == end)
  {
    return false;
  }

  uint64_t cursor = begin;
  int32_t previousEnd = -1;
  auto parseCPU = [&](uint16_t& cpu) -> bool {
    if (cursor >= end ||
        std::isdigit(static_cast<unsigned char>(input[cursor])) == 0)
    {
      return false;
    }
    uint32_t value = 0;
    do
    {
      value = (value * 10) + uint32_t(input[cursor] - '0');
      if (value > 255)
      {
        return false;
      }
      cursor += 1;
    } while (cursor < end &&
             std::isdigit(static_cast<unsigned char>(input[cursor])));
    cpu = uint16_t(value);
    return true;
  };

  while (cursor < end)
  {
    uint16_t first = 0;
    uint16_t last = 0;
    if (parseCPU(first) == false)
    {
      return false;
    }
    last = first;
    if (cursor < end && input[cursor] == '-')
    {
      cursor += 1;
      if (parseCPU(last) == false || last < first)
      {
        return false;
      }
    }
    if (int32_t(first) <= previousEnd)
    {
      return false;
    }
    for (uint16_t cpu = first;; cpu += 1)
    {
      parsed.contains[cpu] = 1;
      parsed.count += 1;
      if (cpu == last)
      {
        break;
      }
    }
    parsed.maxPlusOne = uint16_t(last + 1);
    previousEnd = last;
    if (cursor == end)
    {
      break;
    }
    if (input[cursor] != ',')
    {
      return false;
    }
    cursor += 1;
    if (cursor == end)
    {
      return false;
    }
  }
  return parsed.count != 0;
}

// A partition removes its exclusive CPUs from the parent's effective set.
// Reclaim only our own partition's kernel-reported exclusive CPUs on restart.
static inline bool prodigyContainerCPUDiscovery(
    const String& rootEffective, const String& partitionState,
    const String& exclusiveEffective, const String& onlineCPUs, ProdigyLinuxCPUList& result)
{
  ProdigyLinuxCPUList online = {};
  if (!prodigyParseLinuxCPUList(rootEffective, result) ||
      !prodigyParseLinuxCPUList(onlineCPUs, online)) return false;
  uint64_t first = 0, last = partitionState.size();
  while (first < last && std::isspace(static_cast<unsigned char>(partitionState[first]))) ++first;
  while (last > first && std::isspace(static_cast<unsigned char>(partitionState[last - 1]))) --last;
  const auto matches = [&](const char *value) {
    const size_t length = std::strlen(value);
    return last - first == length && std::memcmp(partitionState.data() + first, value, length) == 0;
  };
  if (matches("member")) return true;
  if (!matches("root") && !matches("isolated")) return false;
  ProdigyLinuxCPUList owned = {};
  if (!prodigyParseLinuxCPUList(exclusiveEffective, owned)) return false;
  for (uint16_t cpu = 0; cpu < 256; ++cpu)
  {
    if (owned.contains[cpu] && online.contains[cpu] && !result.contains[cpu])
    {
      result.contains[cpu] = 1;
      ++result.count;
      if (result.maxPlusOne < cpu + 1) result.maxPlusOne = cpu + 1;
    }
  }
  return true;
}

static inline bool prodigyFormatLinuxCPUList(
    const ProdigyLinuxCPUList& cpus,
    String& output)
{
  output.clear();
  for (uint16_t first = 0; first < 256;)
  {
    if (cpus.contains[first] == 0)
    {
      first += 1;
      continue;
    }
    uint16_t last = first;
    while (last < 255 && cpus.contains[last + 1])
    {
      last += 1;
    }
    if (output.size())
    {
      output.append(',');
    }
    String number = {};
    number.assignItoa(first);
    output.append(number);
    if (last != first)
    {
      output.append('-');
      number.assignItoa(last);
      output.append(number);
    }
    if (last == 255)
    {
      break;
    }
    first = uint16_t(last + 1);
  }
  return output.size() != 0;
}

static inline bool prodigyCgroupWriteComplete(int written, uint64_t expected)
{
  return written >= 0 && uint64_t(written) == expected;
}

static inline bool prodigyTestClusterOvercommitsCPUs()
{
  const char *devMode = getenv("PRODIGY_DEV_MODE");
  const char *overcommit = getenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS");
  return devMode && devMode[0] == '1' && devMode[1] == '\0' &&
         overcommit && overcommit[0] == '1' && overcommit[1] == '\0';
}

static inline bool prodigySharedCPUQuotaText(const ApplicationConfig& config, String& value)
{
  if (applicationUsesSharedCPUs(config) == false)
  {
    return false;
  }

  uint64_t requestedMillis = applicationRequestedCPUMillis(config);
  if (requestedMillis == 0)
  {
    return false;
  }

  value.assign(prodigySharedCPUQuotaString(requestedMillis));
  return true;
}

static inline bool prodigyResolveRestoredLogicalCores(
    const String& configured,
    const String& effective,
    uint16_t requested,
    uint16_t *logicalCores,
    uint64_t logicalCoreCapacity)
{
  if (requested == 0 || logicalCores == nullptr || requested > logicalCoreCapacity)
  {
    return false;
  }

  ProdigyLinuxCPUList parsed = {};
  if ((prodigyParseLinuxCPUList(configured, parsed) == false || parsed.count < requested) &&
      (prodigyParseLinuxCPUList(effective, parsed) == false || parsed.count < requested))
  {
    return false;
  }

  uint16_t assigned = 0;
  for (uint16_t cpu = 0; cpu < parsed.contains.size() && assigned < requested; ++cpu)
  {
    if (parsed.contains[cpu])
    {
      logicalCores[assigned++] = cpu;
    }
  }
  return assigned == requested;
}

static inline bool prodigyParseFirstCgroupPID(const String& input, pid_t& pid)
{
  uint64_t value = 0;
  bool haveDigit = false;
  for (uint64_t index = 0; index < input.size(); ++index)
  {
    const char character = input.data()[index];
    if (character == '\n')
    {
      break;
    }
    if (character < '0' || character > '9')
    {
      return false;
    }
    haveDigit = true;
    value = value * 10 + uint64_t(character - '0');
    if (value > uint64_t(std::numeric_limits<pid_t>::max()))
    {
      return false;
    }
  }
  if (haveDigit == false || value == 0)
  {
    return false;
  }
  pid = pid_t(value);
  return true;
}

// A startup pairing whose route is not ready yet waits in the Neuron's queue
// exactly as a Brain activation would.
static inline String prodigyStartupPairingControl(uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                                                  uint32_t peerShardGroup, const String& peerApplicationName)
{
  ProdigyWire::NeuronPairingControl control = {};
  control.secret = secret;
  control.address = address;
  control.service = service;
  control.port = port;
  control.peerShardGroup = peerShardGroup;
  control.peerApplicationName = peerApplicationName;
  control.activate = true;
  String payload = {};
  (void)ProdigyWire::serializeNeuronPairingControlPayload(payload, control);
  return payload;
}

static inline uint16_t prodigyContainerAdvertisedPort(const ContainerPlan& plan, uint64_t service)
{
  auto it = plan.advertisements.find(service);
  return it == plan.advertisements.end() ? uint16_t(0) : it->second.port;
}

// A pairing a container is never told: one on topologyBridge (silently), or
// one whose peer has no valid name (an error: the Brain always names peers).
static inline void prodigyLogUndeliveredPairing(const char *where, uint128_t containerUUID, uint64_t service,
                                                const String& peerApplicationName)
{
  if (prodigyPairingServiceRole(service) == 0)
  {
    return;
  }
  basics_log("%s pairing not delivered: invalid peer application name uuid=%llu nameBytes=%u\n",
             where, (unsigned long long)containerUUID, unsigned(peerApplicationName.size()));
}

// What a container learns about itself and its peers at startup.  Fails when
// the plan carries no valid own application name.
static inline bool prodigyFillContainerStartupIdentity(const ContainerPlan& plan, bool includePairings,
                                                       ContainerParameters& parameters)
{
  if (ProdigySDK::applicationNameValid(plan.applicationName.data(), plan.applicationName.size()) == false)
  {
    return false;
  }
  parameters.applicationName = plan.applicationName;
  parameters.ownRoles = 0;
  if (plan.isStateful)
  {
    const StatefulMeshRoles& roles = plan.statefulMeshRoles;
    if (roles.client) parameters.ownRoles |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients));
    if (roles.sibling) parameters.ownRoles |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::siblings));
    if (roles.cousin) parameters.ownRoles |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::cousins));
    if (roles.seeding) parameters.ownRoles |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::seeding));
    if (roles.sharding) parameters.ownRoles |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::sharding));
    parameters.shardGroup = plan.shardGroup;
    parameters.shardGroups = plan.nShardGroups;
  }
  else
  {
    parameters.shardGroup = ProdigySDK::NoShardGroup;
    parameters.shardGroups = 0;
  }

  parameters.ownServices.clear();
  for (const auto& [service, advertisement] : plan.advertisements)
  {
    ContainerOwnService own = {};
    own.role = prodigyPairingServiceRole(service);
    if (own.role == 0) continue; // topologyBridge is never told
    own.shardGroup = prodigyPairingServiceShardGroup(service);
    own.port = advertisement.port;
    parameters.ownServices.push_back(own);
  }

  parameters.subscriptionPairings.clear();
  parameters.advertisementPairings.clear();
  if (includePairings == false)
  {
    return true;
  }
  for (const auto& [service, pairings] : plan.subscriptionPairings.map)
  {
    for (const SubscriptionPairing& pairing : pairings)
    {
      ProdigyPairingFrame frame = {};
      if (ProdigyWire::containerPairingFrameFor(pairing, true, frame)) parameters.subscriptionPairings.push_back(frame);
      else prodigyLogUndeliveredPairing("startup subscription", plan.uuid, pairing.service, pairing.peerApplicationName);
    }
  }
  for (const auto& [service, pairings] : plan.advertisementPairings.map)
  {
    for (const AdvertisementPairing& pairing : pairings)
    {
      ProdigyPairingFrame frame = {};
      if (ProdigyWire::containerPairingFrameFor(pairing, prodigyContainerAdvertisedPort(plan, pairing.service), true, frame))
        parameters.advertisementPairings.push_back(frame);
      else prodigyLogUndeliveredPairing("startup advertisement", plan.uuid, pairing.service, pairing.peerApplicationName);
    }
  }
  return true;
}

static inline void prodigyBuildContainerStartupFlags(const ContainerPlan& plan, Vector<uint64_t>& flags)
{
  flags.clear();
  flags.push_back(plan.shardGroup);

  if (plan.isStateful && plan.nShardGroups > 0)
  {
    flags.push_back(plan.nShardGroups);
    flags.push_back(uint64_t(prodigyStatefulInitialStoreDispositionForPlan(plan)));
  }
}

// Upstream Linux source of truth for netkit program orientation:
// - netkit_new_link() marks the root RTM_NEWLINK device as primary and the
//   peer-info device as peer.
// - netkit_dev_fetch() requires the primary ifindex as the attach target and
//   maps BPF_NETKIT_PEER from that primary endpoint to its peer endpoint.
// - netkit_xmit() runs the attached program on the transmitting endpoint.
// For Prodigy's NetkitPair, host.name is the root device and peer.name is moved
// into the container netns, so host.ifidx + PRIMARY is host -> container and
// host.ifidx + PEER is container -> host. Do not flip these without new Linux
// source proof.
constexpr static enum bpf_attach_type prodigyContainerIngressNetkitAttachType()
{
  return BPF_NETKIT_PRIMARY;
}

constexpr static enum bpf_attach_type prodigyContainerEgressNetkitAttachType()
{
  return BPF_NETKIT_PEER;
}

struct ProdigyResidualNetkitEvidence {
  uint32_t ifindex = 0;
  uint32_t peerIfindex = 0;
  bool exactName = false;
  bool netkit = false;
  bool l3 = false;
};

enum class ProdigyResidualNetkitAction : uint8_t {
  absent,
  destroy,
  reject,
};

constexpr static ProdigyResidualNetkitAction prodigyResidualNetkitAction(
    bool queryComplete, const ProdigyResidualNetkitEvidence& evidence)
{
  if (queryComplete == false)
  {
    return ProdigyResidualNetkitAction::reject;
  }
  if (evidence.ifindex == 0)
  {
    return ProdigyResidualNetkitAction::absent;
  }
  return evidence.exactName && evidence.netkit && evidence.l3 && evidence.peerIfindex != 0
             ? ProdigyResidualNetkitAction::destroy
             : ProdigyResidualNetkitAction::reject;
}

static void installContainerMeshRoutes(NetDevice& device)
{
  auto addContainerNetworkRoute = [&](const container_network_subnet6_prefix& subnet) -> void {
    uint8_t routeBytes[16] = {0};
    memcpy(routeBytes, subnet.value, sizeof(subnet.value));

    char routeText[INET6_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET6, routeBytes, routeText, sizeof(routeText)) == nullptr)
    {
      return;
    }

    String routePrefix;
    routePrefix.assign(routeText);
    device.addDirectRoute(routePrefix, 88, AF_INET6);
  };

  addContainerNetworkRoute(container_network_subnet6);
}

static bool installContainerPublicDefaultRouteMTU(NetDevice& device, uint32_t netkitMTU, bool hasWormholes)
{
  return installContainerDefaultRouteMTU(device, containerPublicDefaultRouteMTU(netkitMTU, hasWormholes));
}

template <typename Key>
struct ProdigyOverlayPresenceMirror {
  Vector<Key> keys = {};
  uint32_t mapID = 0;
};

template <typename Key, typename Value>
struct ProdigyOverlayValueMirror {
  Vector<std::pair<Key, Value>> entries = {};
  uint32_t mapID = 0;
};

template <typename Key, typename Less>
static bool prodigyOverlayKeyEquivalent(const Key& lhs, const Key& rhs, Less&& less)
{
  return less(lhs, rhs) == false && less(rhs, lhs) == false;
}

static bool prodigyOverlayPrefix4KeyLess(const switchboard_overlay_prefix4_key& lhs, const switchboard_overlay_prefix4_key& rhs)
{
  if (lhs.prefixlen != rhs.prefixlen)
  {
    return lhs.prefixlen < rhs.prefixlen;
  }

  return lhs.addr < rhs.addr;
}

static bool prodigyOverlayPrefix6KeyLess(const switchboard_overlay_prefix6_key& lhs, const switchboard_overlay_prefix6_key& rhs)
{
  if (lhs.prefixlen != rhs.prefixlen)
  {
    return lhs.prefixlen < rhs.prefixlen;
  }

  return std::memcmp(lhs.addr, rhs.addr, sizeof(lhs.addr)) < 0;
}

static bool prodigyOverlayMachineRouteKeyLess(const switchboard_overlay_machine_route_key& lhs, const switchboard_overlay_machine_route_key& rhs)
{
  return lhs.fragment < rhs.fragment;
}

static bool prodigyOverlayHostedIngressRoute4Equals(const switchboard_overlay_hosted_ingress_route4& lhs, const switchboard_overlay_hosted_ingress_route4& rhs)
{
  return lhs.machine_fragment == rhs.machine_fragment;
}

static bool prodigyOverlayHostedIngressRoute6Equals(const switchboard_overlay_hosted_ingress_route6& lhs, const switchboard_overlay_hosted_ingress_route6& rhs)
{
  return lhs.machine_fragment == rhs.machine_fragment;
}

static bool prodigyPortalDefinitionLess(const portal_definition& lhs, const portal_definition& rhs)
{
  int addressCompare = std::memcmp(lhs.addr6, rhs.addr6, sizeof(lhs.addr6));
  if (addressCompare != 0)
  {
    return addressCompare < 0;
  }

  if (lhs.port != rhs.port)
  {
    return lhs.port < rhs.port;
  }

  return lhs.proto < rhs.proto;
}

template <typename Key, typename Value, typename Less>
static void prodigySortUniqueOverlayEntries(Vector<std::pair<Key, Value>>& entries, Less&& less)
{
  std::stable_sort(entries.begin(), entries.end(), [&](const auto& lhs, const auto& rhs) -> bool {
    return less(lhs.first, rhs.first);
  });

  if (entries.empty())
  {
    return;
  }

  uint64_t writeIndex = 0;
  for (uint64_t readIndex = 1; readIndex < entries.size(); readIndex += 1)
  {
    if (prodigyOverlayKeyEquivalent(entries[writeIndex].first, entries[readIndex].first, less))
    {
      entries[writeIndex].second = entries[readIndex].second;
      continue;
    }

    writeIndex += 1;
    if (writeIndex != readIndex)
    {
      entries[writeIndex] = entries[readIndex];
    }
  }
  entries.resize(writeIndex + 1);
}

template <typename Key, StringType MapName, typename Less>
static bool prodigySyncOverlayPresenceMap(BPFProgram *program,
                                          MapName&& mapName,
                                          ProdigyOverlayPresenceMirror<Key>& installed,
                                          Vector<Key>& desiredKeys,
                                          Less&& less)
{
  std::sort(desiredKeys.begin(), desiredKeys.end(), less);

  if (program == nullptr)
  {
    installed.keys = desiredKeys;
    installed.mapID = 0;
    return false;
  }

  bool mapInfoAvailable = false;
  bool converged = false;
  uint32_t mapID = 0;
  program->openMap(mapName, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Prodigy missing overlay presence map=%s\n", mapName.c_str());
      return;
    }

    struct bpf_map_info mapInfo = {};
    __u32 mapInfoLen = sizeof(mapInfo);
    mapInfoAvailable = (bpf_map_get_info_by_fd(map_fd, &mapInfo, &mapInfoLen) == 0);
    mapID = mapInfoAvailable ? uint32_t(mapInfo.id) : 0;
    if (mapInfoAvailable == false)
    {
      basics_log("Prodigy overlay presence map info failed map=%s errno=%d\n", mapName.c_str(), errno);
      return;
    }

    const bool mirrorTrusted = mapInfoAvailable && installed.mapID != 0 && installed.mapID == mapID;
    Vector<Key> actualKeys = {};
    if (mirrorTrusted == false)
    {
      Key current = {};
      Key next = {};
      bool haveCurrent = false;
      int nextResult = 0;
      while ((nextResult = bpf_map_get_next_key(map_fd, haveCurrent ? &current : nullptr, &next)) == 0)
      {
        actualKeys.push_back(next);
        current = next;
        haveCurrent = true;
      }
      if (errno != ENOENT)
      {
        basics_log("Prodigy overlay presence enumerate failed map=%s errno=%d\n", mapName.c_str(), errno);
        return;
      }
      std::sort(actualKeys.begin(), actualKeys.end(), less);
    }

    const Vector<Key>& actual = mirrorTrusted ? installed.keys : actualKeys;
    bool operationsSucceeded = true;
    __u8 present = 1;
    auto installedIt = actual.begin();
    auto desiredIt = desiredKeys.begin();

    while (installedIt != actual.end() || desiredIt != desiredKeys.end())
    {
      if (installedIt == actual.end())
      {
        if (bpf_map_update_elem(map_fd, &(*desiredIt), &present, BPF_ANY) != 0)
        {
          basics_log("Prodigy overlay presence update failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++desiredIt;
        continue;
      }

      if (desiredIt == desiredKeys.end())
      {
        if (bpf_map_delete_elem(map_fd, &(*installedIt)) != 0 && errno != ENOENT)
        {
          basics_log("Prodigy overlay presence delete failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++installedIt;
        continue;
      }

      if (less(*installedIt, *desiredIt))
      {
        if (bpf_map_delete_elem(map_fd, &(*installedIt)) != 0 && errno != ENOENT)
        {
          basics_log("Prodigy overlay presence delete failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++installedIt;
        continue;
      }

      if (less(*desiredIt, *installedIt))
      {
        if (bpf_map_update_elem(map_fd, &(*desiredIt), &present, BPF_ANY) != 0)
        {
          basics_log("Prodigy overlay presence update failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++desiredIt;
        continue;
      }

      if (mirrorTrusted == false && bpf_map_update_elem(map_fd, &(*desiredIt), &present, BPF_ANY) != 0)
      {
        basics_log("Prodigy overlay presence update failed map=%s errno=%d\n", mapName.c_str(), errno);
        operationsSucceeded = false;
      }
      ++installedIt;
      ++desiredIt;
    }
    converged = operationsSucceeded;
  });

  if (mapInfoAvailable && converged)
  {
    installed.keys = desiredKeys;
    installed.mapID = mapID;
  }
  else
  {
    installed.keys.clear();
    installed.mapID = 0;
  }
  return mapInfoAvailable && converged;
}

template <typename Key, typename Value, StringType MapName, typename Less, typename ValueEquals>
static bool prodigySyncOverlayValueMap(BPFProgram *program,
                                       MapName&& mapName,
                                       ProdigyOverlayValueMirror<Key, Value>& installed,
                                       Vector<std::pair<Key, Value>>& desiredEntries,
                                       Less&& less,
                                       ValueEquals&& valueEquals)
{
  prodigySortUniqueOverlayEntries(desiredEntries, less);

  if (program == nullptr)
  {
    installed.entries = desiredEntries;
    installed.mapID = 0;
    return false;
  }

  bool mapInfoAvailable = false;
  bool converged = false;
  uint32_t mapID = 0;
  program->openMap(mapName, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Prodigy missing overlay value map=%s\n", mapName.c_str());
      return;
    }

    struct bpf_map_info mapInfo = {};
    __u32 mapInfoLen = sizeof(mapInfo);
    mapInfoAvailable = (bpf_map_get_info_by_fd(map_fd, &mapInfo, &mapInfoLen) == 0);
    mapID = mapInfoAvailable ? uint32_t(mapInfo.id) : 0;
    if (mapInfoAvailable == false)
    {
      basics_log("Prodigy overlay value map info failed map=%s errno=%d\n", mapName.c_str(), errno);
      return;
    }

    const bool mirrorTrusted = mapInfoAvailable && installed.mapID != 0 && installed.mapID == mapID;
    const bool mapRecreated = mapInfoAvailable && installed.mapID != 0 && installed.mapID != mapID;
    bool operationsSucceeded = true;
    auto installedIt = installed.entries.begin();
    auto desiredIt = desiredEntries.begin();

    while (installedIt != installed.entries.end() || desiredIt != desiredEntries.end())
    {
      if (installedIt == installed.entries.end())
      {
        if (bpf_map_update_elem(map_fd, &desiredIt->first, &desiredIt->second, BPF_ANY) != 0)
        {
          basics_log("Prodigy overlay value update failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++desiredIt;
        continue;
      }

      if (desiredIt == desiredEntries.end())
      {
        if (mapRecreated == false && bpf_map_delete_elem(map_fd, &installedIt->first) != 0 && errno != ENOENT)
        {
          basics_log("Prodigy overlay value delete failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++installedIt;
        continue;
      }

      if (less(installedIt->first, desiredIt->first))
      {
        if (mapRecreated == false && bpf_map_delete_elem(map_fd, &installedIt->first) != 0 && errno != ENOENT)
        {
          basics_log("Prodigy overlay value delete failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++installedIt;
        continue;
      }

      if (less(desiredIt->first, installedIt->first))
      {
        if (bpf_map_update_elem(map_fd, &desiredIt->first, &desiredIt->second, BPF_ANY) != 0)
        {
          basics_log("Prodigy overlay value update failed map=%s errno=%d\n", mapName.c_str(), errno);
          operationsSucceeded = false;
        }
        ++desiredIt;
        continue;
      }

      if ((mirrorTrusted == false || valueEquals(installedIt->second, desiredIt->second) == false) &&
          bpf_map_update_elem(map_fd, &desiredIt->first, &desiredIt->second, BPF_ANY) != 0)
      {
        basics_log("Prodigy overlay value update failed map=%s errno=%d\n", mapName.c_str(), errno);
        operationsSucceeded = false;
      }
      ++installedIt;
      ++desiredIt;
    }
    converged = operationsSucceeded;
  });

  if (mapInfoAvailable && converged)
  {
    installed.entries = desiredEntries;
    installed.mapID = mapID;
  }
  else
  {
    installed.entries.clear();
    installed.mapID = 0;
  }
  return mapInfoAvailable && converged;
}

static void prodigyBuildOverlayDesiredRoutes(const SwitchboardOverlayRoutingConfig& config,
                                             Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>>& desiredRoutesFull,
                                             Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>>& desiredRoutesLow8,
                                             Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set>>& desiredSiteRoutes)
{
  uint8_t low8Counts[256] = {0};
  const auto *routes = &config.machineRoutes;

  desiredRoutesFull.clear();
  desiredRoutesLow8.clear();
  desiredSiteRoutes.clear();
  desiredRoutesFull.reserve(config.machineRoutes.size());
  desiredRoutesLow8.reserve(config.machineRoutes.size());

  for (const SwitchboardOverlayMachineRoute& route : *routes)
  {
    switchboard_overlay_machine_route value = {};
    if (switchboardBuildOverlayMachineRouteValue(route, value) == false)
    {
      continue;
    }

    const bool datacenterFallback = (route.machineFragment & 0x00ffffffu) == 0 &&
        (route.machineFragment >> 24) != 0;
    if (datacenterFallback)
    {
      auto key = switchboardMakeOverlayMachineRouteKey(route.machineFragment);
      auto found = std::find_if(desiredSiteRoutes.begin(), desiredSiteRoutes.end(),
          [&](const auto& entry) { return switchboardOverlayMachineRouteKeyEquals(entry.first, key); });
      if (found == desiredSiteRoutes.end())
      {
        switchboard_overlay_site_route_set routes = {};
        routes.version = SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_VERSION;
        desiredSiteRoutes.emplace_back(key, routes);
        found = desiredSiteRoutes.end() - 1;
      }
      auto& routes = found->second;
      bool duplicate = false;
      for (uint32_t index = 0; index < routes.count; ++index)
        if (switchboardOverlayMachineRouteEquals(routes.candidates[index], value)) duplicate = true;
      if (!duplicate && routes.count < SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_MAX_CANDIDATES)
        routes.candidates[routes.count++] = value;
      continue;
    }

    desiredRoutesFull.emplace_back(switchboardMakeOverlayMachineRouteKey(route.machineFragment), value);

    uint32_t low8 = route.machineFragment & 0xFFu;
    if (low8 > 0)
    {
      low8Counts[low8] += 1;
    }
  }

  for (auto& entry : desiredSiteRoutes)
  {
    auto& routes = entry.second;
    for (uint32_t i = 1; i < routes.count; ++i)
      for (uint32_t j = i; j > 0 && std::memcmp(&routes.candidates[j - 1], &routes.candidates[j], sizeof(routes.candidates[0])) > 0; --j)
      {
        auto saved = routes.candidates[j - 1]; routes.candidates[j - 1] = routes.candidates[j]; routes.candidates[j] = saved;
      }
    if (!switchboardOverlaySiteRouteSetValid(routes)) routes = {};
  }

  for (const SwitchboardOverlayMachineRoute& route : *routes)
  {
    uint32_t low8 = route.machineFragment & 0xFFu;
    if (low8 == 0 || low8Counts[low8] != 1)
    {
      continue;
    }

    switchboard_overlay_machine_route value = {};
    if (switchboardBuildOverlayMachineRouteValue(route, value) == false)
    {
      continue;
    }

    desiredRoutesLow8.emplace_back(switchboardMakeOverlayMachineRouteKey(low8), value);
  }
}

static void prodigyAppendPairingOverlayKeys(const uint8_t *address, Vector<uint32_t>& keys)
{
  uint32_t machine = 0;
  if (!switchboardExtractOverlayMachineIdentityFromIPv6(address, &machine)) return;
  keys.push_back(machine);
  keys.push_back(switchboardMakeOverlayDatacenterRouteKey(uint8_t(machine >> 24)));
}

static void prodigyCollectDeclaredOverlayKeys(const ContainerPlan& plan, Vector<uint32_t>& keys)
{
  auto collect = [&](const auto& pairings) {
    for (const auto& [service, members] : pairings.map)
      for (const auto& member : members)
        prodigyAppendPairingOverlayKeys(reinterpret_cast<const uint8_t *>(&member.address), keys);
  };
  collect(plan.subscriptionPairings);
  collect(plan.advertisementPairings);
}

static void prodigyBuildOverlayDesiredHostedIngressRoutes(const SwitchboardOverlayRoutingConfig& config,
                                                          Vector<std::pair<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4>>& desiredRoutes4,
                                                          Vector<std::pair<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6>>& desiredRoutes6)
{
  switchboardBuildOverlayHostedIngressRouteEntries(config.hostedIngressRoutes, desiredRoutes4, desiredRoutes6);
}

static bool prodigyOverlayIngressPeer4KeyLess(const switchboard_overlay_ingress_peer4_key& lhs,
                                              const switchboard_overlay_ingress_peer4_key& rhs)
{
  if (lhs.source != rhs.source)
  {
    return lhs.source < rhs.source;
  }
  return lhs.destination < rhs.destination;
}

static bool prodigyOverlayIngressPeer6KeyLess(const switchboard_overlay_ingress_peer6_key& lhs,
                                              const switchboard_overlay_ingress_peer6_key& rhs)
{
  int sourceOrder = std::memcmp(lhs.source, rhs.source, sizeof(lhs.source));
  return sourceOrder != 0 ? sourceOrder < 0 : std::memcmp(lhs.destination, rhs.destination, sizeof(lhs.destination)) < 0;
}

static bool prodigyUsesScopedPrivateOverlay(const SwitchboardOverlayMachineRoute& route)
{
  auto linkLocal = [](const IPAddress& ip) {
    return ip.is6 && ip.v6[0] == 0xfe && (ip.v6[1] & 0xc0) == 0x80;
  };
  return switchboardOverlayMachineIdentityIsValid(route.machineFragment) &&
         !route.useGatewayMAC &&
         linkLocal(route.sourceAddress) && linkLocal(route.nextHop);
}

static bool prodigySyncOverlayEgressDevices(BPFProgram *program, const SwitchboardOverlayRoutingConfig& config,
    ProdigyOverlayValueMirror<switchboard_overlay_egress_device6_key, switchboard_overlay_egress_device6_value>& installed)
{
  using Key = switchboard_overlay_egress_device6_key;
  using Value = switchboard_overlay_egress_device6_value;
  Vector<std::pair<Key, Value>> desired = {};
  ifaddrs *interfaces = nullptr;
  const bool needed =
      std::any_of(config.machineRoutes.begin(), config.machineRoutes.end(), prodigyUsesScopedPrivateOverlay);
  bool valid = !needed || getifaddrs(&interfaces) == 0;
  if (needed && valid) for (const auto& route : config.machineRoutes)
  {
    if (!switchboardOverlayMachineIdentityIsValid(route.machineFragment) || !route.sourceAddress.is6 ||
        route.sourceAddress.isNull()) continue;
    const char *name = nullptr;
    for (auto *item = interfaces; item; item = item->ifa_next)
    {
      if (!item->ifa_name || !item->ifa_addr || item->ifa_addr->sa_family != AF_INET6 ||
          std::memcmp(&reinterpret_cast<sockaddr_in6 *>(item->ifa_addr)->sin6_addr, route.sourceAddress.v6, 16)) continue;
      if (name && std::strcmp(item->ifa_name, name)) { valid = false; break; }
      name = item->ifa_name;
    }
    if (!valid || !name) { valid = false; break; }
    Value device = {};
    device.ifindex = if_nametoindex(name);
    for (auto *item = interfaces; item; item = item->ifa_next)
    {
      if (!item->ifa_name || std::strcmp(name, item->ifa_name) || !item->ifa_addr ||
          item->ifa_addr->sa_family != AF_PACKET) continue;
      const auto *link = reinterpret_cast<const sockaddr_ll *>(item->ifa_addr);
      if (link->sll_halen == ETH_ALEN) std::memcpy(device.source_mac, link->sll_addr, ETH_ALEN);
    }
    if (!device.ifindex || std::all_of(device.source_mac, device.source_mac + ETH_ALEN, [](__u8 b) { return !b; }))
    {
      valid = false; break;
    }
    Key key = {};
    std::memcpy(key.source, route.sourceAddress.v6, 16);
    desired.emplace_back(key, device);
  }
  if (interfaces) freeifaddrs(interfaces);
  if (!valid) desired.clear();
  return prodigySyncOverlayValueMap(program, "ovl_egdev6"_ctv, installed, desired,
      [](const Key& a, const Key& b) { return std::memcmp(a.source, b.source, 16) < 0; },
      [](const Value& a, const Value& b) { return !std::memcmp(&a, &b, sizeof(a)); }) && valid;
}

static bool prodigySyncOverlayIngressPeers(BPFProgram *program,
                                           const SwitchboardOverlayRoutingConfig& config,
                                           ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer4_key>& installed4,
                                           ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer6_key>& installed6)
{
  Vector<switchboard_overlay_ingress_peer4_key> peers4 = {};
  Vector<switchboard_overlay_ingress_peer6_key> peers6 = {};
  for (const SwitchboardOverlayMachineRoute& route : config.machineRoutes)
  {
    switchboard_overlay_machine_route value = {};
    if (switchboardBuildOverlayMachineRouteValue(route, value) == false)
    {
      continue;
    }

    if (value.family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4)
    {
      peers4.push_back({.source = value.next_hop4, .destination = value.source4});
    }
    else if (value.family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6)
    {
      switchboard_overlay_ingress_peer6_key key = {};
      std::memcpy(key.source, value.next_hop6, sizeof(key.source));
      std::memcpy(key.destination, value.source6, sizeof(key.destination));
      peers6.push_back(key);

    }
  }

  const bool ipv4 = prodigySyncOverlayPresenceMap(
      program, "ovl_peer4"_ctv, installed4, peers4, prodigyOverlayIngressPeer4KeyLess);
  const bool ipv6 = prodigySyncOverlayPresenceMap(
      program, "ovl_peer6"_ctv, installed6, peers6, prodigyOverlayIngressPeer6KeyLess);
  return ipv4 && ipv6;
}

static bool prodigySyncOverlayEgressRoutingProgram(BPFProgram *program,
                                                   const SwitchboardOverlayRoutingConfig& config,
                                                   ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key>& installedPrefixes4,
                                                   ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key>& installedPrefixes6,
                                                   ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>& installedRouteKeysFull,
                                                   ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>& installedRouteKeysLow8,
                                                   ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set>& installedSiteRouteSets,
                                                   ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4>& installedHostedIngressRouteKeys4,
                                                   ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6>& installedHostedIngressRouteKeys6,
                                                   bool hostIngress = false)
{
  bool converged = program != nullptr;
  Vector<switchboard_overlay_prefix4_key> desiredPrefixes4 = {};
  Vector<switchboard_overlay_prefix6_key> desiredPrefixes6 = {};
  switchboardBuildOverlayPrefixKeys(config.overlaySubnets, desiredPrefixes4, desiredPrefixes6);

  converged = prodigySyncOverlayPresenceMap(program,
                                "ovl_pfx4"_ctv,
                                installedPrefixes4,
                                desiredPrefixes4,
                                prodigyOverlayPrefix4KeyLess) && converged;
  converged = prodigySyncOverlayPresenceMap(program,
                                "ovl_pfx6"_ctv,
                                installedPrefixes6,
                                desiredPrefixes6,
                                prodigyOverlayPrefix6KeyLess) && converged;

  Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>> desiredRoutesFull = {};
  Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>> desiredRoutesLow8 = {};
  Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set>> desiredSiteRoutes = {};
  prodigyBuildOverlayDesiredRoutes(config, desiredRoutesFull, desiredRoutesLow8, desiredSiteRoutes);

  converged = prodigySyncOverlayValueMap(program,
                             "ovl_mach_full"_ctv,
                             installedRouteKeysFull,
                             desiredRoutesFull,
                             prodigyOverlayMachineRouteKeyLess,
                             switchboardOverlayMachineRouteEquals) && converged;
  converged = prodigySyncOverlayValueMap(program,
                             "ovl_site_rts_v2"_ctv,
                             installedSiteRouteSets,
                             desiredSiteRoutes,
                             prodigyOverlayMachineRouteKeyLess,
                             switchboardOverlaySiteRouteSetEquals) && converged;
  // Host ingress routes by full identity and site; it does not reference low8.
  if (!hostIngress)
    converged = prodigySyncOverlayValueMap(program,
                               "ovl_mach_low8"_ctv,
                               installedRouteKeysLow8,
                               desiredRoutesLow8,
                               prodigyOverlayMachineRouteKeyLess,
                               switchboardOverlayMachineRouteEquals) && converged;

  Vector<std::pair<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4>> desiredHostedIngressRoutes4 = {};
  Vector<std::pair<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6>> desiredHostedIngressRoutes6 = {};
  prodigyBuildOverlayDesiredHostedIngressRoutes(config, desiredHostedIngressRoutes4, desiredHostedIngressRoutes6);

  converged = prodigySyncOverlayValueMap(program,
                             "ovl_host4"_ctv,
                             installedHostedIngressRouteKeys4,
                             desiredHostedIngressRoutes4,
                             prodigyOverlayPrefix4KeyLess,
                             prodigyOverlayHostedIngressRoute4Equals) && converged;
  converged = prodigySyncOverlayValueMap(program,
                             "ovl_host6"_ctv,
                             installedHostedIngressRouteKeys6,
                             desiredHostedIngressRoutes6,
                             prodigyOverlayPrefix6KeyLess,
                             prodigyOverlayHostedIngressRoute6Equals) && converged;

  if (program && !hostIngress)
  {
    switchboard_overlay_config overlayConfig = {};
    overlayConfig.container_network_enabled = config.containerNetworkViaOverlay ? 1 : 0;
    program->setArrayElement("ovl_config"_ctv, 0, overlayConfig);
  }
  return converged;
}

static bool bringContainerLoopbackUp(int peernetnsfd, int hostnetnsfd, uint64_t containerUUID, String *failureReport = nullptr)
{
  NetDevice loopback;
  loopback.name.assign("lo"_ctv);
  loopback.moveSocketToNamespace(peernetnsfd, hostnetnsfd);
  loopback.getInfo();

  if (loopback.ifidx == 0)
  {
    if (failureReport)
    {
      failureReport->snprintf<"failed to resolve loopback device for container {itoa}"_ctv>(containerUUID);
    }

    basics_log("container loopback setup failed uuid=%llu reason=resolve-loopback\n",
               (unsigned long long)containerUUID);
    return false;
  }

  loopback.bringUp();
  return true;
}

static void removeAddressFromDevice(NetDevice& device, const IPPrefix& prefix)
{
  char addressText[INET6_ADDRSTRLEN] = {0};
  if (prefix.network.is6)
  {
    if (inet_ntop(AF_INET6, prefix.network.v6, addressText, sizeof(addressText)) == nullptr)
    {
      return;
    }

    String address;
    address.assign(addressText);
    device.removeIP(address, prefix.cidr, AF_INET6);
    return;
  }

  if (inet_ntop(AF_INET, prefix.network.v6, addressText, sizeof(addressText)) == nullptr)
  {
    return;
  }

  String address;
  address.assign(addressText);
  device.removeIP(address, prefix.cidr, AF_INET);
}

template <typename T>
static bool needsAnyExternalAddressFamily(const T& value, ExternalAddressFamily family)
{
  bool is6 = (family == ExternalAddressFamily::ipv6);

  for (const Wormhole& wormhole : value.wormholes)
  {
    if (wormhole.externalAddress.is6 == is6)
    {
      return true;
    }
  }

  for (const Whitehole& need : value.whiteholes)
  {
    if (need.family == family)
    {
      return true;
    }
  }

  return false;
}

static bool writeProcSysctlValue(const char *path, const char *value)
{
  if (path == nullptr || value == nullptr)
  {
    return false;
  }

  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0)
  {
    return false;
  }

  size_t length = strlen(value);
  bool ok = (write(fd, value, length) == ssize_t(length));
  close(fd);
  return ok;
}

static bool enableContainerTCPFastOpen(uint64_t containerUUID, String *failureReport = nullptr)
{
  constexpr const char *requiredBits = "519";
  if (writeProcSysctlValue("/proc/sys/net/ipv4/tcp_fastopen", requiredBits))
  {
    return true;
  }

  if (failureReport)
  {
    failureReport->snprintf<"failed to enable tcp_fastopen={} for container {itoa}"_ctv>(
        String(requiredBits),
        containerUUID);
  }

  basics_log("container tcp_fastopen setup failed uuid=%llu errno=%d(%s)\n",
             (unsigned long long)containerUUID,
             errno,
             strerror(errno));
  return false;
}

static std::filesystem::path prodigyFilesystemPathFromString(const String& path)
{
  String pathText = {};
  pathText.assign(path);
  return std::filesystem::path(pathText.c_str());
}

static String prodigyStringFromFilesystemPath(const std::filesystem::path& path)
{
  String value = {};
  value.assign(path.c_str());
  return value;
}

static void enableWhiteholeNonlocalBind(const ContainerPlan& plan)
{
  bool needs4 = false;
  bool needs6 = false;

  for (const Whitehole& whitehole : plan.whiteholes)
  {
    if (whitehole.family == ExternalAddressFamily::ipv4)
    {
      needs4 = true;
    }
    else
    {
      needs6 = true;
    }
  }

  if (needs4)
  {
    (void)writeProcSysctlValue("/proc/sys/net/ipv4/ip_nonlocal_bind", "1");
  }

  if (needs6)
  {
    (void)writeProcSysctlValue("/proc/sys/net/ipv6/ip_nonlocal_bind", "1");
  }
}

static bool prodigyDeriveContainerHostIDs(const ContainerPlan& plan, uint32_t& userID, uint32_t& executionHostID)
{
  userID = 65'535 * uint32_t(plan.fragment);
  executionHostID = userID + plan.config.runAsID;
  return plan.fragment != 0 && userID != 0 && plan.config.runAsID != UINT16_MAX &&
         (plan.config.runAsID == 0 || plan.config.capabilities.empty());
}

class Container : public UnixStream, public WaitableProcess {
public:
  // SocketBase is virtual through UnixSocket, so Container as the most-derived
  // owner must initialize the control-stream socket family for reconnect.
  Container()
      : SocketBase(AF_UNIX, SOCK_STREAM, 0, false), WaitableProcess {}
  {}

  // Storage steps run on the artifact worker, one per container at a time.
  // The token expires with the container, so a step resumed on Ring after the
  // container is destroyed never touches it, and every queued step wakes.
  std::shared_ptr<uint8_t> storageLifetime = std::make_shared<uint8_t>(0);
  bool storageTurnHeld = false;
  // Ring-only. A restart can republish the same payload path and grant.
  uint64_t storageTurnGeneration = 0;
  // Destroyed while a storage step held the turn: deleted when it is idle.
  bool deleteWhenStorageIdle = false;
  std::deque<std::pair<std::shared_ptr<bool>, std::function<void(bool)>>> storageTurnWaiters;

  ~Container()
  {
    storageLifetime.reset();
    auto waiters = std::move(storageTurnWaiters);
    for (auto& [waiting, wake] : waiters)
      if (*waiting) wake(false);
  }

  class StorageLoopDevice {
  public:

    String mountPath;
    String backingFilePath;
    String loopDevicePath;
    uint64_t sizeMB = 0;
    dev_t loopDevice = 0, backingDevice = 0;
    ino_t backingInode = 0;
    bool legacyLoop = false;
  };

  enum class ResourceDeltaMode : uint8_t {
    none = 0,
    upscale,
    downscale
  };

  ContainerPlan plan;
  uint64_t neuronScalingDimensionsMask = 0;
  uint32_t neuronMetricsCadenceMs = 0;
  TimeoutPacket *killSwitch = nullptr; // must be a pointer otherwise if they container gets destroyed the packet is also destroyed
  TimeoutPacket *resourceDeltaTimer = nullptr;
  String name;
  CoroutineStack *resumeAfterShutdown = nullptr; // we could make this an array someday if need be
  // A same-container binary update owns this member from admission until its
  // receipt.  It resumes from the control-stream close of the stopped process.
  bool inPlaceUpdateInProgress = false;
  CoroutineStack *resumeAfterControlClose = nullptr;
  // The Neuron's own record of the last update command it accepted for this
  // container, so a repeated command is answered without acting twice.
  uint64_t inPlaceTargetDeploymentID = 0;
  bool inPlaceOutcomeRecorded = false;
  uint8_t inPlaceOutcome = 0;
  String inPlaceOutcomeReport;
  // While an update runs, the inventory reports this plan: the requested
  // deployment is reported only once the update has been applied.
  ContainerPlan inPlaceInventoryPlan;
  // The running update has stopped (or is stopping) the old process.
  bool inPlaceStopNoticeSent = false;
  // The update adopted its requested plan: the swap has happened.
  bool inPlacePlanAdopted = false;
  // The member's pairings as its Brain keyed them when the old process
  // stopped.  The new process starts with these, never the old process's.
  bool inPlaceStartupPairingsReceived = false;
  bytell_hash_subvector<uint64_t, SubscriptionPairing> inPlaceStartupSubscriptionPairings;
  bytell_hash_subvector<uint64_t, AdvertisementPairing> inPlaceStartupAdvertisementPairings;
  // The deployment the running process replaced in place, so a frame still
  // stamped with it after the swap is refused by name.
  uint64_t inPlaceReplacedDeploymentID = 0;
  NetkitPair netdevs;
  pid_t pid = -1;
  int pidfd = -1;
  // Read end of this incarnation's startup failure channel (see
  // startup.failure.h); the waitid owner reads and closes it.
  int startupFailureFD = -1;
  uint64_t switchboardRuntimeIncarnation = 0;
  uint16_t lcores[256] = {};
  // True while lcores names a span this container holds in the Neuron's core
  // table; only then may it be released, and only once.
  bool isolatedCoresHeld = false;
  // A defrag is moving this span on the artifact worker: the table holds both
  // the old and the new cores, and a release waits for the move to finish.
  bool isolatedCoresMoving = false;
  bool isolatedCoresReleaseAfterMove = false;
  int cgroup = -1;
  Vector<int> isolatedChildCgroups;
  int backgroundChildCgroup = -1; // `background` beside the leaf when the plan asks for it
  uint32_t userID = 0;
  uint32_t executionHostID = 0;
  bool killedOnPurpose = false;
  bool pendingKillAckToBrain = false;
  // A late worker completion must never finalize a new view of the same UUID.
  std::weak_ptr<void> inPlaceRetirementOwner;
  // Replacement retirement of a stateless TCP owner: once every router has
  // withdrawn new admissions, the ordinary stop topic and its bounded kill
  // switch drain it. Bound to the current container object and therefore
  // discarded on relaunch.
  uint64_t replacementTCPSuccessorDeploymentID = 0;
  uint64_t replacementTCPWaiterDeploymentID = 0;
  bool replacementTCPDrainPublished = false;
  bool replacementTCPStopIssued = false;
  // Stateful member retirement notices relayed to this process incarnation
  // (pid), by sequence. A notice is delivered once per incarnation and
  // container stream; Brain's resends of an acknowledged notice are answered
  // with the recorded acknowledgement instead of a second delivery.
  struct StatefulRetirementNotice {
    uint128_t retiredContainerUUID = 0;
    uint64_t streamGeneration = 0;
    bool acknowledged = false;
  };
  pid_t statefulRetirementIncarnationPid = -1;
  bytell_hash_map<uint64_t, StatefulRetirementNotice> statefulRetirementNotices;
  bool pendingDestroy = false;
  bool restartAfterClose = false;
  TimeoutPacket *restartTimer = nullptr;
  // TCP listener proof for one process incarnation (pid). Healthy is held
  // until every declared TCP container port accepts; see
  // prodigyContainerTCPListenerProofTimeoutMs.
  pid_t tcpListenersProvenPid = -1;
  pid_t tcpListenerProbePid = -1;
  int64_t tcpListenerProbeStartedAtMs = 0;
  TimeoutPacket *tcpListenerProbeTimer = nullptr;
  // Set when the proof expired: the process is killed and its exit is a
  // non-restartable failure carrying this report.
  String tcpListenerFailureReport;
  // The process incarnation (pid) this machine's Switchboard admits new
  // public flows to. Set once that process is accepted healthy (or a restored
  // live process already was); cleared when it fails or stops. Any other
  // incarnation keeps only its egress bindings.
  pid_t ingressAdmittedPid = -1;
  // A restored healthy process without a matching admission record, waiting
  // to be re-qualified by its declared TCP ports accepting again.
  pid_t ingressRequalifyPid = -1;
  // Bounds each started process's wait to report healthy (msTilHealthy).
  // Its own heap packet, so no pending receive or other timer can absorb it.
  TimeoutPacket *healthTimer = nullptr;
  bool healthyReportedSinceStart = false;
  // The started process's latest recovery progress (ContainerTopic::
  // recoveryProgress) and the time of its last advance. While it advances
  // the health deadline bounds a lack of progress, not the recovery's total
  // time (contract-recovery-progress.md section 5).
  ProdigyRecoveryProgress recoveryProgress;
  bool recoveryProgressReported = false;
  int64_t recoveryLastAdvanceMs = 0;
  // The relay to the Brain is coalesced to one per second per container.
  int64_t recoveryRelayedAtMs = 0;
  bool recoveryRelayPending = false;
  TimeoutPacket *recoveryRelayTimer = nullptr;
  // One in-place relaunch per stalled recovery. Reset when the container
  // reports healthy; not persisted, so a Neuron restart permits at most one
  // more. recoveryStallRelaunchKillPending marks the kill this Neuron sent
  // for it, whose exit is reported with the stall report and restarted.
  uint32_t recoveryStallRelaunches = 0;
  bool recoveryStallRelaunchKillPending = false;
  String recoveryStallReport;
  // The relaunch's report, replayed to a new master until healthy.
  int64_t recoveryStallRelaunchedAtMs = 0;
  int recoveryStallRelaunchSignal = 0;
  int64_t lastRestartFailureMs = 0;
  uint32_t restartFailureStreak = 0;
  bool waitidPending = false;
  bool nonChildPidfdLiveness = false;
  Ring::RawPollTicket nonChildPidfdTicket = Ring::invalidRawPollTicket;
  bool nonChildPidfdCancellationRequested = false;
  bool pidfdExitStatusUnknown = false;
  bool retainedPidfdWaitabilityFailed = false;
  bool destroyCloseCompleted = false;
  bool failedArtifactsPreserved = false;
  int64_t failedArtifactsObservedAtMs = 0;
  bool deviceMapReserved = false;
  bool networkCleanupPending = false;
  bool networkCleanupComplete = false;
  bool networkQuarantineRetained = false;
  bool networkDeviceObserveOnly = false;
  uint8_t networkCleanupAttempts = 0;
  uint32_t deviceMapIfidx = 0;
  uint32_t networkDeviceRetirementIfidx = 0;
  bool deleteStorageOnCleanUp = true;
  bool artifactQuotaVerified = false;
  bool storageUsesLoopFilesystem = false;
  ResourceDeltaMode resourceDeltaMode = ResourceDeltaMode::none;
  // Resize adoption, declared in the container's latest ready frame. An
  // empty ready frame declares none.
  ProdigyWire::ResizeAdoptionDeclaration resizeDeclaration = {};
  // False until this container's first ready frame.
  bool resizeDeclarationSeen = false;
  // The resize in flight (its adoption timer is resourceDeltaTimer) and the
  // newest one queued behind it. Not persisted: after a Neuron restart the
  // Brain sends the pending resize again with the same deltaID.
  ProdigyResizeAdoptionQueue resize;
  // deltaIDs for a Brain that sends none (high bit set, never a Brain id).
  uint64_t resizeLocalDeltaSequence = 0;
  String artifactRootPath;
  String rootfsPath;
  String executePath;
  Vector<String> executeArgs;
  Vector<String> executeEnv;
  String executeCwd;
  String taskResult;
  MachineCpuArchitecture executeArchitecture = MachineCpuArchitecture::unknown;
  String storageRootPath;
  String storagePayloadPath;
  String runtimePath;
  String neuronListenerPath;
  Vector<StorageLoopDevice> storageLoopDevices;

  void assignNeuronListenerPath(void)
  {
    String runtimeName = {};
    runtimeName.assignItoa(plan.uuid);
    runtimePath.assign(ContainerStoreRoot::runtimePath("containers"));
    runtimePath.append("/"_ctv);
    runtimePath.append(runtimeName);
    neuronListenerPath.assign(runtimePath);
    neuronListenerPath.append("/neuron.soc"_ctv);
  }

  BPFProgram *peer_program = nullptr;
  BPFProgram *netkit_ingress_program = nullptr;
  BPFProgram *primary_program = nullptr;
  ProdigyOverlayValueMirror<switchboard_overlay_egress_device6_key, switchboard_overlay_egress_device6_value> installedNetkitIngressEgressDevices = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedNetkitIngressRoutesFull = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key> installedPeerOverlayPrefixes4 = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key> installedPeerOverlayPrefixes6 = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedPeerOverlayRouteKeysFull = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedPeerOverlayRouteKeysLow8 = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set> installedPeerOverlaySiteRouteSets = {};
  ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4> installedPeerHostedIngressRouteKeys4 = {};
  ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6> installedPeerHostedIngressRouteKeys6 = {};
  ProdigyOverlayValueMirror<portal_definition, switchboard_whitehole_binding> installedPeerWhiteholeBindingKeys = {};
  bool syncDeclaredNetworkPairingPolicy(bool invalidateAuthorizedFlows,
                                        uint128_t address, uint16_t port, bool advertisement)
  {
    if (plan.networkAccess != ContainerNetworkAccess::declaredOnly) return true;

    // The plan already includes this transition. Only removal can leave the
    // same tuple installed through a different service.
    BPFProgram *program = advertisement ? primary_program : peer_program;
    bool updated = false;
    if (program && address && port && declaredNetworkPairingsValid(plan))
    {
      container_service_peer entry = {};
      std::memcpy(entry.address, &address, sizeof(entry.address));
      entry.port = htons(port);
      bool install = !invalidateAuthorizedFlows || declaredNetworkReferencesEndpoint(plan, address, port, advertisement);
      auto writeEntry = [&](int mapFD) {
        if (mapFD < 0) return;
        if (install)
        {
          const __u8 value = 1;
          updated = bpf_map_update_elem(mapFD, &entry, &value, BPF_ANY) == 0;
        }
        else updated = bpf_map_delete_elem(mapFD, &entry) == 0 || errno == ENOENT;
      };
      if (advertisement) program->openMap("ct_adv_sources"_ctv, writeEntry);
      else program->openMap("ct_sub_targets"_ctv, writeEntry);
    }
    if (!updated || (invalidateAuthorizedFlows && !revokeAuthorizedTCPFlows(address, port, advertisement)))
    {
      clearDeclaredNetworkPolicy();
      return false;
    }
    return true;
  }

  static bool authorizedTCPFlowMatchesRevokedPairing(const flow_key& flow,
                                                      uint128_t peerAddress,
                                                      uint16_t servicePort,
                                                      bool advertisement)
  {
    if (peerAddress == 0 || servicePort == 0 ||
        std::memcmp(flow.dstv6, &peerAddress, sizeof(peerAddress)) != 0)
    {
      return false;
    }
    const __be16 networkServicePort = htons(servicePort);
    return flow.port16[advertisement ? 0 : 1] == networkServicePort;
  }

private:

  class ContainerDeviceMapTargetState {
  public:

    int mapFD = -1;
    uint64_t mapID = 0;
  };

  static bool readContainerDeviceMapEntry(void *context, uint32_t fragment, uint32_t& ifidx)
  {
    int mapFD = int(reinterpret_cast<intptr_t>(context));
    return mapFD >= 0 && bpf_map_lookup_elem(mapFD, &fragment, &ifidx) == 0;
  }

  static bool writeContainerDeviceMapEntry(void *context, uint32_t fragment, uint32_t ifidx)
  {
    int mapFD = int(reinterpret_cast<intptr_t>(context));
    return mapFD >= 0 && bpf_map_update_elem(mapFD, &fragment, &ifidx, BPF_ANY) == 0;
  }

  static bool openContainerDeviceMap(BPFProgram *program, ContainerDeviceMapTargetState& state)
  {
    if (program == nullptr)
    {
      return false;
    }

    bool appended = false;
    program->openMap("ct_dev_map"_ctv, [&](int mapFD) -> void {
      struct bpf_map_info mapInfo = {};
      __u32 mapInfoLen = sizeof(mapInfo);
      if (mapFD < 0 || bpf_map_get_info_by_fd(mapFD, &mapInfo, &mapInfoLen) != 0 || mapInfo.id == 0)
      {
        return;
      }

      state.mapFD = mapFD;
      state.mapID = mapInfo.id;
      appended = true;
    });
    return appended;
  }

  static ProdigyContainerDeviceMapCoordinator::MapTarget containerDeviceMapTarget(
      const ContainerDeviceMapTargetState& state)
  {
    return {state.mapID,
            0,
            0,
            reinterpret_cast<void *>(intptr_t(state.mapFD)),
            readContainerDeviceMapEntry,
            writeContainerDeviceMapEntry};
  }

  static void appendContainerDeviceMapMutation(
      const ContainerDeviceMapTargetState& state,
      uint32_t fragment,
      uint32_t ifidx,
      std::vector<ProdigyContainerDeviceMapCoordinator::MapTarget>& targets)
  {
    auto target = containerDeviceMapTarget(state);
    target.fragment = fragment;
    target.desired = ifidx;
    targets.push_back(target);
  }

  static bool buildContainerDeviceMapTargets(
      Container *subject,
      bool retiring,
      const std::array<ProdigyContainerDeviceMapCoordinator::Reservation, 256>& reservations,
      std::vector<ProdigyContainerDeviceMapCoordinator::MapTarget>& targets)
  {
    uint32_t subjectIfidx = reservations[subject->plan.fragment].ifindex;
    ContainerDeviceMapTargetState host = {};
    if (openContainerDeviceMap(thisNeuron->tcx_ingress_program, host) == false)
    {
      return false;
    }
    targets.reserve(retiring ? reservations.size() + 1 : 3 * reservations.size());
    if (retiring)
    {
      appendContainerDeviceMapMutation(host, subject->plan.fragment, 0, targets);
    }

    bool foundSubject = false;
    for (uint32_t fragment = 1; fragment < reservations.size(); ++fragment)
    {
      const auto& reservation = reservations[fragment];
      if (reservation.active() == false || reservation.retiring || (retiring && reservation.context == subject))
      {
        continue;
      }
      Container *registered = static_cast<Container *>(reservation.context);
      if (registered == nullptr || registered->plan.uuid != reservation.owner ||
          registered->plan.fragment != fragment || registered->netdevs.host.ifidx != reservation.ifindex)
      {
        return false;
      }

      ContainerDeviceMapTargetState peer = {};
      if (openContainerDeviceMap(registered->peer_program, peer) == false)
      {
        return false;
      }

      if (registered == subject)
      {
        foundSubject = true;
        if (retiring == false)
        {
          ProdigyContainerDeviceMapCoordinator::appendAuthoritativeMap(
              containerDeviceMapTarget(peer), reservations, thisNeuron->eth.ifidx, targets);
        }
      }
      else
      {
        appendContainerDeviceMapMutation(peer,
                                         subject->plan.fragment,
                                         retiring ? 0 : subjectIfidx,
                                         targets);
      }
    }
    if (retiring == false)
    {
      if (foundSubject == false)
      {
        return false;
      }
      ProdigyContainerDeviceMapCoordinator::appendAuthoritativeMap(
          containerDeviceMapTarget(host), reservations, 0, targets);
    }
    return true;
  }

  static bool syncContainerDeviceMaps(Container *container, bool retiring, String *failureReport = nullptr)
  {
    if (thisNeuron == nullptr || container == nullptr || container->plan.useHostNetworkNamespace)
    {
      return true;
    }
    if (container->netdevs.areActive() == false && (retiring == false || container->deviceMapReserved == false))
    {
      return true;
    }

    uint32_t ifidx = container->deviceMapReserved ? container->deviceMapIfidx : container->netdevs.host.ifidx;

    auto prepare = [&](std::vector<ProdigyContainerDeviceMapCoordinator::MapTarget>& targets,
                       const std::array<ProdigyContainerDeviceMapCoordinator::Reservation, 256>& reservations) -> bool {
      return buildContainerDeviceMapTargets(container, retiring, reservations, targets);
    };
    using Outcome = ProdigyContainerDeviceMapCoordinator::Outcome;
    Outcome outcome = retiring
        ? thisNeuron->containerDeviceMaps.retireDevice(container->plan.uuid,
                                                       container->plan.fragment,
                                                       ifidx,
                                                       container,
                                                       prepare)
        : thisNeuron->containerDeviceMaps.registerDevice(container->plan.uuid,
                                                         container->plan.fragment,
                                                         ifidx,
                                                         container,
                                                         prepare);
    auto reservation = thisNeuron->containerDeviceMaps.reservation(container->plan.fragment);
    container->deviceMapReserved = reservation.owner == container->plan.uuid &&
                                   reservation.ifindex == ifidx &&
                                   reservation.context == container;
    if (container->deviceMapReserved)
    {
      container->deviceMapIfidx = ifidx;
    }
    container->networkCleanupPending = outcome == Outcome::quarantined || (retiring && outcome != Outcome::committed);
    if (outcome == Outcome::committed)
    {
      if (retiring == false)
      {
        container->networkCleanupComplete = false;
        container->networkCleanupAttempts = 0;
        thisNeuron->retryPendingPairingsAfterDeviceRegistration();
      }
      return true;
    }

    basics_log("container device map transaction failed uuid=%llu fragment=%u ifidx=%u retiring=%d quarantined=%d\n",
               (unsigned long long)container->plan.uuid,
               unsigned(container->plan.fragment),
               unsigned(ifidx),
               int(retiring),
               int(outcome == Outcome::quarantined));
    if (failureReport && failureReport->size() == 0)
    {
      if (outcome == Outcome::quarantined)
      {
        failureReport->assign("container device map rollback unverified"_ctv);
      }
      else
      {
        failureReport->assign("container device map transaction failed"_ctv);
      }
    }
    return false;
  }

public:

  bool syncPeerOverlayRoutingProgram(const uint8_t *activatingPeer = nullptr)
  {
    if (thisNeuron == nullptr)
    {
      return false;
    }

    const SwitchboardOverlayRoutingConfig *overlayConfig = thisNeuron->overlayRoutingConfigForContainerNetworking();
    if (overlayConfig == nullptr)
    {
      return false;
    }

    SwitchboardOverlayRoutingConfig scoped = {};
    if (plan.networkAccess == ContainerNetworkAccess::declaredOnly)
    {
      Vector<uint32_t> keys = {};
      prodigyCollectDeclaredOverlayKeys(plan, keys);
      if (activatingPeer) prodigyAppendPairingOverlayKeys(activatingPeer, keys);
      std::sort(keys.begin(), keys.end());
      scoped.containerNetworkViaOverlay = overlayConfig->containerNetworkViaOverlay;
      scoped.overlaySubnets = overlayConfig->overlaySubnets;
      scoped.hostedIngressRoutes = overlayConfig->hostedIngressRoutes;
      for (const auto& route : overlayConfig->machineRoutes)
        if (std::binary_search(keys.begin(), keys.end(), route.machineFragment))
          scoped.machineRoutes.push_back(route);
      overlayConfig = &scoped;
    }

    const bool routesReady = prodigySyncOverlayEgressRoutingProgram(peer_program,
                                                  *overlayConfig,
                                                  installedPeerOverlayPrefixes4,
                                                  installedPeerOverlayPrefixes6,
                                                  installedPeerOverlayRouteKeysFull,
                                                  installedPeerOverlayRouteKeysLow8,
                                                  installedPeerOverlaySiteRouteSets,
                                                  installedPeerHostedIngressRouteKeys4,
                                                  installedPeerHostedIngressRouteKeys6);
    // The host-netkit TCX handoff has a distinct BPF object. Keep its exact
    // physical-device receipt synchronized with the peer's route receipt.
    SwitchboardOverlayRoutingConfig directConfig = {};
    Vector<std::pair<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route>> bridgeRoutes = {};
    for (const auto& route : overlayConfig->machineRoutes)
    {
      if (!prodigyUsesScopedPrivateOverlay(route)) continue;
      switchboard_overlay_machine_route value = {};
      if (!switchboardBuildOverlayMachineRouteValue(route, value)) return false;
      bridgeRoutes.emplace_back(switchboardMakeOverlayMachineRouteKey(route.machineFragment), value);
      directConfig.machineRoutes.push_back(route);
    }
    if (bridgeRoutes.empty() && installedNetkitIngressRoutesFull.entries.empty() &&
        installedNetkitIngressEgressDevices.entries.empty()) return routesReady;
    const bool bridgeRoutesReady = prodigySyncOverlayValueMap(netkit_ingress_program, "ovl_mach_full"_ctv,
        installedNetkitIngressRoutesFull, bridgeRoutes, prodigyOverlayMachineRouteKeyLess,
        switchboardOverlayMachineRouteEquals);
    return prodigySyncOverlayEgressDevices(netkit_ingress_program, directConfig,
                                           installedNetkitIngressEgressDevices) && bridgeRoutesReady && routesReady;
  }

  bool privateHandoffReady(uint32_t machine)
  {
    const auto& routes = installedNetkitIngressRoutesFull.entries;
    const auto selected = std::find_if(routes.begin(), routes.end(),
        [&](const auto& row) { return row.first.fragment == machine; });
    if (selected == routes.end()) return true;
    if (!netkit_ingress_program) return false;
    const auto& devices = installedNetkitIngressEgressDevices.entries;
    const auto device = std::find_if(devices.begin(), devices.end(), [&](const auto& row) {
      return !std::memcmp(row.first.source, selected->second.source6, sizeof(row.first.source));
    });
    if (device == devices.end() || !device->second.ifindex ||
        device->second.ifindex != thisNeuron->readyPrivateOverlayInterfaceIndex()) return false;
    // An attached map can lose one row while retaining its map ID. Restore and
    // read back the selected row before the application receives its pairing.
    auto confirm = [&](auto mapName, const auto& row) {
      bool ready = false;
      netkit_ingress_program->openMap(mapName, [&](int fd) {
        if (fd < 0) return;
        decltype(row.second) observed = {};
        auto matches = [&] {
          return !bpf_map_lookup_elem(fd, &row.first, &observed) &&
                 !std::memcmp(&observed, &row.second, sizeof(observed));
        };
        ready = matches() || (!bpf_map_update_elem(fd, &row.first, &row.second, BPF_ANY) && matches());
      });
      return ready;
    };
    return confirm("ovl_mach_full"_ctv, *selected) && confirm("ovl_egdev6"_ctv, *device);
  }

  // Pair activation reads the actual selected entry. A stale or missing row in
  // a still-attached map must not be hidden by the map-ID reconciliation cache.
  bool pairingForwardingReady(uint128_t address)
  {
    const auto *peer = reinterpret_cast<const uint8_t *>(&address);
    if (!switchboardContainerNetworkPrefixMatchesIPv6(peer)) return true;
    uint32_t machine = 0;
    if (!thisNeuron || !peer_program || !switchboardExtractOverlayMachineIdentityFromIPv6(peer, &machine))
      return false;
    if (switchboardContainerIPv6TargetsLocalMachine(peer, &thisNeuron->lcsubnet6))
    {
      const uint32_t fragment = peer[15];
      const auto reservation = thisNeuron->containerDeviceMaps.reservation(peer[15]);
      bool ready = false;
      if (reservation.active() && !reservation.retiring && !reservation.quarantined && reservation.ifindex)
        peer_program->openMap("ct_dev_map"_ctv, [&](int fd) {
          uint32_t current = 0;
          ready = fd >= 0 && !bpf_map_lookup_elem(fd, &fragment, &current) && current == reservation.ifindex;
        });
      return ready;
    }

    if (!syncPeerOverlayRoutingProgram(peer)) return false;
    bool enabled = false;
    const uint32_t zero = 0;
    peer_program->openMap("ovl_config"_ctv, [&](int fd) {
      switchboard_overlay_config config = {};
      enabled = fd >= 0 && !bpf_map_lookup_elem(fd, &zero, &config) && config.container_network_enabled;
    });
    if (!enabled) return false;

    // Exact entries precede site entries in the TCX lookup. Remove any stale
    // exact entry before accepting the desired datacenter fallback.
    bool exact = false, matched = false;
    auto key = switchboardMakeOverlayMachineRouteKey(machine);
    peer_program->openMap("ovl_mach_full"_ctv, [&](int fd) {
      if (fd < 0) return;
      auto expected = std::find_if(installedPeerOverlayRouteKeysFull.entries.begin(),
          installedPeerOverlayRouteKeysFull.entries.end(), [&](const auto& row) { return row.first.fragment == machine; });
      exact = expected != installedPeerOverlayRouteKeysFull.entries.end();
      switchboard_overlay_machine_route observed = {};
      const int status = bpf_map_lookup_elem(fd, &key, &observed);
      if (status && errno != ENOENT) return;
      if (!exact) { matched = status != 0 || bpf_map_delete_elem(fd, &key) == 0; return; }
      if (expected->second.family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6) return;
      matched = (!status && switchboardOverlayMachineRouteEquals(observed, expected->second)) ||
          bpf_map_update_elem(fd, &key, &expected->second, BPF_ANY) == 0;
    });
    if (!matched || exact) return matched && privateHandoffReady(machine);
    if (peer[11] == thisNeuron->lcsubnet6.dpfx) return false;
    key = switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayDatacenterRouteKey(peer[11]));
    auto site = std::find_if(installedPeerOverlaySiteRouteSets.entries.begin(), installedPeerOverlaySiteRouteSets.entries.end(),
        [&](const auto& row) { return row.first.fragment == key.fragment; });
    if (site == installedPeerOverlaySiteRouteSets.entries.end() || !switchboardOverlaySiteRouteSetValid(site->second)) return false;
    for (uint32_t i = 0; i < site->second.count; ++i)
      if (site->second.candidates[i].family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6) return false;
    bool ready = false;
    peer_program->openMap("ovl_site_rts_v2"_ctv, [&](int fd) {
      if (fd < 0) return;
      switchboard_overlay_site_route_set observed = {};
      ready = (!bpf_map_lookup_elem(fd, &key, &observed) && switchboardOverlaySiteRouteSetEquals(observed, site->second)) ||
          bpf_map_update_elem(fd, &key, &site->second, BPF_ANY) == 0;
    });
    return ready;
  }


  uint32_t localContainerID(void) const
  {
    if (thisNeuron == nullptr)
    {
      return 0;
    }

    uint32_t containerID = uint32_t(thisNeuron->lcsubnet6.mpfx[2]);
    containerID |= uint32_t(thisNeuron->lcsubnet6.mpfx[1]) << 8;
    containerID |= uint32_t(thisNeuron->lcsubnet6.mpfx[0]) << 16;
    containerID |= uint32_t(plan.fragment) << 24;
    return containerID;
  }

  void syncPeerWhiteholeBindingsFrom(const Vector<Whitehole>& whiteholes)
  {
    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredBindings = {};
    if (thisNeuron != nullptr)
    {
      uint32_t containerID = localContainerID();
      desiredBindings.reserve(whiteholes.size());

      for (const Whitehole& whitehole : whiteholes)
      {
        portal_definition key = {};
        switchboard_whitehole_binding value = {};
        if (switchboardBuildWhiteholeBinding(whitehole, containerID, thisNeuron->lcsubnet6, key, value) == false)
        {
          continue;
        }

        desiredBindings.emplace_back(key, value);
      }
    }

    syncPeerWhiteholeBindingEntries(desiredBindings);
  }

  // The Neuron owns the complete local whitehole binding set.  A container
  // peer must receive that set as well as its own entries so a co-located
  // server can return an authenticated reply to another container's
  // whitehole.
  void syncPeerWhiteholeBindingEntries(Vector<std::pair<portal_definition, switchboard_whitehole_binding>>& desiredBindings)
  {
    prodigySyncOverlayValueMap(peer_program,
                               "whiteholes"_ctv,
                               installedPeerWhiteholeBindingKeys,
                               desiredBindings,
                               prodigyPortalDefinitionLess,
                               switchboardWhiteholeBindingEquals);
  }

  void syncPeerWhiteholeBindings(void)
  {
    syncPeerWhiteholeBindingsFrom(plan.whiteholes);
  }

  void clearPeerWhiteholeBindings(void)
  {
    static const Vector<Whitehole> noWhiteholes = {};
    syncPeerWhiteholeBindingsFrom(noWhiteholes);
  }

  template <typename Key, StringType MapName>
  static bool clearBPFMap(BPFProgram *program, MapName&& mapName)
  {
    if (program == nullptr)
    {
      return false;
    }
    bool ok = false;
    program->openMap(mapName, [&](int mapFD) -> void {
      if (mapFD < 0)
      {
        return;
      }
      ok = true;
      Key current = {}, next = {};
      int result = bpf_map_get_next_key(mapFD, nullptr, &next);
      while (result == 0)
      {
        current = next;
        if (bpf_map_delete_elem(mapFD, &current) != 0)
        {
          ok = false;
        }
        result = bpf_map_get_next_key(mapFD, &current, &next);
      }
    });
    return ok;
  }

  template <typename Key, StringType MapName>
  static bool syncBPFSet(BPFProgram *program, MapName&& mapName, const Vector<Key>& desired)
  {
    if (program == nullptr)
    {
      return false;
    }
    bool ok = false;
    program->openMap(mapName, [&](int mapFD) -> void {
      if (mapFD < 0)
      {
        return;
      }
      ok = true;
      Vector<Key> installed = {};
      Key current = {}, next = {};
      int result = bpf_map_get_next_key(mapFD, nullptr, &next);
      while (result == 0)
      {
        installed.push_back(next);
        current = next;
        result = bpf_map_get_next_key(mapFD, &current, &next);
      }
      ok &= result == -ENOENT || errno == ENOENT;

      __u8 present = 1;
      for (const Key& key : desired)
      {
        ok &= bpf_map_update_elem(mapFD, &key, &present, BPF_ANY) == 0;
      }
      for (const Key& key : installed)
      {
        bool retained = false;
        for (const Key& candidate : desired)
        {
          retained |= std::memcmp(&key, &candidate, sizeof(Key)) == 0;
        }
        if (retained == false)
        {
          ok &= bpf_map_delete_elem(mapFD, &key) == 0;
        }
      }
    });
    return ok;
  }

  bool clearAuthorizedTCPFlows(void)
  {
    return clearBPFMap<flow_key>(peer_program, "ct_tcp_flows"_ctv);
  }

  bool revokeAuthorizedTCPFlows(uint128_t peerAddress, uint16_t servicePort, bool advertisement)
  {
    if (peer_program == nullptr)
    {
      return false;
    }
    bool ok = false;
    peer_program->openMap("ct_tcp_flows"_ctv, [&](int mapFD) -> void {
      if (mapFD < 0)
      {
        return;
      }
      ok = true;
      Vector<flow_key> revoked = {};
      flow_key current = {}, next = {};
      int result = bpf_map_get_next_key(mapFD, nullptr, &next);
      while (result == 0)
      {
        if (authorizedTCPFlowMatchesRevokedPairing(next, peerAddress, servicePort, advertisement))
        {
          revoked.push_back(next);
        }
        current = next;
        result = bpf_map_get_next_key(mapFD, &current, &next);
      }
      ok &= result == -ENOENT || errno == ENOENT;
      for (const flow_key& flow : revoked)
      {
        ok &= bpf_map_delete_elem(mapFD, &flow) == 0;
      }
    });
    return ok;
  }

  // The retained-program path must not write a new policy layout into an
  // older pinned map. A missing or different-sized map requires reattachment.
  static bool containerNetworkPolicyMapCompatible(BPFProgram *program)
  {
    if (!program) return false;
    bool compatible = false;
    program->openMap("ct_net_policy"_ctv, [&](int fd) {
      bpf_map_info info = {}; __u32 size = sizeof(info);
      compatible = fd >= 0 && bpf_obj_get_info_by_fd(fd, &info, &size) == 0 &&
          info.type == BPF_MAP_TYPE_ARRAY && info.key_size == sizeof(__u32) &&
          info.value_size == sizeof(container_network_policy) && info.max_entries == 1;
    });
    return compatible;
  }

  enum class ContainerPreattachedProgramState : uint8_t
  {
    queryError,
    absent,
    present,
  };

  static ContainerPreattachedProgramState containerPreattachedProgramState(
      const NetDevice& device, enum bpf_attach_type attachType)
  {
    if (device.ifidx == 0) return ContainerPreattachedProgramState::queryError;
    struct bpf_prog_query_opts options = {};
    options.sz = sizeof(options);
    __u32 programID = 0;
    options.prog_ids = &programID;
    options.prog_cnt = 1;
    if (bpf_prog_query_opts(device.ifidx, attachType, &options) != 0)
    {
      return ContainerPreattachedProgramState::queryError;
    }
    return options.prog_cnt == 0 ? ContainerPreattachedProgramState::absent
                                 : ContainerPreattachedProgramState::present;
  }

  bool attachContainerIngressProgram(NetDevice& device, String& path,
                                     bool& tcpFlowMapReused, bool requireWormholeMaps)
  {
    tcpFlowMapReused = plan.networkAccess != ContainerNetworkAccess::declaredOnly;
    BPFProgram *attached = device.attachBPF(prodigyContainerIngressNetkitAttachType(), path, "ct_ingress"_ctv,
        [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
          switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
          (void)switchboardReusePinnedWormholeFlowMaps(obj, thisNeuron->eth.ifidx, inner_map_fds);
          if (plan.networkAccess == ContainerNetworkAccess::declaredOnly)
          {
            tcpFlowMapReused = switchboardReusePinnedContainerTCPFlowMap(obj, netdevs.host.ifidx, inner_map_fds);
          }
        });
    if (attached == nullptr ||
        (requireWormholeMaps && switchboardProgramUsesPinnedWormholeFlowMaps(
            attached, thisNeuron->eth.ifidx) == false) ||
        containerNetworkPolicyMapCompatible(attached) == false)
    {
      if (attached) device.detachBPF(prodigyContainerIngressNetkitAttachType());
      return false;
    }

    // A zero policy has no container fragment, so the kernel router rejects
    // packets until the caller has installed its final policy.
    container_network_policy denied = {};
    attached->setArrayElement("ct_net_policy"_ctv, 0, denied);
    primary_program = attached;
    return true;
  }

  void denyDeclaredNetwork(void)
  {
    container_network_policy denied = {};
    if (peer_program)
    {
      peer_program->setArrayElement("ct_net_policy"_ctv, 0, denied);
    }
    if (primary_program)
    {
      primary_program->setArrayElement("ct_net_policy"_ctv, 0, denied);
    }
  }

  void clearDeclaredNetworkPolicy()
  {
    (void)clearBPFMap<container_service_peer>(peer_program, "ct_sub_targets"_ctv);
    (void)clearBPFMap<container_service_peer>(primary_program, "ct_adv_sources"_ctv);
    (void)clearAuthorizedTCPFlows();
    denyDeclaredNetwork();
  }

  bool syncDeclaredNetworkPolicy(bool invalidateAuthorizedFlows = true)
  {
    if (plan.networkAccess != ContainerNetworkAccess::declaredOnly)
    {
      return true;
    }

    Vector<container_service_peer> subscriptionTargets = {};
    Vector<container_service_peer> advertisementSources = {};
    if (declaredNetworkPairingsValid(plan))
    {
      for (const auto& [service, pairings] : plan.subscriptionPairings)
      {
        (void)service;
        for (const SubscriptionPairing& pairing : pairings)
        {
          container_service_peer target = {};
          std::memcpy(target.address, &pairing.address, sizeof(target.address));
          target.port = htons(pairing.port);
          subscriptionTargets.push_back(target);
        }
      }
      for (const auto& [service, pairings] : plan.advertisementPairings)
      {
        uint16_t port = plan.advertisements[service].port;
        for (const AdvertisementPairing& pairing : pairings)
        {
          container_service_peer source = {};
          std::memcpy(source.address, &pairing.address, sizeof(source.address));
          source.port = htons(port);
          advertisementSources.push_back(source);
        }
      }
    }

    bool ok = (invalidateAuthorizedFlows == false || clearAuthorizedTCPFlows()) &&
              declaredNetworkPairingsValid(plan) &&
              syncBPFSet(peer_program, "ct_sub_targets"_ctv, subscriptionTargets) &&
              syncBPFSet(primary_program, "ct_adv_sources"_ctv, advertisementSources);
    if (ok == false)
    {
      clearDeclaredNetworkPolicy();
    }
    return ok;
  }

  bool tcpFlowMapsShared(void) const
  {
    uint32_t peerMapID = 0, primaryMapID = 0;
    auto readMapID = [](BPFProgram *program, uint32_t& mapID) -> void {
      if (program == nullptr)
      {
        return;
      }
      program->openMap("ct_tcp_flows"_ctv, [&](int mapFD) -> void {
        bpf_map_info info = {};
        __u32 bytes = sizeof(info);
        if (mapFD >= 0 && bpf_map_get_info_by_fd(mapFD, &info, &bytes) == 0)
        {
          mapID = info.id;
        }
      });
    };
    readMapID(peer_program, peerMapID);
    readMapID(primary_program, primaryMapID);
    return peerMapID != 0 && peerMapID == primaryMapID;
  }

  bool wormholeFlowMapsShared(void) const
  {
    return plan.wormholes.empty() ||
           (thisNeuron != nullptr &&
           switchboardProgramUsesPinnedWormholeFlowMaps(peer_program, thisNeuron->eth.ifidx) &&
           switchboardProgramUsesPinnedWormholeFlowMaps(primary_program, thisNeuron->eth.ifidx));
  }

  uint32_t desiredInterContainerMTU(String *failureReport = nullptr) const
  {
    if (thisNeuron == nullptr)
    {
      return 0;
    }

    const uint32_t configuredMTU = thisNeuron->configuredInterContainerMTU;
    const uint32_t hostMTU = thisNeuron->eth.mtu;
    const bool hasWormholes = plan.wormholes.empty() == false;
    // The netkit MTU owns private container delivery.  A Wormhole's public
    // ingress and authenticated reply paths enforce their own 1448-byte
    // contract after routing has identified them; applying that public
    // contract here would incorrectly shrink every private overlay flow.
    const uint32_t safeMTU = switchboardPacketBudgetRemoteInnerMTU(hostMTU, false);
    if (hasWormholes && switchboardPacketBudgetExternalIngressUnderlayMTUValid(hostMTU) == false)
    {
      basics_log("container wormhole mtu budget mismatch uuid=%llu hostMTU=%u required=%u hostIfidx=%u\n",
                 (unsigned long long)plan.uuid,
                 unsigned(hostMTU),
                 unsigned(switchboardPacketBudgetExternalIngressRequiredUnderlayMTU()),
                 unsigned(thisNeuron->eth.ifidx));
      if (failureReport && failureReport->size() == 0)
      {
        failureReport->snprintf<"host mtu {itoa} is below wormhole underlay minimum {itoa} for container {itoa}"_ctv>(
            uint64_t(hostMTU),
            uint64_t(switchboardPacketBudgetExternalIngressRequiredUnderlayMTU()),
            plan.uuid);
      }
      return 0;
    }

    if (configuredMTU != 0 && configuredMTU > safeMTU)
    {
      basics_log("container netkit mtu budget mismatch uuid=%llu configured=%u hostMTU=%u safeMTU=%u wormholes=%d hostIfidx=%u\n",
                 (unsigned long long)plan.uuid,
                 unsigned(configuredMTU),
                 unsigned(hostMTU),
                 unsigned(safeMTU),
                 int(hasWormholes),
                 unsigned(thisNeuron->eth.ifidx));
      if (failureReport && failureReport->size() == 0)
      {
        failureReport->snprintf<"inter-container mtu {itoa} exceeds safe underlay budget {itoa} for container {itoa}"_ctv>(
            uint64_t(configuredMTU),
            uint64_t(safeMTU),
            plan.uuid);
      }
      return 0;
    }

    return configuredMTU != 0 ? configuredMTU : safeMTU;
  }

  bool buildContainerNetworkPolicy(struct container_network_policy& networkPolicy, String *failureReport = nullptr) const
  {
    const char *networkAccessFailure = declaredNetworkAccessFailure(plan);
    if (networkAccessFailure != nullptr)
    {
      if (failureReport)
      {
        failureReport->assign(networkAccessFailure);
      }
      return false;
    }
    networkPolicy = {};
    networkPolicy.requiresPublic4 = needsAnyExternalAddressFamily(plan, ExternalAddressFamily::ipv4) ? 1 : 0;
    networkPolicy.requiresPublic6 = needsAnyExternalAddressFamily(plan, ExternalAddressFamily::ipv6) ? 1 : 0;
    networkPolicy.mode = plan.networkAccess == ContainerNetworkAccess::declaredOnly
                             ? CONTAINER_NETWORK_DECLARED_ONLY
                             : CONTAINER_NETWORK_UNRESTRICTED;
    networkPolicy.containerFragment = plan.fragment;
    networkPolicy.interContainerMTU = desiredInterContainerMTU(failureReport);
    return networkPolicy.interContainerMTU != 0;
  }

  bool applyHostMTUToNetkitPair(String *failureReport = nullptr)
  {
    uint32_t desiredMTU = desiredInterContainerMTU(failureReport);
    if (desiredMTU == 0)
    {
      return false;
    }

    // Keep the runtime-created container netkit pair on the same packet
    // budget as the fake-cluster underlay so container GSO skbs cannot grow
    // beyond the inter-container MTU and then get fail-closed by the egress
    // router. This path intentionally clamps GSO to one segment; the helper
    // itself leaves that policy to the caller.
    bool hostBudgetSet = netdevs.host.setPacketBudget(desiredMTU, 1);
    bool peerBudgetSet = netdevs.peer.setPacketBudget(desiredMTU, 1);
    basics_log("container netkit packet budget uuid=%llu desired=%u hostIfidx=%u peerIfidx=%u hostSet=%d peerSet=%d hostMTU=%u peerMTU=%u\n",
               (unsigned long long)plan.uuid,
               unsigned(desiredMTU),
               unsigned(netdevs.host.ifidx),
               unsigned(netdevs.peer.ifidx),
               int(hostBudgetSet),
               int(peerBudgetSet),
               unsigned(netdevs.host.mtu),
               unsigned(netdevs.peer.mtu));

    if (hostBudgetSet && peerBudgetSet)
    {
      return true;
    }

    if (failureReport && failureReport->size() == 0)
    {
      failureReport->snprintf<"failed to apply packet budget {itoa} to container netkit pair for container {itoa}"_ctv>(
          uint64_t(desiredMTU),
          plan.uuid);
    }

    return false;
  }

  // rescheduleIfCrashes == false for canaries, true otherwise under the justification these would be extensively tested binaries
  // triggering rare edge cases that are unlikely to be triggered again, AND we have an entire fleet running
  // this binary, so if this is bad those are bad too, and we can't take our app offline. this is the best choice
  // while we triage.

  void closeSocket(void)
  {
    if (Ring::socketIsClosing(this))
    {
      return;
    }

    if (isFixedFile)
    {
      if (fslot >= 0)
      {
        Ring::queueClose(this);
      }
      return;
    }

    // fd/fslot are a union; negative slot means no active descriptor.
    if (fslot < 0)
    {
      return;
    }

    basics_log("Container::closeSocket expected fixed-file socket uuid=%llu fd=%d fslot=%d\n",
               (unsigned long long)plan.uuid, fd, fslot);
    std::abort();
  }

  void enableKillSwitch(void)
  {
    killedOnPurpose = true;

    // A Brain may safely reissue killContainer after a lost acknowledgement.
    // Keep the original deadline and ownership rather than leaking timers and
    // indefinitely extending an uncooperative process's lifetime.
    if (killSwitch != nullptr)
    {
      return;
    }

    killSwitch = new TimeoutPacket();
    killSwitch->setTimeoutMs(plan.stopTimeoutSeconds() * 1000);

    killSwitch->identifier = plan.uuid;
    killSwitch->flags = uint64_t(NeuronTimeoutFlags::killContainer);
    // Route timeout to the Neuron instance, which is registered as a multiplexee
    killSwitch->originator = thisNeuron;

    Ring::queueTimeout(killSwitch);
  }

  void stop(void)
  {
    if (killedOnPurpose)
    {
      return;
    }

    // there's no advantage sending it a signal... which is a dumb 1 dimensional kill signal
    // since the signal will get handled through the same event loop as socket messages. so
    // we might as well just send a complex message

    // we MIGHT want to create a process for a coordinated handoff of resources from an old version of an application to a new one
    Message::construct(wBuffer, ContainerTopic::stop);
    Ring::queueSend(this);

    // set a timer after which if the pid is still active, we SIGKILL it
    enableKillSwitch();
  }

  void stopDrainedReplacement(void)
  {
    if (killedOnPurpose || replacementTCPStopIssued)
    {
      return;
    }

    // Every router has withdrawn new admissions, so the ordinary stop is the
    // drain signal: the application finishes its existing connections and
    // exits. The same kill switch bounds an application that never exits.
    replacementTCPStopIssued = true;
    stop();
  }

  // A started process has msTilHealthy to report healthy; until then nothing
  // judges it.  A plan without msTilHealthy is never judged, nor is a task,
  // which runs to completion without reporting healthy.
  void armHealthDeadline(void)
  {
    cancelHealthDeadline();
    healthyReportedSinceStart = false;
    // A new process starts its recovery from nothing. A hold outlives the
    // process: only a non-held frame or a healthy report clears it.
    recoveryProgress = {};
    recoveryProgressReported = false;
    recoveryLastAdvanceMs = 0;
    recoveryRelayPending = false;
    armHealthDeadlineIn(plan.config.msTilHealthy);
  }

  // Re-arms the running process's deadline without resetting its progress.
  void armHealthDeadlineIn(int64_t delayMs)
  {
    cancelHealthDeadline();
    if (plan.config.msTilHealthy == 0 || plan.config.type == ApplicationType::task)
    {
      return;
    }
    healthTimer = new TimeoutPacket();
    healthTimer->setTimeoutMs(uint64_t(std::max<int64_t>(delayMs, 1)));
    healthTimer->identifier = plan.uuid;
    healthTimer->flags = uint64_t(NeuronTimeoutFlags::healthDeadline);
    healthTimer->originator = thisNeuron;
    Ring::queueTimeout(healthTimer);
  }

  // The packet's completion deletes it; the container forgets it now.
  void cancelHealthDeadline(void)
  {
    if (healthTimer != nullptr)
    {
      Ring::queueCancelTimeout(healthTimer);
      healthTimer = nullptr;
    }
  }

  void noteHealthyReported(void)
  {
    healthyReportedSinceStart = true;
    cancelHealthDeadline();
    recoveryStallRelaunches = 0;
    recoveryStallRelaunchedAtMs = 0;
    recoveryStallReport.clear();
    plan.recoveryHeld = false;
    plan.recoveryHeldReason.clear();
    plan.recoveryHeldSinceMs = 0;
  }

  // Accepts one recoveryProgress frame by the contract's rules. Returns
  // true when it is recorded; *relayNow says the Brain must hear it now (a
  // held frame or the first frame of a phase).
  bool acceptRecoveryProgress(const ProdigyRecoveryProgress& frame, int64_t nowMs, bool& relayNow)
  {
    relayNow = false;
    // After healthy only held is accepted.
    if (healthyReportedSinceStart && !frame.held()) return false;
    if (frame.held())
    {
      const bool transition = !plan.recoveryHeld || plan.recoveryHeldReason != frame.reason;
      if (!plan.recoveryHeld) plan.recoveryHeldSinceMs = nowMs;
      plan.recoveryHeld = true;
      plan.recoveryHeldReason = frame.reason;
      // A held member is never judged by the deadline.
      cancelHealthDeadline();
      relayNow = transition;
      if (!transition) return false;
      return true;
    }
    const bool wasHeld = plan.recoveryHeld;
    const bool firstOfPhase = !recoveryProgressReported || frame.phase != recoveryProgress.phase;
    const bool advanced = !recoveryProgressReported || frame.advancesFrom(recoveryProgress);
    if (!advanced && !wasHeld) return false; // a heartbeat or a smaller value
    if (wasHeld)
    {
      plan.recoveryHeld = false;
      plan.recoveryHeldReason.clear();
      plan.recoveryHeldSinceMs = 0;
    }
    if (advanced)
    {
      recoveryProgress = frame;
      recoveryLastAdvanceMs = nowMs;
    }
    recoveryProgressReported = true;
    relayNow = firstOfPhase || wasHeld;
    // The cleared hold, or the first frame after the deadline was already
    // spent re-arming, resumes the stall bound from this advance.
    if (wasHeld && !healthyReportedSinceStart) armHealthDeadlineIn(prodigyRecoveryStallMs(plan.config));
    return true;
  }

  // At the health deadline: is the process still within its stall bound?
  // Returns the remaining time to wait, or 0 when it is due.
  int64_t recoveryStallRemainingMs(int64_t nowMs) const
  {
    if (!recoveryProgressReported) return 0;
    const int64_t due = recoveryLastAdvanceMs + prodigyRecoveryStallMs(plan.config);
    return due > nowMs ? due - nowMs : 0;
  }

  void cancelRecoveryRelay(void)
  {
    if (recoveryRelayTimer != nullptr)
    {
      Ring::queueCancelTimeout(recoveryRelayTimer);
      recoveryRelayTimer = nullptr;
    }
    recoveryRelayPending = false;
  }

  // The process its deadline was armed for still runs and has not reported
  // healthy.  A process being stopped, killed, destroyed or replaced in place
  // is judged by that path instead.
  bool missedHealthDeadline(void) const
  {
    return healthyReportedSinceStart == false && pid > 0 && waitidPending && killedOnPurpose == false &&
        pendingDestroy == false && inPlaceUpdateInProgress == false;
  }

  void disableKillSwitch(void)
  {
    if (killSwitch)
    {
      Ring::queueCancelTimeout(killSwitch);
    }
  }

  void ping(void)
  {
    Message::construct(wBuffer, ContainerTopic::ping);
    Ring::queueSend(this);
  }

  // configuration

  bool applyHostNetkitIPv4SourceValidationValues(String *failureReport = nullptr)
  {
    // L3 netkit host peers intentionally have no IPv4 address. A reply from a
    // container portal can use a host-local IPv4 source, so Linux must neither
    // reverse-path filter this peer nor reject that local source before the
    // host egress switchboard enforces its own policy.
    struct SysctlSetting
    {
      const char *name;
      const char *value;
      char expected;
    };
    const SysctlSetting settings[] = {
        {"rp_filter", "0", '0'},
        {"accept_local", "1", '1'},
    };

    String path;
    for (const SysctlSetting& setting : settings)
    {
      String settingName = {};
      settingName.assign(setting.name);
      path.assign("/proc/sys/net/ipv4/conf/"_ctv);
      path.append(netdevs.host.name);
      path.append("/"_ctv);
      path.append(setting.name);
      if (writeProcSysctlValue(path.c_str(), setting.value) == false)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to apply IPv4 source-validation policy {} on container netkit {} for container {itoa}"_ctv>(
              settingName,
              netdevs.host.name,
              plan.uuid);
        }
        basics_log("netkit IPv4 source-validation update failed uuid=%llu path=%s errno=%d(%s)\n",
                   (unsigned long long)plan.uuid,
                   path.c_str(),
                   errno,
                   strerror(errno));
        return false;
      }

      int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
      char actual[2] = {};
      ssize_t actualBytes = (fd >= 0) ? read(fd, actual, sizeof(actual)) : -1;
      if (fd >= 0)
      {
        ::close(fd);
      }
      if (actualBytes != 2 || actual[0] != setting.expected || actual[1] != '\n')
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to verify IPv4 source-validation policy {} on container netkit {} for container {itoa}"_ctv>(
              settingName,
              netdevs.host.name,
              plan.uuid);
        }
        basics_log("netkit IPv4 source-validation verification failed uuid=%llu path=%s bytes=%lld first=%u second=%u\n",
                   (unsigned long long)plan.uuid,
                   path.c_str(),
                   (long long)actualBytes,
                   unsigned(uint8_t(actual[0])),
                   unsigned(uint8_t(actual[1])));
        return false;
      }
    }

    return true;
  }

  // systemd-udevd applies per-interface sysctls asynchronously on netdev
  // creation; the source-validation values are written only after it has
  // initialized the host peer. Hosts without udev retain the direct policy
  // path. The wait runs through the command owner, which bounds output and
  // deadline, reaps with the Ring's waitid and kills the child if the awaiting
  // coroutine goes away, so the Ring keeps serving meanwhile.
  static ProdigyHostTask<bool> runNetkitUdevWait(CoroutineStack *coro, const String& command, String *failureReport)
  {
    String output;
    co_return co_await ProdigyCommandCapture::run(coro, command, output,
        ProdigyCommandCapture::Clock::now() + std::chrono::seconds(6), failureReport);
  }

  ProdigyHostTask<bool> waitForHostNetkitUdevInitializationAsync(CoroutineStack *coro, String *failureReport)
  {
    if (access("/run/udev/control", F_OK) != 0) co_return true;
    // Netkit names are generated from the numeric fragment, not shell input.
    String command = {};
    command.snprintf<"exec udevadm wait --initialized=yes --timeout=5 /sys/class/net/{}"_ctv>(netdevs.host.name);
    co_return co_await runNetkitUdevWait(coro, command, failureReport);
  }

  // Keep kernel-program adoption on its existing Ring owner. The asynchronous
  // preparation below must complete all Netlink acknowledgments before this
  // function can publish maps or make a restored container available.
  bool finishNetworkRestore(String *failureReport)
  {
    String path;
    // Container netkit routers are neuron runtime infrastructure, not per-image artifacts.
    struct container_network_policy networkPolicy = {};
    if (buildContainerNetworkPolicy(networkPolicy, failureReport) == false)
    {
      return false;
    }

    if (prodigyResolveContainerRouterBPFPath(plan.networkAccess, false, path, failureReport) == false)
    {
      return false;
    }
    peer_program = netdevs.host.loadPreattachedProgram(prodigyContainerEgressNetkitAttachType(), path);
    // The ordinary direct-link-local handoff is a host-side TCX attachment,
    // separate from the netkit peer link. Re-adopt it during retained-netkit
    // recovery; a missing or foreign handoff remains fail-closed.
    const auto handoffState = containerPreattachedProgramState(netdevs.host, BPF_TCX_INGRESS);
    if (handoffState == ContainerPreattachedProgramState::present)
      netkit_ingress_program = netdevs.host.loadPreattachedProgram(BPF_TCX_INGRESS, path);
    else if (handoffState == ContainerPreattachedProgramState::absent && peer_program != nullptr)
      netkit_ingress_program = switchboardAttachRetainedContainerLinkIngress(netdevs.host, path);
    if (netkit_ingress_program == nullptr || netkit_ingress_program->prog == nullptr ||
        std::strcmp(bpf_program__name(netkit_ingress_program->prog), "ct_link_ingress") != 0)
    {
      if (failureReport) failureReport->assign("container netkit ingress handoff unavailable"_ctv);
      return false;
    }

    if (prodigyResolveContainerRouterBPFPath(plan.networkAccess, true, path, failureReport) == false)
    {
      return false;
    }
    const auto primaryState = containerPreattachedProgramState(
        netdevs.host, prodigyContainerIngressNetkitAttachType());
    primary_program = netdevs.host.loadPreattachedProgram(prodigyContainerIngressNetkitAttachType(), path);
    bool primaryRepaired = false;
    container_network_policy retainedPeerPolicy = {};
    if (primary_program == nullptr)
    {
      // Repair only a positively observed absent ingress hook. A failed
      // query or a present-but-unloadable program may be a foreign/stale
      // attachment and must remain untouched for retirement to resolve.
      if (primaryState != ContainerPreattachedProgramState::absent || peer_program == nullptr ||
          switchboardProgramUsesPinnedWormholeFlowMaps(peer_program, thisNeuron->eth.ifidx) == false ||
          containerNetworkPolicyMapCompatible(peer_program) == false)
      {
        if (failureReport) failureReport->assign("container wormhole flow state unavailable"_ctv);
        return false;
      }
      bool peerPolicyRead = false;
      peer_program->openMap("ct_net_policy"_ctv, [&](int fd) {
        const __u32 key = 0;
        peerPolicyRead = fd >= 0 && bpf_map_lookup_elem(fd, &key, &retainedPeerPolicy) == 0;
      });
      struct timespec now = {};
      if (!peerPolicyRead || clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
          (retainedPeerPolicy.isolationDeadlineNs >
               uint64_t(now.tv_sec) * 1'000'000'000ULL + uint64_t(now.tv_nsec) &&
           !(retainedPeerPolicy.isolationOwnerHi || retainedPeerPolicy.isolationOwnerLo)))
      {
        if (failureReport) failureReport->assign("container retained network isolation unavailable"_ctv);
        return false;
      }
      if (retainedPeerPolicy.isolationDeadlineNs >
          uint64_t(now.tv_sec) * 1'000'000'000ULL + uint64_t(now.tv_nsec))
      {
        networkPolicy.isolationDeadlineNs = retainedPeerPolicy.isolationDeadlineNs;
        networkPolicy.isolationOwnerHi = retainedPeerPolicy.isolationOwnerHi;
        networkPolicy.isolationOwnerLo = retainedPeerPolicy.isolationOwnerLo;
      }
      bool tcpFlowMapReused = false;
      if (attachContainerIngressProgram(netdevs.host, path, tcpFlowMapReused, true) == false || !tcpFlowMapReused)
      {
        if (primary_program)
        {
          netdevs.host.detachBPF(prodigyContainerIngressNetkitAttachType());
          primary_program = nullptr;
        }
        if (failureReport) failureReport->assign("failed to restore absent container ingress bpf"_ctv);
        return false;
      }
      primaryRepaired = true;
    }
    auto abandonRepairedPrimary = [&]() -> bool {
      if (primaryRepaired && primary_program)
      {
        netdevs.host.detachBPF(prodigyContainerIngressNetkitAttachType());
        primary_program = nullptr;
      }
      return false;
    };
    // A retained netkit pair can outlive the program family that created it.
    // Do not write any maps or synchronize this candidate until both attached
    // programs prove they share the host's authoritative wormhole flow maps.
    // In particular, loadPreattachedProgram can identify a stale program by
    // attach type before its map contract has been validated.
    if (peer_program == nullptr || primary_program == nullptr || wormholeFlowMapsShared() == false ||
        !containerNetworkPolicyMapCompatible(peer_program) || !containerNetworkPolicyMapCompatible(primary_program))
    {
      if (failureReport)
      {
        failureReport->assign("container wormhole flow state unavailable"_ctv);
      }
      return abandonRepairedPrimary();
    }

    // Do not silently heal an unexpired retained isolation during reconnect.
    struct timespec now = {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) return abandonRepairedPrimary();
    const uint64_t nowNs = uint64_t(now.tv_sec) * 1'000'000'000ULL + uint64_t(now.tv_nsec);
    container_network_policy retained[2] = {}; bool read[2] = {};
    if (primaryRepaired)
    {
      retained[0] = retainedPeerPolicy; retained[1] = retainedPeerPolicy;
      read[0] = true; read[1] = true;
    }
    else
    {
      BPFProgram *programs[] = {peer_program, primary_program};
      for (unsigned i = 0; i < 2; ++i) programs[i]->openMap("ct_net_policy"_ctv, [&](int fd) {
        const __u32 key = 0;
        read[i] = fd >= 0 && bpf_map_lookup_elem(fd, &key, &retained[i]) == 0;
      });
    }
    if (!read[0] || !read[1]) return abandonRepairedPrimary();
    const bool active0 = retained[0].isolationDeadlineNs > nowNs;
    const bool active1 = retained[1].isolationDeadlineNs > nowNs;
    if (active0 != active1 || (active0 &&
        (retained[0].isolationDeadlineNs != retained[1].isolationDeadlineNs ||
         retained[0].isolationOwnerHi != retained[1].isolationOwnerHi ||
         retained[0].isolationOwnerLo != retained[1].isolationOwnerLo ||
         !(retained[0].isolationOwnerHi || retained[0].isolationOwnerLo)))) return abandonRepairedPrimary();
    if (active0) {
      networkPolicy.isolationDeadlineNs = retained[0].isolationDeadlineNs;
      networkPolicy.isolationOwnerHi = retained[0].isolationOwnerHi;
      networkPolicy.isolationOwnerLo = retained[0].isolationOwnerLo;
    }
    peer_program->setArrayElement("lc_subnet"_ctv, 0, thisNeuron->lcsubnet6);
    peer_program->setArrayElement("mac_map"_ctv, 0, thisNeuron->eth.mac);
    peer_program->setArrayElement("gw_mac_map"_ctv, 0, thisNeuron->eth.gateway_mac);
    peer_program->setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);
    thisNeuron->syncWhiteholeBindingsForContainerPeer(this);

    primary_program->setArrayElement("lc_subnet"_ctv, 0, thisNeuron->lcsubnet6);
    if (!primaryRepaired) primary_program->setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    if (plan.networkAccess == ContainerNetworkAccess::declaredOnly &&
        (tcpFlowMapsShared() == false || syncDeclaredNetworkPolicy() == false))
    {
      if (failureReport)
      {
        failureReport->assign("declared network state unavailable"_ctv);
      }
      return abandonRepairedPrimary();
    }

    bool synced = syncContainerDeviceMaps(this, false, failureReport);
    if (!synced) return abandonRepairedPrimary();
    if (primaryRepaired) primary_program->setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);
    syncPeerOverlayRoutingProgram();
    thisNeuron->syncContainerSwitchboardRuntime(this);
    return true;
  }

  static void retireRestoreDescriptor(int& descriptor)
  {
    if (descriptor < 0) return;
    // Outside the running event loop there is no completion owner to retire a
    // close. Runtime recovery always uses Ring; shutdown still releases its FD.
    if (Ring::getRingFD() <= 0 || Ring::shuttingDown)
    {
      ::close(std::exchange(descriptor, -1));
      return;
    }
    struct Closing final : SocketBase, RingMultiplexer
    {
      explicit Closing(int value)
      {
        fd = value;
        RingDispatcher::installMultiplexee(static_cast<SocketBase *>(this), this);
        Ring::queueClose(this, true);
      }
      void closeHandler(void *) override
      {
        RingDispatcher::eraseMultiplexee(static_cast<SocketBase *>(this));
        delete this;
      }
    };
    (void)new Closing(std::exchange(descriptor, -1));
  }

  // An unpublished retained-process wrapper does not own the live application's
  // lifetime. Its abandoned recovery must not remove that application's netkit
  // pair. Pending Netlink streams detach their callbacks during destruction.
  void abandonRetainedNetworkForNeuronReplacement()
  {
    netdevs.host.ifidx = 0;
    netdevs.peer.ifidx = 0;
    retireRestoreDescriptor(pidfd);
    retireRestoreDescriptor(cgroup);
  }

  ProdigyHostTask<bool> restoreNetworkAsync(CoroutineStack *coro, String *failureReport = nullptr,
      std::function<bool()> current = {})
  {
    if (coro == nullptr)
    {
      if (failureReport) failureReport->assign("network restore requires a coroutine owner"_ctv);
      co_return false;
    }
    // Namespace descriptors outlive all socket creation; no coroutine suspends
    // while the Ring thread is inside the container's namespace.
    struct NamespaceDescriptors
    {
      int host = -1;
      int peer = -1;
      ~NamespaceDescriptors()
      {
        Container::retireRestoreDescriptor(peer);
        Container::retireRestoreDescriptor(host);
      }
    } namespaces;
    namespaces.host = Filesystem::openFileAt(-1, "/proc/self/ns/net"_ctv, O_RDONLY | O_CLOEXEC);
    String path;
    path.snprintf<"/proc/{itoa}/ns/net"_ctv>(pid);
    namespaces.peer = Filesystem::openFileAt(-1, path, O_RDONLY | O_CLOEXEC);
    if (namespaces.host < 0 || namespaces.peer < 0)
    {
      if (failureReport) failureReport->assign("failed to open retained container network namespace"_ctv);
      co_return false;
    }

    netdevs.setNames(String {plan.fragment});
    NetDevice loopback;
    loopback.name.assign("lo"_ctv);
    if (!netdevs.peer.moveSocketToNamespace(namespaces.peer, namespaces.host) ||
        !loopback.moveSocketToNamespace(namespaces.peer, namespaces.host))
    {
      if (failureReport) failureReport->assign("failed to create retained network namespace sockets"_ctv);
      co_return false;
    }
    auto isCurrent = [&]() { return !current || current(); };
    if (!isCurrent()) co_return false;
    auto joinIndependent = [](auto startFirst, auto startSecond) {
      return ProdigyHostCompletion<int>([startFirst, startSecond](std::function<void(int)> done) mutable {
        struct Join { unsigned remaining = 2; int error = 0; std::function<void(int)> done; };
        auto join = std::make_shared<Join>();
        join->done = std::move(done);
        auto complete = [join](int result) {
          if (result < 0 && join->error == 0) join->error = result;
          if (--join->remaining == 0) join->done(join->error);
        };
        startFirst(complete);
        startSecond(complete);
      });
    };

    // Resolve independent interfaces together. Both completions settle before
    // the coroutine can leave and destroy either response destination.
    const int resolved = co_await joinIndependent(
        [&](auto complete) { loopback.getInfoAsync(complete); },
        [&](auto complete) { netdevs.getInfoAsync(complete); });
    if (!isCurrent()) co_return false;
    if (resolved < 0 || loopback.ifidx == 0 || netdevs.host.ifidx == 0 || netdevs.peer.ifidx == 0)
    {
      if (failureReport) failureReport->snprintf<"failed to resolve retained container network interfaces: result={itoa} loopback={itoa} host={itoa} peer={itoa}"_ctv>(
          resolved, loopback.ifidx, netdevs.host.ifidx, netdevs.peer.ifidx);
      co_return false;
    }

    const uint32_t desiredMTU = desiredInterContainerMTU(failureReport);
    if (desiredMTU == 0) co_return false;
    // One peer-namespace batch applies loopback state and the peer packet
    // budget; the independent host budget is submitted in the same Ring turn.
    netdevs.peer.generateRequest([&](NetlinkMessage *request) {
      netdevs.peer.socket.bringUpInterface(request, 0, loopback.ifidx);
    });
    netdevs.peer.generateRequest([&](NetlinkMessage *request) {
      netdevs.peer.socket.setInterfacePacketBudget(request, 0, netdevs.peer.ifidx, desiredMTU, 1);
    });
    netdevs.host.generateRequest([&](NetlinkMessage *request) {
      netdevs.host.socket.setInterfacePacketBudget(request, 0, netdevs.host.ifidx, desiredMTU, 1);
    });
    const int configured = co_await joinIndependent(
        [&](auto complete) { netdevs.peer.flushAsync(complete); },
        [&](auto complete) { netdevs.host.flushAsync(complete); });
    if (!isCurrent()) co_return false;
    if (configured < 0)
    {
      if (failureReport) failureReport->snprintf<"kernel rejected retained container network configuration: result={itoa}"_ctv>(configured);
      co_return false;
    }
    netdevs.host.mtu = netdevs.peer.mtu = desiredMTU;

    if (co_await waitForHostNetkitUdevInitializationAsync(coro, failureReport) == false) co_return false;
    if (!isCurrent()) co_return false;
    if (applyHostNetkitIPv4SourceValidationValues(failureReport) == false) co_return false;
    // A retained namespace may predate host-scope IPv4 whitehole addresses.
    // Converting one can flush and replace the IPv4 default route, so the
    // default-route MTU below is applied after it.
    bool convertedIPv4Whiteholes = false;
    if (installContainerWhiteholeIPv4Addresses(netdevs.peer, plan.whiteholes, convertedIPv4Whiteholes) == false)
    {
      if (failureReport) failureReport->snprintf<"failed to restore host-scope ipv4 whitehole addresses for container {itoa}"_ctv>(plan.uuid);
      co_return false;
    }
    if (convertedIPv4Whiteholes)
    {
      basics_log("restoreNetwork converted retained ipv4 whitehole addresses to host scope uuid=%llu\n",
                 (unsigned long long)plan.uuid);
    }
    // A retained namespace may predate deprecated whitehole addresses; replace
    // them in place so an unbound socket keeps the container source.
    if (installContainerWhiteholeIPv6Addresses(netdevs.peer, plan.whiteholes) == false)
    {
      if (failureReport) failureReport->snprintf<"failed to restore deprecated ipv6 whitehole addresses for container {itoa}"_ctv>(plan.uuid);
      co_return false;
    }
    if (installContainerPublicDefaultRouteMTU(netdevs.peer, desiredInterContainerMTU(failureReport), plan.wormholes.empty() == false) == false)
    {
      if (failureReport) failureReport->snprintf<"failed to restore public default-route mtu for container {itoa}"_ctv>(plan.uuid);
      co_return false;
    }
    co_return finishNetworkRestore(failureReport);
  }

  // Suspends once, for the host peer's udev initialization (see
  // waitForHostNetkitUdevInitializationAsync); coro carries that wait. On
  // resumption nothing of this container is touched if it was destroyed
  // meanwhile, and the setup fails if `current` says the start is no longer
  // wanted; either way the caller's failure path tears down what was built.
  ProdigyHostTask<bool> setupNetworkAsync(CoroutineStack *coro, String *failureReport = nullptr,
      std::function<bool()> current = {})
  {
    int hostnetnsfd = Filesystem::openFileAt(-1, "/proc/self/ns/net"_ctv, O_RDONLY);
    if (hostnetnsfd < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open host netns for container {itoa}: {}"_ctv>(plan.uuid, String(strerror(errno)));
      }
      basics_log("setupNetwork failed uuid=%llu reason=open-host-netns errno=%d(%s)\n",
                 (unsigned long long)plan.uuid, errno, strerror(errno));
      co_return false;
    }

    String path;
    path.snprintf<"/proc/{itoa}/ns/net"_ctv>(pid);
    int peernetnsfd = Filesystem::openFileAt(-1, path, O_RDONLY);
    if (peernetnsfd < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open peer netns for container {itoa}: {}"_ctv>(plan.uuid, String(strerror(errno)));
      }
      basics_log("setupNetwork failed uuid=%llu reason=open-peer-netns path=%s errno=%d(%s)\n",
                 (unsigned long long)plan.uuid, path.c_str(), errno, strerror(errno));
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    const uint32_t existingHostIfidx = if_nametoindex(netdevs.host.name.c_str());
    if (existingHostIfidx != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container netkit host name {} already exists at ifindex {itoa} for container {itoa}"_ctv>(
            netdevs.host.name,
            uint64_t(existingHostIfidx),
            plan.uuid);
      }
      basics_log("setupNetwork failed uuid=%llu reason=netkit-name-collision host=%s ifidx=%u\n",
                 (unsigned long long)plan.uuid,
                 netdevs.host.name.c_str(),
                 unsigned(existingHostIfidx));
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }

    netdevs.createPair(pid, NETKIT_SCRUB_NONE, NETKIT_SCRUB_NONE);
    netdevs.peer.moveSocketToNamespace(peernetnsfd, hostnetnsfd);
    if (bringContainerLoopbackUp(peernetnsfd, hostnetnsfd, plan.uuid, failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }
    netdevs.getInfo();
    netdevs.peer.getInfo();

    if (netdevs.host.ifidx == 0 || netdevs.peer.ifidx == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create container netkit pair {} / {} for container {itoa}"_ctv>(
            netdevs.host.name,
            netdevs.peer.name,
            plan.uuid);
      }
      basics_log("setupNetwork failed uuid=%llu reason=netkit-pair-validation host=%s hostIfidx=%u peer=%s peerIfidx=%u\n",
                 (unsigned long long)plan.uuid,
                 netdevs.host.name.c_str(),
                 unsigned(netdevs.host.ifidx),
                 netdevs.peer.name.c_str(),
                 unsigned(netdevs.peer.ifidx));
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }

    prodigyTraceContainerStage("neuron-netkit-created", plan.config.deploymentID(), plan.uuid);
    auto& host = netdevs.host;
    auto& peer = netdevs.peer;

    if (applyHostMTUToNetkitPair(failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    host.bringUp();
    peer.bringUp();

    const std::weak_ptr<uint8_t> lifetime = storageLifetime;
    bool udevInitialized = co_await waitForHostNetkitUdevInitializationAsync(coro, failureReport);
    if (lifetime.expired())
    {
      // Destroyed while udev ran: its destroy path owns the netkit pair.
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }
    if (udevInitialized && current && current() == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container {itoa} start was superseded during network setup"_ctv>(plan.uuid);
      }
      udevInitialized = false;
      errno = ECANCELED;
    }
    if (udevInitialized == false || applyHostNetkitIPv4SourceValidationValues(failureReport) == false)
    {
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }


    for (const IPPrefix& prefix : plan.addresses)
    {
      peer.addIP(prefix);

      if (prefix.network.is6 && prefix.cidr == 128 &&
          switchboardContainerDestinationIPv6(prefix.network.v6))
      {
        char addressText[INET6_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET6, prefix.network.v6, addressText, sizeof(addressText)))
        {
          String address;
          address.assign(addressText);
          host.addDirectRoute(address, 128, AF_INET6);
        }
      }
    }

    // IPv4 has no deprecated state; host scope keeps an IPv4 whitehole out of
    // default source selection.
    bool convertedIPv4Whiteholes = false;
    if (installContainerWhiteholeIPv4Addresses(peer, plan.whiteholes, convertedIPv4Whiteholes) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to install host-scope ipv4 whitehole addresses for container {itoa}"_ctv>(plan.uuid);
      }
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }

    if (installContainerWhiteholeIPv6Addresses(peer, plan.whiteholes) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to install deprecated ipv6 whitehole addresses for container {itoa}"_ctv>(plan.uuid);
      }
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }

    for (const Wormhole& wormhole : plan.wormholes)
    {
      const IPAddress& address = wormholeSwitchboardAddress(wormhole);
      if (address.isNull() || address.is6)
      {
        continue;
      }

      IPPrefix wormholeAddress = {};
      wormholeAddress.network = address;
      wormholeAddress.cidr = 32;
      peer.addIP(wormholeAddress);
    }

    peer.addDefaultRoutes();

    // Mesh subscriptions target datacenter-scoped container IPv6s (prefix11 + dpfx + machine + fragment).
    // Add datacenter-wide /96 routes so cross-machine container traffic is routable from this netns.
    installContainerMeshRoutes(peer);
    if (installContainerPublicDefaultRouteMTU(peer, desiredInterContainerMTU(failureReport), plan.wormholes.empty() == false) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to install public default-route mtu for container {itoa}"_ctv>(plan.uuid);
      }
      ::close(peernetnsfd);
      ::close(hostnetnsfd);
      co_return false;
    }

    struct container_network_policy networkPolicy = {};
    if (buildContainerNetworkPolicy(networkPolicy, failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    // add us to host map
    prodigyTraceContainerStage("neuron-netkit-routes-prepared", plan.config.deploymentID(), plan.uuid);
    if (thisNeuron->ensureHostNetworkingReady(failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    if (thisNeuron->tcx_ingress_program == nullptr || thisNeuron->tcx_egress_program == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container veth networking requires host router bpf programs for container {itoa}"_ctv>(plan.uuid);
      }
      basics_log("setupNetwork failed uuid=%llu reason=missing-host-router-bpf ingress=%d egress=%d\n",
                 (unsigned long long)plan.uuid,
                 int(thisNeuron->tcx_ingress_program != nullptr),
                 int(thisNeuron->tcx_egress_program != nullptr));
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    if (prodigyResolveContainerRouterBPFPath(plan.networkAccess, false, path, failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }
    prodigyTraceContainerStage("neuron-host-router-ready", plan.config.deploymentID(), plan.uuid);
    peer_program = host.attachBPF(prodigyContainerEgressNetkitAttachType(), path, "ct_egress"_ctv,
                                  [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                    switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
                                    (void)switchboardReusePinnedWhiteholeReplyFlowMap(obj, thisNeuron->eth.ifidx, inner_map_fds);
                                    (void)switchboardReusePinnedWormholeFlowMaps(obj, thisNeuron->eth.ifidx, inner_map_fds);
                                  });
    if (peer_program == nullptr ||
        (plan.wormholes.empty() == false &&
         switchboardProgramUsesPinnedWormholeFlowMaps(peer_program, thisNeuron->eth.ifidx) == false))
    {
      if (peer_program)
      {
        host.detachBPF(prodigyContainerEgressNetkitAttachType());
        peer_program = nullptr;
      }
      if (failureReport)
      {
        failureReport->snprintf<"failed to attach container egress bpf for container {itoa} path={}"_ctv>(plan.uuid, path);
      }
      basics_log("setupNetwork failed uuid=%llu reason=attach-container-egress-bpf path=%s\n",
                 (unsigned long long)plan.uuid, path.c_str());
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    prodigyTraceContainerStage("neuron-egress-attached", plan.config.deploymentID(), plan.uuid);
    peer_program->setArrayElement("lc_subnet"_ctv, 0, thisNeuron->lcsubnet6);
    peer_program->setArrayElement("mac_map"_ctv, 0, thisNeuron->eth.mac);
    peer_program->setArrayElement("gw_mac_map"_ctv, 0, thisNeuron->eth.gateway_mac);
    peer_program->setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    netkit_ingress_program = switchboardAttachRetainedContainerLinkIngress(host, path);
    if (netkit_ingress_program == nullptr)
    {
      host.detachBPF(prodigyContainerEgressNetkitAttachType());
      peer_program = nullptr;
      if (failureReport) failureReport->assign("failed to attach container netkit ingress handoff"_ctv);
      co_return false;
    }

    thisNeuron->syncWhiteholeBindingsForContainerPeer(this);

    if (plan.networkAccess == ContainerNetworkAccess::declaredOnly &&
        switchboardPinContainerTCPFlowMap(peer_program, netdevs.host.ifidx) == false)
    {
      (void)containerBPFDetached(host, netkit_ingress_program, BPF_TCX_INGRESS);
      if (failureReport)
      {
        failureReport->assign("failed to pin declared-network TCP flow state"_ctv);
      }
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    if (prodigyResolveContainerRouterBPFPath(plan.networkAccess, true, path, failureReport) == false)
    {
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }
    bool tcpFlowMapReused = false;
    if (attachContainerIngressProgram(host, path, tcpFlowMapReused, !plan.wormholes.empty()) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to attach container ingress bpf for container {itoa} path={}"_ctv>(plan.uuid, path);
      }
      basics_log("setupNetwork failed uuid=%llu reason=attach-container-ingress-bpf path=%s\n",
                 (unsigned long long)plan.uuid, path.c_str());
      if (plan.networkAccess == ContainerNetworkAccess::declaredOnly)
      {
        switchboardUnpinContainerTCPFlowMap(netdevs.host.ifidx);
      }
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }
    prodigyTraceContainerStage("neuron-ingress-attached", plan.config.deploymentID(), plan.uuid);
    primary_program->setArrayElement("lc_subnet"_ctv, 0, thisNeuron->lcsubnet6);
    primary_program->setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    if (plan.networkAccess == ContainerNetworkAccess::declaredOnly &&
        (tcpFlowMapReused == false || tcpFlowMapsShared() == false))
    {
      if (failureReport)
      {
        failureReport->assign("failed to share declared-network TCP flow state"_ctv);
      }
      switchboardUnpinContainerTCPFlowMap(netdevs.host.ifidx);
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    if (syncDeclaredNetworkPolicy() == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to sync declared network pairings"_ctv);
      }
      switchboardUnpinContainerTCPFlowMap(netdevs.host.ifidx);
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    if (syncContainerDeviceMaps(this, false, failureReport) == false)
    {
      if (plan.networkAccess == ContainerNetworkAccess::declaredOnly)
      {
        switchboardUnpinContainerTCPFlowMap(netdevs.host.ifidx);
      }
      if (peernetnsfd >= 0)
      {
        ::close(peernetnsfd);
      }
      if (hostnetnsfd >= 0)
      {
        ::close(hostnetnsfd);
      }
      co_return false;
    }

    syncPeerOverlayRoutingProgram();
    thisNeuron->syncContainerSwitchboardRuntime(this);

    if (peernetnsfd >= 0)
    {
      ::close(peernetnsfd);
    }
    if (hostnetnsfd >= 0)
    {
      ::close(hostnetnsfd);
    }
    co_return true;
  }

  bool removeVerifiedResidualColdRestartNetkit(String *failureReport = nullptr)
  {
    if (plan.useHostNetworkNamespace)
    {
      return true;
    }

    NetkitPair probe;
    probe.setNames(String {plan.fragment});
    ProdigyResidualNetkitEvidence evidence = {};

    auto lookup = [&]() -> bool {
      errno = 0;
      evidence.ifindex = if_nametoindex(probe.host.name.c_str());
      if (evidence.ifindex == 0)
      {
        return errno == ENODEV || errno == ENXIO;
      }
      return true;
    };

    if (lookup() == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"cold restart netkit lookup indeterminate for {}: {}"_ctv>(
            probe.host.name,
            String(strerror(errno)));
      }
      return false;
    }
    if (evidence.ifindex == 0)
    {
      return true;
    }

    const uint32_t expectedIfindex = evidence.ifindex;
    bool responseSeen = false;
    bool responseComplete = false;
    probe.generateRequest([&](NetlinkMessage *request) {
      probe.socket.getInterface(request, 0, probe.host.name);
    });
    if (probe.flushChecked() == false ||
        probe.readResponseChecked([&](uint16_t nlmsgType, uint32_t, void *messageData, uint32_t messageLength) {
          if (responseSeen || nlmsgType != RTM_NEWLINK || messageData == nullptr ||
              messageLength < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
          {
            return;
          }
          responseSeen = true;
          auto *interface = static_cast<struct ifinfomsg *>(messageData);
          if (uint32_t(interface->ifi_index) != expectedIfindex)
          {
            return;
          }

          bool attributesComplete = true;
          int remaining = int(messageLength - NLMSG_LENGTH(sizeof(struct ifinfomsg)));
          for (auto *attribute = IFLA_RTA(interface); RTA_OK(attribute, remaining);
               attribute = RTA_NEXT(attribute, remaining))
          {
            const int payload = RTA_PAYLOAD(attribute);
            if (attribute->rta_type == IFLA_IFNAME && payload > 0)
            {
              const char *name = static_cast<const char *>(RTA_DATA(attribute));
              const size_t actualLength = strnlen(name, size_t(payload));
              evidence.exactName = actualLength + 1 <= size_t(payload) &&
                                   actualLength == probe.host.name.size() &&
                                   std::memcmp(name, probe.host.name.c_str(), actualLength) == 0;
            }
            else if (attribute->rta_type == IFLA_LINK && payload >= int(sizeof(uint32_t)))
            {
              std::memcpy(&evidence.peerIfindex, RTA_DATA(attribute), sizeof(evidence.peerIfindex));
            }
            else if (attribute->rta_type == IFLA_LINKINFO)
            {
              int linkRemaining = payload;
              for (auto *link = static_cast<struct rtattr *>(RTA_DATA(attribute)); RTA_OK(link, linkRemaining);
                   link = RTA_NEXT(link, linkRemaining))
              {
                const int linkPayload = RTA_PAYLOAD(link);
                if (link->rta_type == IFLA_INFO_KIND && linkPayload > 0)
                {
                  const char *kind = static_cast<const char *>(RTA_DATA(link));
                  const size_t kindLength = strnlen(kind, size_t(linkPayload));
                  evidence.netkit = kindLength == sizeof("netkit") - 1 &&
                                    kindLength + 1 <= size_t(linkPayload) &&
                                    std::memcmp(kind, "netkit", sizeof("netkit") - 1) == 0;
                }
                else if (link->rta_type == IFLA_INFO_DATA)
                {
                  int dataRemaining = linkPayload;
                  for (auto *data = static_cast<struct rtattr *>(RTA_DATA(link)); RTA_OK(data, dataRemaining);
                       data = RTA_NEXT(data, dataRemaining))
                  {
                    if (data->rta_type == IFLA_NETKIT_MODE &&
                        RTA_PAYLOAD(data) >= int(sizeof(uint32_t)))
                    {
                      uint32_t mode = 0;
                      std::memcpy(&mode, RTA_DATA(data), sizeof(mode));
                      evidence.l3 = mode == NETKIT_L3;
                    }
                  }
                  attributesComplete = attributesComplete && dataRemaining == 0;
                }
              }
              attributesComplete = attributesComplete && linkRemaining == 0;
            }
          }
          responseComplete = attributesComplete && remaining == 0;
        }) == false)
    {
      responseComplete = false;
    }

    if (prodigyResidualNetkitAction(responseSeen && responseComplete, evidence) !=
        ProdigyResidualNetkitAction::destroy)
    {
      if (failureReport)
      {
        failureReport->snprintf<"cold restart netkit ownership unproven for {} ifindex {itoa}"_ctv>(
            probe.host.name,
            uint64_t(expectedIfindex));
      }
      return false;
    }

    probe.generateRequest([&](NetlinkMessage *request) {
      probe.socket.destroyNetDevice(request, 0, evidence.ifindex);
    });
    if (probe.flushDiscardChecked() == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"cold restart netkit removal failed for {} ifindex {itoa}"_ctv>(
            probe.host.name,
            uint64_t(evidence.ifindex));
      }
      return false;
    }

    evidence = {};
    if (lookup() == false || evidence.ifindex != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"cold restart netkit removal not observed for {}"_ctv>(probe.host.name);
      }
      return false;
    }
    return true;
  }

  static bool containerBPFDetached(NetDevice& device, BPFProgram *&program, enum bpf_attach_type attachType)
  {
    if (attachType == BPF_TCX_INGRESS) switchboardReleaseContainerLinkIngress(device.ifidx);
    if (program)
    {
      device.detachBPF(attachType);
      program = nullptr;
    }
    if (device.ifidx == 0)
    {
      return true;
    }

    __u32 programID = 0;
    struct bpf_prog_query_opts options = {};
    options.sz = sizeof(options);
    options.prog_ids = &programID;
    options.prog_cnt = 1;
    return bpf_prog_query_opts(device.ifidx, attachType, &options) == 0 && options.prog_cnt == 0;
  }

  bool destroyContainerNetDevicePair(void)
  {
    if (netdevs.areActive() == false)
    {
      return true;
    }

    using IfindexState = ProdigyContainerDeviceMapCoordinator::IfindexState;
    uint32_t hostIfidx = networkDeviceRetirementIfidx ? networkDeviceRetirementIfidx : netdevs.host.ifidx;
    networkDeviceRetirementIfidx = hostIfidx;
    auto queryName = [&](uint32_t& observedIfindex) -> IfindexState {
      errno = 0;
      observedIfindex = if_nametoindex(netdevs.host.name.c_str());
      if (observedIfindex != 0)
      {
        return IfindexState::present;
      }
      return errno == ENODEV || errno == ENXIO ? IfindexState::absent : IfindexState::unknown;
    };
    auto queryIfindex = [](uint32_t ifindex) -> IfindexState {
      char name[IF_NAMESIZE] = {};
      errno = 0;
      if (if_indextoname(ifindex, name) != nullptr)
      {
        return IfindexState::present;
      }
      return errno == ENODEV || errno == ENXIO
                 ? IfindexState::absent
                 : IfindexState::unknown;
    };
    auto decide = [&]() -> ProdigyContainerDeviceMapCoordinator::RetirementAction {
      uint32_t nameIfindex = 0;
      IfindexState nameState = queryName(nameIfindex);
      IfindexState indexState = queryIfindex(hostIfidx);
      return ProdigyContainerDeviceMapCoordinator::retirementAction(
          networkDeviceObserveOnly, hostIfidx, nameIfindex, nameState, indexState);
    };

    auto action = decide();
    if (action == ProdigyContainerDeviceMapCoordinator::RetirementAction::destroy)
    {
      // Once deletion is issued, retries only observe: both the name and ifindex can be ABA-reused.
      networkDeviceObserveOnly = true;
      netdevs.destroyPair();
      action = decide();
    }
    else if (action == ProdigyContainerDeviceMapCoordinator::RetirementAction::observe)
    {
      networkDeviceObserveOnly = true;
    }
    if (action != ProdigyContainerDeviceMapCoordinator::RetirementAction::complete)
    {
      return false;
    }
    netdevs.host.ifidx = 0;
    netdevs.peer.ifidx = 0;
    netdevs.host.name.clear();
    netdevs.peer.name.clear();
    return true;
  }

  bool cleanupNetwork(void)
  {
    if (networkCleanupComplete)
    {
      return true;
    }
    if (plan.useHostNetworkNamespace)
    {
      for (const IPPrefix& prefix : plan.addresses)
      {
        removeAddressFromDevice(thisNeuron->eth, prefix);
      }
      networkCleanupComplete = true;
      return true;
    }

    if (deviceMapReserved && syncContainerDeviceMaps(this, true) == false)
    {
      networkCleanupPending = true;
      networkCleanupAttempts = ProdigyContainerDeviceMapCoordinator::nextRecoveryAttempt(networkCleanupAttempts);
      return false;
    }

    if (plan.networkAccess == ContainerNetworkAccess::declaredOnly)
    {
      switchboardUnpinContainerTCPFlowMap(netdevs.host.ifidx);
    }
    bool detached = containerBPFDetached(netdevs.host, netkit_ingress_program, BPF_TCX_INGRESS);
    detached = containerBPFDetached(netdevs.host, peer_program, prodigyContainerEgressNetkitAttachType()) && detached;
    detached = containerBPFDetached(netdevs.host, primary_program, prodigyContainerIngressNetkitAttachType()) && detached;
    if (detached == false)
    {
      basics_log("container network BPF detach unverified uuid=%llu fragment=%u ifidx=%u\n",
                 (unsigned long long)plan.uuid,
                 unsigned(plan.fragment),
                 unsigned(netdevs.host.ifidx));
    }
    uint32_t retiredIfidx = deviceMapReserved
                                ? deviceMapIfidx
                                : (networkDeviceRetirementIfidx ? networkDeviceRetirementIfidx : netdevs.host.ifidx);
    if (destroyContainerNetDevicePair() == false)
    {
      basics_log("container netdevice retirement unverified uuid=%llu fragment=%u ifidx=%u\n",
                 (unsigned long long)plan.uuid,
                 unsigned(plan.fragment),
                 unsigned(retiredIfidx));
      if (deviceMapReserved)
      {
        thisNeuron->containerDeviceMaps.noteCleanupFailure(plan.uuid, plan.fragment, retiredIfidx, this);
      }
      networkCleanupPending = true;
      networkCleanupAttempts = ProdigyContainerDeviceMapCoordinator::nextRecoveryAttempt(networkCleanupAttempts);
      return false;
    }
    if (deviceMapReserved &&
        thisNeuron->containerDeviceMaps.completeRetirement(plan.uuid, plan.fragment, retiredIfidx, this) == false)
    {
      basics_log("container device map reservation release failed uuid=%llu fragment=%u ifidx=%u\n",
                 (unsigned long long)plan.uuid,
                 unsigned(plan.fragment),
                 unsigned(retiredIfidx));
      networkCleanupPending = true;
      networkCleanupAttempts = ProdigyContainerDeviceMapCoordinator::nextRecoveryAttempt(networkCleanupAttempts);
      return false;
    }
    deviceMapReserved = false;
    deviceMapIfidx = 0;
    networkDeviceObserveOnly = false;
    networkDeviceRetirementIfidx = 0;
    networkCleanupPending = false;
    networkCleanupComplete = true;
    return true;
  }
};

class ContainerRegistry {
private:

  static inline bytell_hash_map<uint64_t, uint32_t> log;

public:

  static void retain(uint64_t deploymentID)
  {
    log[deploymentID] += 1;
  }

  static void pop(Container *container)
  {
    release(container->plan.config.deploymentID());
  }

  // A same-container update moves one reference between deployments.
  static void release(uint64_t deploymentID)
  {
    if (--log[deploymentID] == 0 && ContainerStore::autoDestroy)
    {
      ContainerStore::destroy(deploymentID);
    }
  }
};

// Defragmentation must move only containers that really hold an isolated
// core span. A shared-CPU container never assigns lcores[], the requester
// may hold a partial probe left by a failed findAvailableCoreSpan(), and a
// container whose span was released keeps its stale lcores[].
template <typename ContainerMap>
static inline Container *prodigyIsolatedCoreSpanOwnerAt(const ContainerMap& containers, uint16_t coreIndex, const Container *requester)
{
  for (const auto& [uuid, candidate] : containers)
  {
    (void)uuid;
    if (candidate != nullptr && candidate != requester && candidate->plan.usesIsolatedCPUs() &&
        candidate->isolatedCoresHeld && candidate->plan.logicalCores() > 0 && candidate->lcores[0] == coreIndex)
    {
      return candidate;
    }
  }
  return nullptr;
}

// One compaction step of the isolated-core table: owner's count cores move
// from [from, from + count) to [to, to + count), to < from.
struct ProdigyIsolatedCoreDefragStep {
  Container *owner = nullptr;
  uint16_t from = 0, to = 0, count = 0;
};

// Packs spans toward the reserved cores, as allocateCores always has: the
// next span with a gap before it moves left into the gap. An owner fixed(owner)
// keeps its place and packing resumes after it, as does one whose gap holds a
// core that is neither free nor its own.
template <typename ContainerMap, typename Fixed>
static inline ProdigyIsolatedCoreDefragStep prodigyNextIsolatedCoreDefragStep(const uint16_t *table, uint16_t coreCount, uint16_t reserved,
                                                                               const ContainerMap& containers, const Container *requester,
                                                                               Fixed&& fixed)
{
  uint16_t holeIndex = reserved;
  for (uint16_t index = reserved; index < coreCount;)
  {
    Container *owner = table[index] == 0 ? nullptr : prodigyIsolatedCoreSpanOwnerAt(containers, index, requester);
    const uint32_t cores = owner ? owner->plan.logicalCores() : 0;
    if (owner == nullptr || cores == 0 || cores > 256)
    {
      index++;
      continue;
    }
    bool movable = index != holeIndex && fixed(owner) == false;
    for (uint16_t core = holeIndex; movable && core < index; core++) movable = table[core] == 0;
    if (movable) return {owner, index, holeIndex, uint16_t(cores)};
    holeIndex = uint16_t(index + cores);
    index = uint16_t(index + cores);
  }
  return {};
}

// While a step runs, the table holds the owner's old cores and the free cores
// it moves into, so nothing else is granted either range.
static inline void prodigyBeginIsolatedCoreMove(uint16_t *table, const ProdigyIsolatedCoreDefragStep& step)
{
  for (uint16_t core = step.to; core < step.from && core < step.to + step.count; core++) table[core] = step.count;
}

// Books the step's outcome: a move frees the old cores the new range does not
// cover and renames the owner's span; a failed move frees the gap again.
static inline void prodigyFinishIsolatedCoreMove(uint16_t *table, const ProdigyIsolatedCoreDefragStep& step, bool moved)
{
  if (moved)
  {
    for (uint16_t core = std::max<uint16_t>(step.from, uint16_t(step.to + step.count)); core < step.from + step.count; core++) table[core] = 0;
    for (uint16_t index = 0; index < step.count; index++) step.owner->lcores[index] = uint16_t(step.to + index);
  }
  else
  {
    for (uint16_t core = step.to; core < step.from && core < step.to + step.count; core++) table[core] = 0;
  }
}

// Unit tests point failed-container records below their own private root so a
// run never writes the host log tree. Production never sets it.
static inline String& prodigyFailedContainerArtifactRootOverrideStorage(void)
{
  static String path = {};
  return path;
}

static inline void prodigySetFailedContainerArtifactRootOverride(const String& path)
{
  prodigyFailedContainerArtifactRootOverrideStorage().assign(path);
}

// Removes a killed container's cgroup tree once the kernel has finished its
// processes, retrying on a Ring timer instead of waiting on the Ring. Only
// the isolated, background and leaf cgroups and their parent are removed.
// After retryLimit attempts (one second, as the blocking wait it
// replaces) it logs one error line and keeps retrying every lateRetryMs for
// up to lateRetryLimit attempts, now removing only an unpopulated tree that no
// container record, launch, restart or restore owns, so a tree that empties
// late does not stay until reboot. Whatever outlives that is removed by the
// next Neuron's start-up sweep (Neuron::removeUnownedEmptyContainerCgroups).
class ContainerCgroupTreeRemoval final : public TimeoutDispatcher {
public:

  static constexpr uint32_t retryIntervalMs = 10;
  static constexpr uint32_t retryLimit = 100;
  static constexpr uint32_t lateRetryMs = 5'000;
  static constexpr uint32_t lateRetryLimit = 720;

  static bool removeTree(const String& path, uint32_t isolatedChildren)
  {
    for (uint32_t index = 0; index < isolatedChildren; index += 1)
    {
      String child;
      child.snprintf<"{}/isolated.{itoa}"_ctv>(path, index);
      if (rmdir(child.c_str()) != 0 && errno != ENOENT)
      {
        return false;
      }
    }
    String background;
    background.snprintf<"{}/background"_ctv>(path);
    if (rmdir(background.c_str()) != 0 && errno != ENOENT)
    {
      return false;
    }
    String leaf;
    leaf.snprintf<"{}/leaf"_ctv>(path);
    String slice;
    slice.assign(path);
    return (rmdir(leaf.c_str()) == 0 || errno == ENOENT) &&
           (rmdir(slice.c_str()) == 0 || errno == ENOENT);
  }

  static void start(const String& path, uint32_t isolatedChildren, uint128_t uuid)
  {
    auto *removal = new ContainerCgroupTreeRemoval();
    removal->path.assign(path);
    removal->isolatedChildren = isolatedChildren;
    removal->uuid = uuid;
    live() += 1;
    removal->arm();
  }

  // Removals still waiting, for tests and shutdown diagnostics.
  static uint32_t& live(void)
  {
    static uint32_t count = 0;
    return count;
  }

private:

  String path;
  uint32_t isolatedChildren = 0;
  uint128_t uuid = 0;
  uint32_t attempts = 0;
  TimeoutPacket timer = {};

  void arm(void)
  {
    timer.clear();
    timer.dispatcher = this;
    timer.setTimeoutMs(attempts < retryLimit ? retryIntervalMs : lateRetryMs);
    Ring::queueTimeout(&timer);
  }

  bool ownedAgain(void) const
  {
    return thisNeuron != nullptr && thisNeuron->containerCgroupOwned(uuid);
  }

  void finish(void)
  {
    live() -= 1;
    delete this;
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &timer)
    {
      return;
    }
    attempts += 1;
    if (attempts <= retryLimit)
    {
      if (removeTree(path, isolatedChildren))
      {
        std::fprintf(stderr, "neuron container cgroup tree removed uuid=%llu\n", (unsigned long long)uuid);
        finish();
        return;
      }
      if (attempts == retryLimit)
      {
        std::fprintf(stderr, "neuron container cgroup tree still populated after cgroup.kill uuid=%llu path=%s\n",
                     (unsigned long long)uuid, path.c_str());
      }
      arm();
      return;
    }
    // Late retries remove the tree only while nothing owns its UUID: a record
    // still finishing its destroy, or a new incarnation with the same UUID,
    // uses the same path.
    if (ownedAgain() == false && prodigyRemoveEmptyCgroupTree(path))
    {
      std::fprintf(stderr, "neuron container cgroup tree removed late uuid=%llu\n", (unsigned long long)uuid);
      finish();
      return;
    }
    if (attempts >= retryLimit + lateRetryLimit)
    {
      finish();
      return;
    }
    arm();
  }
};

class ContainerManager {
private:

  // Neuron owns retained-process admission and calls the private launch and
  // restore helpers directly.
  friend class Neuron;
  friend class ContainerManagerStorageTestAccess;
  friend class ContainerArtifactVerificationTest;
  friend class ContainerManagerCredentialTransitionTestAccess;

  int slicefd;
  static inline bool rootCgroupSeeded = false;
  static inline ProdigyLinuxCPUList containerCPUSet = {};

public:

  // A launch that fails after pushContainer() has already given the Neuron
  // socket a fixed-file slot. popContainer() removes the multiplexee, so a
  // queued close would complete unobserved and the container would never
  // finish destroying; deleting it instead would leak the registered slot.
  // Release the slot synchronously and leave no descriptor behind.
  static void releaseUnpublishedContainerSocket(Container *container)
  {
    if (container == nullptr)
    {
      return;
    }
    if (container->isFixedFile)
    {
      if (container->fslot > 0)
      {
        Ring::uninstallFromFixedFileSlot(container);
      }
    }
    else if (container->fd >= 0)
    {
      close(container->fd);
    }
    container->isFixedFile = false;
    container->fd = -1;
    container->isPair = false;
  }

public:

  // A Neuron-side launch step has no 256-byte wire report to fit (that bound
  // belongs to the exited process's crash report), but stays bounded.
  constexpr static uint64_t launchFailureReasonMaxBytes = 1024;

  static void formatContainerStartupFailure(String& reason, ContainerStartupStep step, int error, const String& detail,
                                            uint64_t maxBytes = launchFailureReasonMaxBytes)
  {
    char buffer[launchFailureReasonMaxBytes + 1];
    if (maxBytes > launchFailureReasonMaxBytes) maxBytes = launchFailureReasonMaxBytes;
    const uint64_t length = containerStartupFailureFormat(
        buffer, sizeof(buffer), step, error, reinterpret_cast<const char *>(detail.data()), detail.size(), maxBytes);
    reason.clear();
    reason.append(buffer, length);
  }

  static bool isContainerStartupFailureReason(const String& report)
  {
    constexpr char prefix[] = "startup failed before exec: ";
    constexpr uint64_t prefixBytes = sizeof(prefix) - 1;
    return report.size() >= prefixBytes && memcmp(report.data(), prefix, prefixBytes) == 0;
  }

  // Rewrites a step's failure text in place as the named reason. A reason a
  // deeper step already named is kept.
  static void nameContainerStartupFailure(String *failure, ContainerStartupStep step, int error)
  {
    if (failure == nullptr || isContainerStartupFailureReason(*failure)) return;
    String detail = {};
    detail.assign(*failure);
    formatContainerStartupFailure(*failure, step, error, detail);
  }

private:

  static void reportSpinContainerFailure(const ContainerPlan& plan, const String& failure,
                                         ContainerStartupStep step = ContainerStartupStep::admission, int error = 0)
  {
    String report = {};
    report.assign(failure);
    nameContainerStartupFailure(&report, step, error);
    String containerUUID = {};
    containerUUID.assignItoh(plan.uuid);
    // Always compiled: this is the machine log's record of a launch failure.
    std::fprintf(stderr,
                 "neuron container launch failed uuid=%s reason=%s\n",
                 containerUUID.c_str(), report.c_str());
    std::fflush(stderr);
    if (thisNeuron)
    {
      if (plan.config.type == ApplicationType::task && plan.taskAttemptNumber > 0)
      {
        TaskTermination termination = {};
        termination.kind = TaskTerminationKind::startupFailed;
        termination.observedAtMs = Time::now<TimeResolution::ms>();
        termination.summary = report;
        (void)thisNeuron->noteTaskAttemptTerminal(plan, termination);
        return;
      }
      thisNeuron->reportContainerFailed(plan.uuid, Time::now<TimeResolution::ms>(), 0, report, false);
    }
  }

  static void ensureSigchldIsWaitable(void)
  {
    // Guardian may install a blocking SIGCHLD policy; container lifecycle
    // supervision relies on explicit waitid/waitpid ownership instead.
    (void)prodigyEnsureSigchldDefaultWaitable();
  }

  static void trimTrailingWhitespace(String& text)
  {
    while (text.size() > 0)
    {
      uint8_t tail = text[text.size() - 1];
      if (tail == ' ' || tail == '\n' || tail == '\r' || tail == '\t')
      {
        text.resize(text.size() - 1);
        continue;
      }

      break;
    }
  }

  constexpr static uint64_t maxCompressedContainerBlobBytes = prodigyContainerRuntimeLimits.maxCompressedBlobBytes;
  constexpr static uint64_t maxContainerArtifactRegularFileBytes = prodigyContainerRuntimeLimits.maxArtifactBytes;
  constexpr static uint64_t maxLaunchMetadataBytes = prodigyContainerRuntimeLimits.maxLaunchMetadataBytes;
  constexpr static uint64_t maxPendingCreateMarkerBytes = prodigyContainerRuntimeLimits.maxPendingCreateMarkerBytes;
  constexpr static uint64_t maxLaunchMetadataStringBytes = prodigyContainerRuntimeLimits.maxLaunchMetadataEntryBytes;
  constexpr static uint64_t maxLaunchMetadataPathBytes = prodigyContainerRuntimeLimits.maxLaunchMetadataPathBytes;
  constexpr static uint64_t maxLaunchMetadataArchBytes = prodigyContainerRuntimeLimits.maxLaunchMetadataArchitectureBytes;
  constexpr static uint32_t maxLaunchMetadataArgs = prodigyContainerRuntimeLimits.maxLaunchMetadataArrayEntries;
  constexpr static uint32_t maxLaunchMetadataEnv = prodigyContainerRuntimeLimits.maxLaunchMetadataArrayEntries;
  constexpr static uint32_t maxContainerArtifactEntries = prodigyContainerRuntimeLimits.maxArtifactEntries;

  static bool parseLaunchMetadataStringArray(
      const simdjson::dom::element& value,
      const String& fieldName,
      uint32_t maxEntries,
      Vector<String>& output,
      String *failureReport = nullptr)
  {
    output.clear();
    if (value.type() != simdjson::dom::element_type::ARRAY)
    {
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata {} must be an array"_ctv>(fieldName);
      }

      return false;
    }

    uint32_t entryCount = 0;
    for (auto item : value.get_array())
    {
      if (entryCount >= maxEntries)
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} must contain at most {itoa} entries"_ctv>(fieldName, maxEntries);
        }

        output.clear();
        return false;
      }

      if (item.type() != simdjson::dom::element_type::STRING)
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} entries must be strings"_ctv>(fieldName);
        }

        output.clear();
        return false;
      }

      String entry = {};
      entry.assign(item.get_c_str());
      if (entry.size() > maxLaunchMetadataStringBytes)
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} entries must be at most {itoa} bytes"_ctv>(
              fieldName,
              uint32_t(maxLaunchMetadataStringBytes));
        }

        output.clear();
        return false;
      }

      output.push_back(entry);
      entryCount += 1;
    }

    return true;
  }

  static bool readOpenFileDescriptorIntoString(int fd, String& output, uint64_t maxBytes, String *failureReport = nullptr)
  {
    output.clear();
    if (fd < 0)
    {
      if (failureReport)
      {
        failureReport->assign("file descriptor is invalid"_ctv);
      }
      return false;
    }

    struct stat statbuf = {};
    if (fstat(fd, &statbuf) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"fstat failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    if (S_ISREG(statbuf.st_mode) == 0)
    {
      if (failureReport)
      {
        failureReport->assign("file descriptor does not reference a regular file"_ctv);
      }
      return false;
    }

    if (lseek(fd, 0, SEEK_SET) < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"lseek failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    uint64_t fileBytes = (statbuf.st_size > 0) ? uint64_t(statbuf.st_size) : 0;
    if (maxBytes > 0 && fileBytes > maxBytes)
    {
      if (failureReport)
      {
        failureReport->snprintf<"file exceeds maximum size {itoa} bytes"_ctv>(maxBytes);
      }
      return false;
    }

    if (fileBytes > 0)
    {
      output.need(fileBytes);
    }

    while (true)
    {
      if (output.remainingCapacity() == 0)
      {
        if (maxBytes > 0 && output.size() >= maxBytes)
        {
          if (failureReport)
          {
            failureReport->snprintf<"file exceeds maximum size {itoa} bytes"_ctv>(maxBytes);
          }
          output.clear();
          return false;
        }

        uint64_t growBy = 4096;
        if (maxBytes > 0)
        {
          growBy = std::min<uint64_t>(growBy, maxBytes - output.size());
        }

        if (output.need(growBy) == false)
        {
          if (failureReport)
          {
            failureReport->assign("failed to reserve buffer for file read"_ctv);
          }
          return false;
        }
      }

      ssize_t bytesRead = read(fd, output.pTail(), output.remainingCapacity());
      if (bytesRead == 0)
      {
        break;
      }

      if (bytesRead < 0)
      {
        if (errno == EINTR)
        {
          continue;
        }

        if (failureReport)
        {
          failureReport->snprintf<"read failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
        }
        output.clear();
        return false;
      }

      if (maxBytes > 0 && (output.size() + uint64_t(bytesRead)) > maxBytes)
      {
        if (failureReport)
        {
          failureReport->snprintf<"file exceeds maximum size {itoa} bytes"_ctv>(maxBytes);
        }
        output.clear();
        return false;
      }

      output.advance(bytesRead);
    }

    return true;
  }

  static bool validateNormalizedAbsoluteContainerPath(const String& path, const String& fieldName, bool allowRoot, String *failureReport = nullptr)
  {
    if (path.size() == 0 || path[0] != '/')
    {
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata {} must be absolute"_ctv>(fieldName);
      }
      return false;
    }

    if (path.size() == 1)
    {
      if (allowRoot)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"launch metadata {} must not resolve to the container root directory"_ctv>(fieldName);
      }
      return false;
    }

    uint64_t componentStart = 1;
    while (componentStart < path.size())
    {
      uint64_t componentEnd = componentStart;
      while (componentEnd < path.size() && path[componentEnd] != '/')
      {
        componentEnd += 1;
      }

      uint64_t componentSize = componentEnd - componentStart;
      if (componentSize == 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} must be normalized and must not contain empty path components"_ctv>(fieldName);
        }
        return false;
      }

      if (componentSize == 1 && path[componentStart] == '.')
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} must not contain '.' path components"_ctv>(fieldName);
        }
        return false;
      }

      if (componentSize == 2 && path[componentStart] == '.' && path[componentStart + 1] == '.')
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata {} must not contain '..' path components"_ctv>(fieldName);
        }
        return false;
      }

      componentStart = componentEnd + 1;
    }

    if (path[path.size() - 1] == '/')
    {
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata {} must be normalized and must not end with '/'"_ctv>(fieldName);
      }
      return false;
    }

    return true;
  }

  static bool containerAbsolutePathToRelative(const String& absolutePath, String& relativePath, const String& fieldName, bool allowRoot, String *failureReport = nullptr)
  {
    relativePath.clear();
    if (validateNormalizedAbsoluteContainerPath(absolutePath, fieldName, allowRoot, failureReport) == false)
    {
      return false;
    }

    if (absolutePath.size() == 1)
    {
      return true;
    }

    relativePath.assign(absolutePath.data() + 1, absolutePath.size() - 1);
    return true;
  }

  constexpr static uint64_t containerExecutionResolveFlags =
      RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;

  static bool openContainerExecutionPathAt(
      int rootfd,
      const String& absolutePath,
      const String& fieldName,
      bool expectDirectory,
      int& resolvedFD,
      String *failureReport = nullptr)
  {
    resolvedFD = -1;
    if (rootfd < 0)
    {
      if (failureReport)
      {
        failureReport->assign("container rootfs fd is invalid"_ctv);
      }
      return false;
    }

    String relativePath = {};
    if (containerAbsolutePathToRelative(absolutePath, relativePath, fieldName, expectDirectory, failureReport) == false)
    {
      return false;
    }

    if (relativePath.size() == 0)
    {
      resolvedFD = dup(rootfd);
      if (resolvedFD < 0 && failureReport)
      {
        failureReport->snprintf<"failed to duplicate container rootfs fd for {} errno={itoa}({})"_ctv>(fieldName, errno, String(strerror(errno)));
      }
      return resolvedFD >= 0;
    }

    if (expectDirectory)
    {
      resolvedFD = Filesystem::openDirectoryAt(
          rootfd,
          relativePath,
          O_PATH | O_DIRECTORY | O_CLOEXEC,
          containerExecutionResolveFlags);
    }
    else
    {
      resolvedFD = Filesystem::openFileAt(
          rootfd,
          relativePath,
          O_PATH | O_CLOEXEC,
          0,
          containerExecutionResolveFlags);
    }

    if (resolvedFD < 0)
    {
      // The caller names the errno of this walk in its own report.
      const int resolveErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata {} does not resolve beneath container rootfs errno={itoa}({}) path={}"_ctv>(
            fieldName,
            resolveErrno,
            String(strerror(resolveErrno)),
            absolutePath);
      }
      errno = resolveErrno;
    }

    return resolvedFD >= 0;
  }

  static bool validateContainerLaunchTargetsInRootfs(Container *container, int rootfd, String *failureReport = nullptr)
  {
    if (container == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("container is null"_ctv);
      }
      return false;
    }

    int executeFD = -1;
    if (openContainerExecutionPathAt(rootfd, container->executePath, "execute_path"_ctv, false, executeFD, failureReport) == false)
    {
      return false;
    }

    struct stat executeStat = {};
    errno = 0;
    bool executeValid = (fstat(executeFD, &executeStat) == 0 && S_ISREG(executeStat.st_mode) != 0 && (executeStat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0);
    int executeErrno = errno;
    close(executeFD);
    if (executeValid == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata execute_path must resolve to an executable regular file errno={itoa}({})"_ctv>(
            executeErrno,
            String(strerror(executeErrno)));
      }
      errno = (executeErrno != 0) ? executeErrno : EACCES;
      return false;
    }

    int cwdFD = -1;
    if (openContainerExecutionPathAt(rootfd, container->executeCwd, "execute_cwd"_ctv, true, cwdFD, failureReport) == false)
    {
      return false;
    }

    struct stat cwdStat = {};
    errno = 0;
    bool cwdValid = (fstat(cwdFD, &cwdStat) == 0 && S_ISDIR(cwdStat.st_mode) != 0);
    int cwdErrno = errno;
    close(cwdFD);
    if (cwdValid == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"launch metadata execute_cwd must resolve to a directory beneath container rootfs errno={itoa}({})"_ctv>(
            cwdErrno,
            String(strerror(cwdErrno)));
      }
      errno = (cwdErrno != 0) ? cwdErrno : ENOTDIR;
      return false;
    }

    return true;
  }

  static bool loadContainerLaunchMetadata(Container *container, String *failureReport = nullptr)
  {
    if (failureReport)
    {
      failureReport->clear();
    }

    container->executePath.clear();
    container->executeArgs.clear();
    container->executeEnv.clear();
    container->executeCwd.clear();
    container->executeArchitecture = MachineCpuArchitecture::unknown;

    int artifactRootFD = -1;
    if (openVerifiedContainerArtifactRoot(container, artifactRootFD, failureReport) == false)
    {
      return false;
    }

    int privateFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        ".prodigy-private"_ctv,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (privateFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open container private metadata directory without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(artifactRootFD);
      return false;
    }

    int metadataFD = Filesystem::openFileAt(
        privateFD,
        "launch.metadata"_ctv,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
        0,
        secureContainerResolveFlags);
    if (metadataFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open launch.metadata without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(privateFD);
      close(artifactRootFD);
      return false;
    }

    String metadataJSON = {};
    String metadataReadFailure = {};
    bool metadataRead = readOpenFileDescriptorIntoString(metadataFD, metadataJSON, maxLaunchMetadataBytes, &metadataReadFailure);
    close(metadataFD);
    close(privateFD);
    close(artifactRootFD);
    if (metadataRead == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to read launch metadata: {}"_ctv>(metadataReadFailure);
      }

      return false;
    }

    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    simdjson::padded_string paddedMetadata(
        reinterpret_cast<const char *>(metadataJSON.data()),
        metadataJSON.size());
    if (parser.parse(paddedMetadata).get(doc) != simdjson::SUCCESS || doc.type() != simdjson::dom::element_type::OBJECT)
    {
      if (failureReport)
      {
        failureReport->assign("launch metadata must be a json object"_ctv);
      }

      return false;
    }

    bool sawExecutePath = false;
    bool sawExecuteArgs = false;
    bool sawExecuteEnv = false;
    bool sawExecuteCwd = false;
    bool sawExecuteArch = false;

    for (auto field : doc.get_object())
    {
      String key = {};
      key.setInvariant(field.key.data(), field.key.size());

      if (key == "execute_path"_ctv)
      {
        if (field.value.type() != simdjson::dom::element_type::STRING)
        {
          if (failureReport)
          {
            failureReport->assign("launch metadata execute_path must be a string"_ctv);
          }

          return false;
        }

        container->executePath.assign(field.value.get_c_str());
        if (container->executePath.size() > maxLaunchMetadataPathBytes)
        {
          if (failureReport)
          {
            failureReport->snprintf<"launch metadata execute_path must be at most {itoa} bytes"_ctv>(uint32_t(maxLaunchMetadataPathBytes));
          }
          return false;
        }
        sawExecutePath = true;
      }
      else if (key == "execute_args"_ctv)
      {
        if (parseLaunchMetadataStringArray(field.value, key, maxLaunchMetadataArgs, container->executeArgs, failureReport) == false)
        {
          return false;
        }

        sawExecuteArgs = true;
      }
      else if (key == "execute_env"_ctv)
      {
        if (parseLaunchMetadataStringArray(field.value, key, maxLaunchMetadataEnv, container->executeEnv, failureReport) == false)
        {
          return false;
        }

        sawExecuteEnv = true;
      }
      else if (key == "execute_cwd"_ctv)
      {
        if (field.value.type() != simdjson::dom::element_type::STRING)
        {
          if (failureReport)
          {
            failureReport->assign("launch metadata execute_cwd must be a string"_ctv);
          }

          return false;
        }

        container->executeCwd.assign(field.value.get_c_str());
        if (container->executeCwd.size() > maxLaunchMetadataPathBytes)
        {
          if (failureReport)
          {
            failureReport->snprintf<"launch metadata execute_cwd must be at most {itoa} bytes"_ctv>(uint32_t(maxLaunchMetadataPathBytes));
          }
          return false;
        }
        sawExecuteCwd = true;
      }
      else if (key == "execute_arch"_ctv)
      {
        if (field.value.type() != simdjson::dom::element_type::STRING)
        {
          if (failureReport)
          {
            failureReport->assign("launch metadata execute_arch must be a string"_ctv);
          }

          return false;
        }

        String executeArchText = {};
        executeArchText.assign(field.value.get_c_str());
        if (executeArchText.size() > maxLaunchMetadataArchBytes)
        {
          if (failureReport)
          {
            failureReport->snprintf<"launch metadata execute_arch must be at most {itoa} bytes"_ctv>(uint32_t(maxLaunchMetadataArchBytes));
          }
          return false;
        }
        if (parseMachineCpuArchitecture(executeArchText, container->executeArchitecture) == false || prodigyMachineCpuArchitectureSupportedTarget(container->executeArchitecture) == false)
        {
          if (failureReport)
          {
            failureReport->snprintf<"launch metadata execute_arch {} is not supported"_ctv>(executeArchText);
          }

          container->executeArchitecture = MachineCpuArchitecture::unknown;
          return false;
        }

        sawExecuteArch = true;
      }
      else
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata field {} is not recognized"_ctv>(key);
        }

        return false;
      }
    }

    if (sawExecutePath == false || sawExecuteArgs == false || sawExecuteEnv == false || sawExecuteCwd == false || sawExecuteArch == false)
    {
      if (failureReport)
      {
        failureReport->assign("launch metadata missing one or more required execute_* fields"_ctv);
      }

      return false;
    }

    auto normalizeOwnedString = [](String& value) -> void {
      String owned = {};
      owned.append(value.data(), value.size());
      value = std::move(owned);
    };

    normalizeOwnedString(container->executePath);
    normalizeOwnedString(container->executeCwd);
    for (String& value : container->executeArgs)
    {
      normalizeOwnedString(value);
    }
    for (String& value : container->executeEnv)
    {
      normalizeOwnedString(value);
    }

    if (container->executePath.size() == 0 || container->executePath[0] != '/')
    {
      if (failureReport)
      {
        failureReport->assign("launch metadata execute_path must be absolute"_ctv);
      }
      return false;
    }

    if (validateNormalizedAbsoluteContainerPath(container->executePath, "execute_path"_ctv, false, failureReport) == false)
    {
      return false;
    }

    if (container->executeCwd.size() == 0 || container->executeCwd[0] != '/')
    {
      if (failureReport)
      {
        failureReport->assign("launch metadata execute_cwd must be absolute"_ctv);
      }
      return false;
    }

    if (validateNormalizedAbsoluteContainerPath(container->executeCwd, "execute_cwd"_ctv, true, failureReport) == false)
    {
      return false;
    }

    for (const String& assignment : container->executeEnv)
    {
      bool foundEquals = false;
      uint64_t equalsIndex = 0;
      for (uint64_t index = 0; index < assignment.size(); ++index)
      {
        if (assignment[index] == '=')
        {
          foundEquals = (index > 0);
          equalsIndex = index;
          break;
        }
      }

      if (foundEquals == false)
      {
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata execute_env entry {} must be KEY=VALUE"_ctv>(assignment);
        }

        return false;
      }

      if (equalsIndex == containerNeuronListenerFDEnvironment.size() &&
          memcmp(assignment.data(), containerNeuronListenerFDEnvironment.data(), equalsIndex) == 0)
      {
        if (failureReport)
        {
          failureReport->assign("launch metadata cannot override PRODIGY_NEURON_LISTENER_FD"_ctv);
        }
        return false;
      }

      if (equalsIndex == strlen(PRODIGY_CONTAINER_ROOT_ENVIRONMENT) &&
          memcmp(assignment.data(), PRODIGY_CONTAINER_ROOT_ENVIRONMENT, equalsIndex) == 0)
      {
        if (failureReport)
        {
          failureReport->assign("launch metadata cannot override PRODIGY_INTERNAL_CONTAINER_ROOT_ID"_ctv);
        }
        return false;
      }
    }

    if (container->plan.config.architecture != MachineCpuArchitecture::unknown && container->plan.config.architecture != container->executeArchitecture)
    {
      if (failureReport)
      {
        String executeArchitectureName = {};
        executeArchitectureName.assign(machineCpuArchitectureName(container->executeArchitecture));
        String planArchitectureName = {};
        planArchitectureName.assign(machineCpuArchitectureName(container->plan.config.architecture));
        failureReport->snprintf<"launch metadata execute_arch {} mismatches plan architecture {}"_ctv>(
            executeArchitectureName,
            planArchitectureName);
      }

      return false;
    }

    MachineCpuArchitecture localArchitecture = prodigyCurrentBuildMachineArchitecture();
    if (localArchitecture != MachineCpuArchitecture::unknown && localArchitecture != container->executeArchitecture)
    {
      if (failureReport)
      {
        String executeArchitectureName = {};
        executeArchitectureName.assign(machineCpuArchitectureName(container->executeArchitecture));
        String localArchitectureName = {};
        localArchitectureName.assign(machineCpuArchitectureName(localArchitecture));
        failureReport->snprintf<"launch metadata execute_arch {} mismatches local machine architecture {}"_ctv>(
            executeArchitectureName,
            localArchitectureName);
      }

      return false;
    }

    return true;
  }

public:

  static String boundedFailureReport(const siginfo_t& infop, int terminalSignal, const String& report, const String& standardError)
  {
    // The Brain stores at most 256 report bytes. Keep the termination identity,
    // beginning of the report, and the end of stderr (where crash PCs land).
    String bounded = {};
    bounded.snprintf<"termination=si_code {itoa} si_status {itoa} signal {itoa}\nreport-head:\n"_ctv>(
        int(infop.si_code), int(infop.si_status), terminalSignal);
    constexpr uint64_t maximumWireReportBytes = 256;
    constexpr uint64_t stderrTailBytes = 112;
    constexpr uint64_t stderrLabelBytes = 14;
    uint64_t remainingAfterHeader = maximumWireReportBytes > bounded.size()
                                        ? maximumWireReportBytes - bounded.size()
                                        : 0;
    uint64_t headBudget = remainingAfterHeader > stderrLabelBytes + stderrTailBytes
                              ? remainingAfterHeader - stderrLabelBytes - stderrTailBytes
                              : 0;
    uint64_t headBytes = std::min<uint64_t>(report.size(), headBudget);
    bounded.append(report.substr(0, headBytes, Copy::no));
    bounded.append("\nstderr-tail:\n"_ctv);
    uint64_t tailBudget = maximumWireReportBytes > bounded.size()
                              ? maximumWireReportBytes - bounded.size()
                              : 0;
    uint64_t tailBytes = std::min<uint64_t>(
        standardError.size(), std::min<uint64_t>(stderrTailBytes, tailBudget));
    if (tailBytes > 0)
    {
      bounded.append(standardError.substr(standardError.size() - tailBytes, tailBytes, Copy::no));
    }
    if (bounded.size() > maximumWireReportBytes)
    {
      bounded.assign(bounded.substr(0, maximumWireReportBytes, Copy::yes));
    }
    return bounded;
  }

  static uint32_t failedContainerRestartDelayMs(
      uint32_t priorStreak,
      int64_t lastFailureMs,
      int64_t failureTimeMs,
      uint32_t& nextStreak)
  {
    constexpr int64_t resetAfterMs = 10 * 60 * 1000;
    constexpr uint32_t maximumDelayMs = 30 * 1000;
    if (lastFailureMs <= 0 || failureTimeMs - lastFailureMs >= resetAfterMs)
    {
      priorStreak = 0;
    }
    nextStreak = priorStreak + 1;
    uint32_t exponent = std::min<uint32_t>(nextStreak - 1, 5);
    return std::min<uint32_t>(1000U << exponent, maximumDelayMs);
  }

  static int terminalSignalForFailedContainer(const siginfo_t& infop)
  {
    return failedContainerTerminalSignal(infop);
  }

  static bool preserveFailedContainerArtifacts(
      const Container *container,
      const siginfo_t& infop,
      int64_t failureTimeMs,
      int terminalSignal,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsWithDefaultRoot(
        container,
        infop,
        failureTimeMs,
        terminalSignal,
        retainedBundlePath,
        failureReport);
  }

  static bool preserveFailedContainerArtifactsIfNeeded(
      Container *container,
      int64_t failureTimeMs,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsIfNeededWithDefaultRoot(
        container,
        failureTimeMs,
        retainedBundlePath,
        failureReport);
  }

  static bool cleanupExpiredFailedContainerArtifacts(int64_t nowMs, String *failureReport = nullptr)
  {
    return cleanupExpiredFailedContainerArtifactsWithDefaultRoot(nowMs, failureReport);
  }

  static bool collectContainerLogs(ContainerLogsOperation& operation)
  {
    return collectContainerLogsAtPath(operation, failedContainerArtifactRootPath());
  }

#if PRODIGY_DEBUG
  static bool debugCollectContainerLogsAtPath(ContainerLogsOperation& operation, const String& retentionRootPath)
  {
    return collectContainerLogsAtPath(operation, retentionRootPath);
  }
#endif

private:

  static bool collectContainerLogsAtPath(ContainerLogsOperation& operation, const String& retentionRootPath)
  {
    operation.success = false;
    operation.truncated = false;
    operation.failure.clear();
    operation.entries.clear();
    if (thisNeuron == nullptr || operation.applicationID == 0 || operation.maximumBytes == 0 ||
        operation.maximumBytes > containerLogsMaximumBytes ||
        (operation.includeRunning == false && operation.includeFailed == false))
    {
      operation.failure.assign("container log request is invalid"_ctv);
      return false;
    }

    Vector<Container *> running = {};
    if (operation.includeRunning)
    {
      for (const auto& [uuid, container] : thisNeuron->containers)
      {
        (void)uuid;
        if (container != nullptr && container->plan.config.applicationID == operation.applicationID &&
            (operation.containerUUID == 0 || operation.containerUUID == container->plan.uuid) &&
            container->rootfsPath.size() > 0 && container->pendingDestroy == false)
        {
          running.push_back(container);
        }
      }
    }

    Vector<RetainedContainerLog> retained = {};
    if (operation.includeFailed && collectRetainedContainerLogs(retentionRootPath, operation, retained, &operation.failure) == false)
    {
      return false;
    }

    uint64_t availableEntries = running.size() + retained.size();
    uint64_t selectedEntries = std::min<uint64_t>(availableEntries, containerLogsMaximumEntries);
    operation.truncated = availableEntries > selectedEntries;
    uint32_t remainingBytes = operation.maximumBytes;
    uint32_t remainingEntries = uint32_t(selectedEntries);
    auto entryBudget = [&]() -> uint32_t {
      return remainingEntries == 0 ? 0 : remainingBytes / remainingEntries;
    };

    for (Container *container : running)
    {
      if (operation.entries.size() >= selectedEntries)
      {
        break;
      }
      uint32_t budget = entryBudget();
      ContainerLogEntry& entry = operation.entries.emplace_back();
      entry.containerUUID = container->plan.uuid;
      entry.capturedAtMs = Time::now<TimeResolution::ms>();
      entry.running = true;
      if (readRunningContainerLogs(container, budget, entry, &operation.failure) == false)
      {
        operation.entries.pop_back();
        return false;
      }
      remainingBytes -= uint32_t(entry.standardOutput.size() + entry.standardError.size());
      remainingEntries -= 1;
      operation.truncated |= entry.truncated;
    }

    for (const RetainedContainerLog& retainedLog : retained)
    {
      if (operation.entries.size() >= selectedEntries)
      {
        break;
      }
      uint32_t budget = entryBudget();
      ContainerLogEntry& entry = operation.entries.emplace_back();
      entry.containerUUID = retainedLog.containerUUID;
      entry.capturedAtMs = retainedLog.failureTimeMs;
      if (readRetainedContainerLogs(retentionRootPath, retainedLog, budget, entry, &operation.failure) == false)
      {
        operation.entries.pop_back();
        return false;
      }
      remainingBytes -= uint32_t(entry.standardOutput.size() + entry.standardError.size());
      remainingEntries -= 1;
      operation.truncated |= entry.truncated;
    }

    operation.success = true;
    return true;
  }

public:

#if PRODIGY_DEBUG
  static bool debugCleanupFailedCreateArtifactRoot(Container *container, String *failureReport = nullptr)
  {
    return cleanupFailedCreateArtifactRoot(container, failureReport);
  }

  static bool debugCloseContainerChildPrivilegedFDs(Container *container, String *failureReport = nullptr)
  {
    return closeContainerChildPrivilegedFDs(container, failureReport);
  }

  static bool debugPrepareContainerNeuronListener(Container *container, int& listenerFD, String *failureReport = nullptr)
  {
    return prepareContainerNeuronListener(container, listenerFD, failureReport);
  }

  static void debugCleanupContainerNeuronListener(Container *container)
  {
    cleanupContainerNeuronListener(container);
  }

  static bool debugSetContainerNoNewPrivileges(Container *container, String *failureReport = nullptr)
  {
    return setContainerNoNewPrivileges(container, failureReport);
  }

  static bool debugApplyContainerPostMountExecutionSecurityPolicy(Container *container, String *failureReport = nullptr)
  {
    return applyContainerPostMountExecutionSecurityPolicy(container, failureReport);
  }

  static scmp_filter_ctx debugBuildContainerSyscallFilter(Container *container, String *failureReport = nullptr)
  {
    return buildContainerSyscallFilter(container, failureReport);
  }

  static bool debugLoadContainerSyscallFilter(Container *container, scmp_filter_ctx seccomp, String *failureReport = nullptr)
  {
    return loadContainerSyscallFilter(container, seccomp, failureReport);
  }

  static bool debugMoveContainerExecDescriptorAboveMinimum(int& fd, String *failureReport = nullptr)
  {
    return moveContainerExecDescriptorAboveMinimum(fd, failureReport);
  }

  static bool debugCloseAllContainerExecDescriptorsExcept(int preservedFD0, int preservedFD1, String *failureReport = nullptr)
  {
    const Vector<int32_t> additional;
    return closeAllContainerExecDescriptorsExcept(
        preservedFD0, preservedFD1, additional, failureReport);
  }

  static bool debugCleanupRejectedOrphanedContainerArtifacts(const String& containersRootPath, String *failureReport = nullptr)
  {
    return cleanupRejectedOrphanedContainerArtifactsAtPath(containersRootPath, retainedContainerArtifactNames(), failureReport);
  }

  static bool debugWriteContainerCreatePendingMarker(
      const String& artifactRootPath, pid_t creatorPID, String *failureReport = nullptr)
  {
    return writeContainerCreatePendingMarker(artifactRootPath, creatorPID, failureReport);
  }

  static bool debugIsAbandonedContainerCreateArtifact(
      const String& artifactRootPath, String *failureReport = nullptr)
  {
    return isAbandonedContainerCreateArtifact(artifactRootPath, failureReport);
  }

  static bool debugPreserveFailedContainerArtifactsAtPath(
      const String& retentionRootPath,
      const Container *container,
      const siginfo_t& infop,
      int64_t failureTimeMs,
      int terminalSignal,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsAtPath(
        retentionRootPath,
        container,
        infop,
        failureTimeMs,
        terminalSignal,
        retainedBundlePath,
        failureReport);
  }

  static bool debugPreserveFailedContainerArtifactsIfNeededAtPath(
      const String& retentionRootPath,
      Container *container,
      int64_t failureTimeMs,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsIfNeededAtPath(
        retentionRootPath,
        container,
        failureTimeMs,
        retainedBundlePath,
        failureReport);
  }

  static bool debugCleanupExpiredFailedContainerArtifactsAtPath(
      const String& retentionRootPath,
      int64_t nowMs,
      int64_t retentionMs,
      String *failureReport = nullptr)
  {
    return cleanupExpiredFailedContainerArtifactsAtPath(
        retentionRootPath,
        nowMs,
        retentionMs,
        failureReport);
  }

  static bool debugLoadContainerLaunchMetadata(Container *container, String *failureReport = nullptr)
  {
    return loadContainerLaunchMetadata(container, failureReport);
  }

  static bool debugValidateContainerLaunchTargets(Container *container, String *failureReport = nullptr)
  {
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }

    bool valid = validateContainerLaunchTargetsInRootfs(container, rootfd, failureReport);
    close(rootfd);
    return valid;
  }

  static bool debugValidateContainerArtifactShape(const String& artifactRootPath, String *failureReport = nullptr)
  {
    return validateContainerArtifactShape(artifactRootPath, failureReport);
  }

  static bool debugValidateContainerArtifactResourceLimits(
      const String& artifactRootPath,
      uint64_t maxRootfsRegularFileBytes,
      uint32_t maxEntries,
      uint64_t maxArtifactRegularFileBytes,
      String *failureReport = nullptr)
  {
    return validateContainerArtifactResourceLimits(
        artifactRootPath,
        maxRootfsRegularFileBytes,
        maxEntries,
        maxArtifactRegularFileBytes,
        failureReport);
  }

  static bool debugPrepareContainerOutputLogs(Container *container, int& stdoutFD, int& stderrFD, String *failureReport = nullptr)
  {
    return prepareContainerOutputLogs(container, stdoutFD, stderrFD, failureReport);
  }

  static bool debugSelectReceivedContainerArtifactFromScratch(
      const String& receiveScratchPath,
      String& receivedArtifactName,
      String& receivedArtifactPath,
      String *failureReport = nullptr)
  {
    return selectReceivedContainerArtifactFromScratch(
        receiveScratchPath,
        receivedArtifactName,
        receivedArtifactPath,
        failureReport);
  }

  static String debugContainerExtractionLockPath(const String& artifactKey)
  {
    return containerExtractionLockPath(artifactKey);
  }

  static bool debugVerifyCompressedContainerBlob(
      const String& compressedContainerPath,
      const String& expectedDigest,
      uint64_t expectedBytes,
      String *failureReport = nullptr)
  {
    return verifyCompressedContainerBlob(compressedContainerPath, expectedDigest, expectedBytes, failureReport);
  }

  static bool debugMoveContainerArtifactSubvolumeIntoPlace(
      const String& sourcePath,
      const String& targetPath,
      bool& usedSnapshotFallback,
      String *failureReport,
      bool requireAbsentTarget)
  {
    return moveContainerArtifactSubvolumeIntoPlace(
        sourcePath,
        targetPath,
        usedSnapshotFallback,
        failureReport,
        requireAbsentTarget);
  }
#endif

public:

  static bool runExternalCommand(const char *label, const char *program, std::vector<char *>& argv,
                                 String *capturedStdout = nullptr, String *failureReport = nullptr,
                                 int keepLock = -1, int64_t timeoutMs = externalCommandTimeoutMs)
  {
    ensureSigchldIsWaitable();

    String labelText = {};
    if (label != nullptr)
    {
      labelText.assign(label);
    }

    if (program == nullptr || argv.empty() || argv.back() != nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("invalid external command arguments"_ctv);
      }
      return false;
    }

    int stdoutPipe[2] = {-1, -1};
    bool capturing = (capturedStdout != nullptr);
    if (capturing)
    {
      if (pipe(stdoutPipe) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"{} pipe failed: {}"_ctv>(labelText, String(strerror(errno)));
        }
        return false;
      }

      capturedStdout->clear();
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (keepLock >= 0 && posix_spawn_file_actions_adddup2(&actions, keepLock, keepLock) != 0)
    {
      posix_spawn_file_actions_destroy(&actions);
      return false;
    }
    if (capturing)
    {
      posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], STDOUT_FILENO);
      posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], STDERR_FILENO);
      posix_spawn_file_actions_addclose(&actions, stdoutPipe[0]);
    }

    pid_t pid = -1;
    int rc = posix_spawnp(&pid, program, &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);

    if (capturing)
    {
      close(stdoutPipe[1]);
      stdoutPipe[1] = -1;
    }

    if (rc != 0)
    {
      if (capturing && stdoutPipe[0] >= 0)
      {
        close(stdoutPipe[0]);
      }

      if (failureReport)
      {
        failureReport->snprintf<"{} spawn failed: {}"_ctv>(labelText, String(strerror(rc)));
      }
      return false;
    }

    // Every external storage command is bounded. Past the deadline the
    // child is killed and reaped, and the caller sees a failure.
    const int64_t deadlineMs = Time::now<TimeResolution::ms>() + timeoutMs;
    bool timedOut = false;
    if (capturing)
    {
      char buffer[512];
      while (true)
      {
        const int64_t remaining = deadlineMs - Time::now<TimeResolution::ms>();
        struct pollfd output = {stdoutPipe[0], POLLIN, 0};
        const int ready = remaining > 0 ? poll(&output, 1, int(std::min<int64_t>(remaining, 1'000))) : 0;
        if (ready < 0 && errno == EINTR) continue;
        if (ready == 0 && remaining > 0) continue;
        if (ready <= 0)
        {
          timedOut = ready == 0;
          break;
        }
        ssize_t nRead = read(stdoutPipe[0], buffer, sizeof(buffer));
        if (nRead > 0)
        {
          if (capturedStdout->size() < 64 * 1024) capturedStdout->append(buffer, uint64_t(nRead));
          continue;
        }

        if (nRead == 0)
        {
          break;
        }

        if (errno == EINTR)
        {
          continue;
        }

        break;
      }

      close(stdoutPipe[0]);
      trimTrailingWhitespace(*capturedStdout);
    }

    int status = 0;
    if (timedOut) (void)prodigySignalProcess(pid, SIGKILL);
    const bool succeeded = waitBoundedChild(pid, status, timedOut ? Time::now<TimeResolution::ms>() : deadlineMs);
    if (timedOut || (!succeeded && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL &&
                     Time::now<TimeResolution::ms>() >= deadlineMs))
    {
      if (failureReport)
      {
        failureReport->snprintf<"{} exceeded its time bound"_ctv>(labelText);
      }
      return false;
    }

    if (succeeded)
    {
      return true;
    }

    if (failureReport)
    {
      if (capturing && capturedStdout && capturedStdout->size() > 0)
      {
        failureReport->snprintf<"{} failed: {}"_ctv>(labelText, *capturedStdout);
      }
      else if (WIFEXITED(status))
      {
        failureReport->snprintf<"{} exited with code {itoa}"_ctv>(labelText, uint32_t(WEXITSTATUS(status)));
      }
      else if (WIFSIGNALED(status))
      {
        failureReport->snprintf<"{} terminated by signal {itoa}"_ctv>(labelText, uint32_t(WTERMSIG(status)));
      }
      else
      {
        failureReport->snprintf<"{} failed with wait status {itoa}"_ctv>(labelText, uint32_t(status));
      }
    }

    return false;
  }

private:

  static bool createDirectoryTree(const String& path)
  {
    std::error_code error;
    std::filesystem::create_directories(std::string(reinterpret_cast<const char *>(path.data()), path.size()), error);
    return (error.value() == 0);
  }

  static bool eraseDirectoryTree(const String& path)
  {
    if (ContainerStoreRoot::removable(path, "directory tree removal") == false) return false;
    std::error_code error;
    std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(path.data()), path.size()), error);
    return (error.value() == 0);
  }

  static bool closeContainerFDIfPresent(int& fd, const char *label, String *failureReport = nullptr)
  {
    String labelText = {};
    if (label != nullptr)
    {
      labelText.assign(label);
    }

    if (fd < 0)
    {
      return true;
    }

    while (close(fd) != 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      if (errno == EBADF)
      {
        fd = -1;
        return true;
      }

      if (failureReport)
      {
        String errnoText = {};
        errnoText.assign(strerror(errno));
        failureReport->snprintf<"failed to close inherited {} fd errno={itoa}({})"_ctv>(
            labelText,
            errno,
            errnoText);
      }
      return false;
    }

    fd = -1;
    return true;
  }

  static bool closeContainerChildPrivilegedFDs(Container *container, String *failureReport = nullptr)
  {
    if (closeContainerFDIfPresent(container->pidfd, "pidfd", failureReport) == false)
    {
      return false;
    }

    if (closeContainerFDIfPresent(container->cgroup, "cgroup", failureReport) == false)
    {
      return false;
    }

    return true;
  }

  static bool setContainerNoNewPrivileges(Container *container, String *failureReport = nullptr)
  {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"PR_SET_NO_NEW_PRIVS failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }

      return false;
    }

    errno = 0;
    int noNewPrivs = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (noNewPrivs != 1)
    {
      if (failureReport)
      {
        failureReport->snprintf<"PR_GET_NO_NEW_PRIVS failed to confirm state for container {itoa}: result={itoa} errno={itoa}({})"_ctv>(
            container->plan.uuid,
            uint32_t(noNewPrivs < 0 ? 0 : noNewPrivs),
            uint32_t(errno),
            String(strerror(errno)));
      }

      return false;
    }

    return true;
  }

  static bool moveContainerExecDescriptorAboveMinimum(int& fd, String *failureReport = nullptr)
  {
    if (fd < 0)
    {
      return true;
    }

    if (fd < containerExecInheritedFDMinimum)
    {
      int movedFD = fcntl(fd, F_DUPFD, containerExecInheritedFDMinimum);
      if (movedFD < 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to duplicate inherited container exec fd {itoa} above {itoa}: {}"_ctv>(
              uint32_t(fd),
              uint32_t(containerExecInheritedFDMinimum),
              String(strerror(errno)));
        }
        return false;
      }

      if (close(fd) != 0)
      {
        int closeErrno = errno;
        close(movedFD);
        if (failureReport)
        {
          failureReport->snprintf<"failed to close original inherited container exec fd {itoa}: {}"_ctv>(
              uint32_t(fd),
              String(strerror(closeErrno)));
        }
        return false;
      }

      fd = movedFD;
    }

    int descriptorFlags = fcntl(fd, F_GETFD);
    if (descriptorFlags < 0 ||
        ((descriptorFlags & FD_CLOEXEC) != 0 && fcntl(fd, F_SETFD, descriptorFlags & ~FD_CLOEXEC) != 0))
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to clear close-on-exec for inherited container fd {itoa}: {}"_ctv>(
            uint32_t(fd),
            String(strerror(errno)));
      }
      return false;
    }
    return true;
  }

  static bool closeContainerExecDescriptorRange(uint32_t firstFD, uint32_t lastFD, String *failureReport = nullptr)
  {
    if (firstFD > lastFD)
    {
      return true;
    }

#ifdef SYS_close_range
    if (syscall(SYS_close_range, firstFD, lastFD, 0) == 0)
    {
      return true;
    }

    if (errno != ENOSYS && errno != EINVAL)
    {
      if (failureReport)
      {
        failureReport->snprintf<"close_range failed for inherited container exec fds {itoa}-{itoa}: {}"_ctv>(
            firstFD,
            lastFD,
            String(strerror(errno)));
      }
      return false;
    }
#endif

    struct rlimit nofileLimit = {};
    if (getrlimit(RLIMIT_NOFILE, &nofileLimit) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"getrlimit(RLIMIT_NOFILE) failed while closing inherited container exec fds: {}"_ctv>(
            String(strerror(errno)));
      }
      return false;
    }

    uint64_t maximumFD = 0;
    if (nofileLimit.rlim_cur == RLIM_INFINITY)
    {
      maximumFD = std::numeric_limits<uint32_t>::max();
    }
    else if (nofileLimit.rlim_cur > 0)
    {
      maximumFD = nofileLimit.rlim_cur - 1;
    }

    if (firstFD > maximumFD)
    {
      return true;
    }

    uint64_t currentFD = firstFD;
    uint64_t finalFD = std::min<uint64_t>(lastFD, maximumFD);
    while (currentFD <= finalFD)
    {
      if (close(int(currentFD)) != 0 && errno != EBADF)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to close inherited container exec fd {itoa}: {}"_ctv>(
              uint32_t(currentFD),
              String(strerror(errno)));
        }
        return false;
      }

      currentFD += 1;
    }

    return true;
  }

  static bool closeAllContainerExecDescriptorsExcept(
      int preservedFD0,
      int preservedFD1,
      const Vector<int32_t>& additionalPreservedFDs,
      String *failureReport = nullptr)
  {
    Vector<int32_t> preservedFDs;
    preservedFDs.reserve(additionalPreservedFDs.size() + 2);
    preservedFDs.push_back(preservedFD0);
    preservedFDs.push_back(preservedFD1);
    for (int32_t fd : additionalPreservedFDs)
    {
      preservedFDs.push_back(fd);
    }
    std::sort(preservedFDs.begin(), preservedFDs.end());

    uint32_t nextFD = 3;
    for (int preservedFD : preservedFDs)
    {
      if (preservedFD < 3)
      {
        continue;
      }

      if (uint32_t(preservedFD) > nextFD)
      {
        if (closeContainerExecDescriptorRange(nextFD, uint32_t(preservedFD) - 1, failureReport) == false)
        {
          return false;
        }
      }

      if (preservedFD == std::numeric_limits<int>::max())
      {
        return true;
      }

      nextFD = uint32_t(preservedFD) + 1;
    }

    return closeContainerExecDescriptorRange(nextFD, std::numeric_limits<uint32_t>::max(), failureReport);
  }

  static bool setContainerArtifactSubvolumeWritable(const String& path, String *failureReport = nullptr)
  {
    String pathText = {};
    pathText.assign(path);
    std::vector<char *> argv;
    argv.push_back((char *)"btrfs");
    argv.push_back((char *)"property");
    argv.push_back((char *)"set");
    argv.push_back((char *)"-f");
    argv.push_back((char *)pathText.c_str());
    argv.push_back((char *)"ro");
    argv.push_back((char *)"false");
    argv.push_back(nullptr);
    String commandOutput = {};
    return runExternalCommand("btrfs_property_set", "btrfs", argv, &commandOutput, failureReport);
  }

  static bool snapshotContainerArtifactSubvolume(const String& sourcePath, const String& targetPath, String *failureReport = nullptr)
  {
    String sourceText = {};
    sourceText.assign(sourcePath);
    String targetText = {};
    targetText.assign(targetPath);
    std::vector<char *> argv;
    argv.push_back((char *)"btrfs");
    argv.push_back((char *)"subvolume");
    argv.push_back((char *)"snapshot");
    argv.push_back((char *)sourceText.c_str());
    argv.push_back((char *)targetText.c_str());
    argv.push_back(nullptr);
    String commandOutput = {};
    return runExternalCommand("btrfs_subvolume_snapshot", "btrfs", argv, &commandOutput, failureReport);
  }

  static bool moveContainerArtifactSubvolumeIntoPlace(
      const String& sourcePath,
      const String& targetPath,
      bool& usedSnapshotFallback,
      String *failureReport = nullptr,
      bool requireAbsentTarget = false)
  {
    usedSnapshotFallback = false;

    String sourceText = {};
    sourceText.assign(sourcePath);
    String targetText = {};
    targetText.assign(targetPath);
    if (requireAbsentTarget)
    {
      if (renameat2(AT_FDCWD, sourceText.c_str(), AT_FDCWD, targetText.c_str(), RENAME_NOREPLACE) == 0)
      {
        return true;
      }
      if (failureReport)
      {
        failureReport->snprintf<"failed to publish recovered container artifact without replacement from {} to {} errno={itoa}({})"_ctv>(
            sourcePath,
            targetPath,
            errno,
            String(strerror(errno)));
      }
      return false;
    }
    if (rename(sourceText.c_str(), targetText.c_str()) == 0)
    {
      return true;
    }

    int renameErrno = errno;
    if (renameErrno != EXDEV)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to rename container artifact from {} to {} errno={itoa}({})"_ctv>(
            sourcePath,
            targetPath,
            renameErrno,
            String(strerror(renameErrno)));
      }
      return false;
    }

    if (snapshotContainerArtifactSubvolume(sourcePath, targetPath, failureReport) == false)
    {
      return false;
    }

    usedSnapshotFallback = true;
    return true;
  }

  static bool validateContainerArtifactResourceLimits(
      const String& artifactRootPath,
      uint64_t maxRootfsRegularFileBytes,
      uint32_t maxEntries,
      uint64_t maxArtifactRegularFileBytes,
      String *failureReport = nullptr)
  {
    std::filesystem::path artifactRoot(std::string(reinterpret_cast<const char *>(artifactRootPath.data()), artifactRootPath.size()));
    std::error_code rootError;
    if (std::filesystem::exists(artifactRoot, rootError) == false || std::filesystem::is_directory(artifactRoot, rootError) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"artifact root {} is not a readable directory"_ctv>(artifactRootPath);
      }
      return false;
    }

    bytell_hash_set<uint128_t> seenRegularFiles = {};
    uint64_t totalEntries = 0;
    uint64_t totalRegularFileBytes = 0;
    uint64_t rootfsRegularFileBytes = 0;

    std::error_code iteratorError;
    std::filesystem::recursive_directory_iterator it(artifactRoot, std::filesystem::directory_options::none, iteratorError);
    std::filesystem::recursive_directory_iterator end = {};
    if (iteratorError)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to walk artifact root {}"_ctv>(artifactRootPath);
      }
      return false;
    }

    while (it != end)
    {
      const std::filesystem::path entryPath = it->path();
      const std::filesystem::path relativePath = entryPath.lexically_relative(artifactRoot);
      const bool underRootfs = (relativePath.empty() == false && *relativePath.begin() == "rootfs");

      std::string nativeEntryPath = entryPath.string();
      struct stat statbuf = {};
      if (::lstat(nativeEntryPath.c_str(), &statbuf) != 0)
      {
        if (failureReport)
        {
          String entryText = {};
          entryText.assign(nativeEntryPath.data(), nativeEntryPath.size());
          failureReport->snprintf<"failed to stat artifact entry {} errno={itoa}({})"_ctv>(
              entryText,
              errno,
              String(strerror(errno)));
        }
        return false;
      }

      totalEntries += 1;
      if (totalEntries > maxEntries)
      {
        if (failureReport)
        {
          failureReport->snprintf<"artifact contains too many entries: {itoa} > {itoa}"_ctv>(
              uint32_t(totalEntries),
              maxEntries);
        }
        return false;
      }

      if (S_ISREG(statbuf.st_mode) != 0)
      {
        uint128_t inodeKey = (uint128_t(uint64_t(statbuf.st_dev)) << 64) | uint64_t(statbuf.st_ino);
        if (seenRegularFiles.contains(inodeKey) == false)
        {
          seenRegularFiles.insert(inodeKey);
          totalRegularFileBytes += uint64_t(statbuf.st_size);
          if (totalRegularFileBytes > maxArtifactRegularFileBytes)
          {
            if (failureReport)
            {
              failureReport->snprintf<"artifact regular-file bytes exceed maximum: {itoa} > {itoa}"_ctv>(
                  totalRegularFileBytes,
                  maxArtifactRegularFileBytes);
            }
            return false;
          }

          if (underRootfs)
          {
            rootfsRegularFileBytes += uint64_t(statbuf.st_size);
            if (maxRootfsRegularFileBytes > 0 && rootfsRegularFileBytes > maxRootfsRegularFileBytes)
            {
              if (failureReport)
              {
                failureReport->snprintf<"artifact rootfs regular-file bytes exceed filesystemMB: {itoa} > {itoa}"_ctv>(
                    rootfsRegularFileBytes,
                    maxRootfsRegularFileBytes);
              }
              return false;
            }
          }
        }
      }

      it.increment(iteratorError);
      if (iteratorError)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to continue artifact walk {}"_ctv>(artifactRootPath);
        }
        return false;
      }
    }

    return true;
  }

  static bool deleteContainerArtifactTree(const String& path, String *failureReport = nullptr)
  {
    if (path.size() == 0)
    {
      return true;
    }
    if (ContainerStoreRoot::removable(path, "artifact tree removal") == false)
    {
      if (failureReport) failureReport->snprintf<"refused to delete {}: not an artifact tree below the container roots"_ctv>(path);
      return false;
    }
    if (pathExists(path) == false)
    {
      return true;
    }

    String ignoredFailure = {};
    (void)setContainerArtifactSubvolumeWritable(path, &ignoredFailure);

    String pathText = {};
    pathText.assign(path);
    std::vector<char *> argv;
    argv.push_back((char *)"btrfs");
    argv.push_back((char *)"subvolume");
    argv.push_back((char *)"delete");
    argv.push_back((char *)pathText.c_str());
    argv.push_back(nullptr);
    String commandOutput = {};
    if (runExternalCommand("btrfs_subvolume_delete", "btrfs", argv, &commandOutput, nullptr))
    {
      return true;
    }

    if (eraseDirectoryTree(path))
    {
      return true;
    }

    if (failureReport)
    {
      failureReport->snprintf<"failed to delete container artifact tree {}"_ctv>(path);
    }
    return false;
  }

  constexpr static auto containerCreatePendingMarkerRelativePath = ".prodigy-private/create.pending"_ctv;

  static bool writeContainerCreatePendingMarker(const String& artifactRootPath, pid_t creatorPID, String *failureReport = nullptr)
  {
    uint64_t creatorStartTime = 0;
    if (ProdigyReceive::readProcessStartTime(creatorPID, creatorStartTime) == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to bind pending-create marker to creator generation"_ctv);
      }
      return false;
    }

    int artifactRootFD = Filesystem::openDirectoryAt(
        -1,
        artifactRootPath,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (artifactRootFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact root {} without following symlinks errno={itoa}({})"_ctv>(artifactRootPath, errno, String(strerror(errno)));
      }
      return false;
    }

    int privateFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        ".prodigy-private"_ctv,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (privateFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact private metadata directory for pending-create marker errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(artifactRootFD);
      return false;
    }

    int markerFD = Filesystem::openFileAt(
        privateFD,
        "create.pending"_ctv,
        O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
        S_IRUSR | S_IWUSR,
        secureContainerResolveFlags);
    if (markerFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create pending-create marker without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(privateFD);
      close(artifactRootFD);
      return false;
    }

    String payload = ProdigyReceive::pendingCreatePayload(creatorPID, creatorStartTime);
    bool wrote = ProdigyReceive::writeToFileDescriptor(markerFD, payload, failureReport);
    close(markerFD);
    close(privateFD);
    close(artifactRootFD);
    return wrote;
  }

  static bool clearContainerCreatePendingMarker(const String& artifactRootPath, String *failureReport = nullptr)
  {
    int artifactRootFD = Filesystem::openDirectoryAt(
        -1,
        artifactRootPath,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (artifactRootFD < 0)
    {
      if (errno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact root {} without following symlinks errno={itoa}({})"_ctv>(artifactRootPath, errno, String(strerror(errno)));
      }
      return false;
    }

    int privateFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        ".prodigy-private"_ctv,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (privateFD < 0)
    {
      int openErrno = errno;
      close(artifactRootFD);
      if (openErrno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact private metadata directory for pending-create marker cleanup errno={itoa}({})"_ctv>(openErrno, String(strerror(openErrno)));
      }
      return false;
    }

    int rc = unlinkat(privateFD, "create.pending", 0);
    int unlinkErrno = errno;
    close(privateFD);
    close(artifactRootFD);
    if (rc == 0 || unlinkErrno == ENOENT)
    {
      return true;
    }

    if (failureReport)
    {
      failureReport->snprintf<"failed to remove pending-create marker errno={itoa}({})"_ctv>(unlinkErrno, String(strerror(unlinkErrno)));
    }
    return false;
  }

  static bool readContainerCreatePendingMarker(
      const String& artifactRootPath,
      bool& markerPresent,
      pid_t& creatorPID,
      uint64_t& creatorStartTime,
      String *failureReport = nullptr,
      String *original = nullptr)
  {
    markerPresent = false;
    creatorPID = -1;
    creatorStartTime = 0;

    int artifactRootFD = Filesystem::openDirectoryAt(
        -1,
        artifactRootPath,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (artifactRootFD < 0)
    {
      if (errno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact root {} without following symlinks errno={itoa}({})"_ctv>(artifactRootPath, errno, String(strerror(errno)));
      }
      return false;
    }

    int privateFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        ".prodigy-private"_ctv,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (privateFD < 0)
    {
      int openErrno = errno;
      close(artifactRootFD);
      if (openErrno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact private metadata directory while inspecting pending-create marker errno={itoa}({})"_ctv>(openErrno, String(strerror(openErrno)));
      }
      return false;
    }

    int markerFD = Filesystem::openFileAt(
        privateFD,
        "create.pending"_ctv,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
        0,
        secureContainerResolveFlags);
    if (markerFD < 0)
    {
      int openErrno = errno;
      close(privateFD);
      close(artifactRootFD);
      if (openErrno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open pending-create marker without following symlinks errno={itoa}({})"_ctv>(openErrno, String(strerror(openErrno)));
      }
      return false;
    }

    markerPresent = true;
    String markerContents = {};
    String readFailure = {};
    bool readOK = readOpenFileDescriptorIntoString(markerFD, markerContents, maxPendingCreateMarkerBytes, &readFailure);
    close(markerFD);
    close(privateFD);
    close(artifactRootFD);
    if (readOK == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to read pending-create marker: {}"_ctv>(readFailure);
      }
      return false;
    }

    if (original) original->assign(markerContents);
    trimTrailingWhitespace(markerContents);
    if (markerContents.size() == 0)
    {
      creatorPID = -1;
      return true;
    }

    errno = 0;
    char *tail = nullptr;
    long long parsed = std::strtoll(markerContents.c_str(), &tail, 10);
    if (errno != 0 || tail == markerContents.c_str() || parsed <= 0 ||
        parsed > std::numeric_limits<pid_t>::max())
    {
      creatorPID = -1;
      return true;
    }

    creatorPID = pid_t(parsed);
    if (tail == nullptr || *tail == '\0')
    {
      return true; // Legacy PID-only marker.
    }
    if (*tail != ' ')
    {
      creatorPID = -1;
      return true;
    }
    while (*tail == ' ') ++tail;
    errno = 0;
    char *startTail = nullptr;
    unsigned long long parsedStartTime = std::strtoull(tail, &startTail, 10);
    if (errno != 0 || startTail == tail || parsedStartTime == 0 ||
        (startTail != nullptr && *startTail != '\0'))
    {
      creatorPID = -1;
      creatorStartTime = 0;
      return true;
    }
    creatorStartTime = uint64_t(parsedStartTime);
    return true;
  }

  static bool isAbandonedContainerCreateArtifact(
      const String& artifactRootPath, String *failureReport = nullptr, bool requireGeneration = false)
  {
    bool markerPresent = false;
    pid_t creatorPID = -1;
    uint64_t creatorStartTime = 0;
    String original;
    if (readContainerCreatePendingMarker(
            artifactRootPath, markerPresent, creatorPID, creatorStartTime, failureReport,
            requireGeneration ? &original : nullptr) == false)
    {
      return false;
    }
    return markerPresent && creatorPID > 0 &&
           (!requireGeneration || (creatorStartTime && original == ProdigyReceive::pendingCreatePayload(creatorPID, creatorStartTime))) &&
           !ProdigyReceive::isLivePendingCreateOwner(creatorPID, creatorStartTime);
  }

  static bool isJanitorExcludedContainerArtifactName(const String& entryName)
  {
    if (entryName.size() == 0 || entryName[0] == '.')
    {
      return true;
    }

    return entryName.equal("store"_ctv) || entryName.equal("storage"_ctv);
  }

  static String failedContainerArtifactRootPath(void)
  {
    const String& overridePath = prodigyFailedContainerArtifactRootOverrideStorage();
    if (overridePath.size() > 0)
    {
      return overridePath;
    }
    return "/var/log/prodigy/failed-containers"_ctv;
  }

  class RetainedContainerLog {
  public:

    uint16_t applicationID = 0;
    uint128_t containerUUID = 0;
    int64_t failureTimeMs = 0;
  };

  static bool readContainerLogAt(
      int rootFD,
      const String& relativePath,
      uint32_t maximumBytes,
      String& output,
      bool& truncated,
      String *failureReport)
  {
    output.clear();
    int32_t slash = relativePath.rfindChar('/');
    String parentPath = {};
    String filename = {};
    if (slash >= 0)
    {
      parentPath.assign(relativePath.data(), uint64_t(slash));
      filename.assign(relativePath.data() + slash + 1, relativePath.size() - uint64_t(slash + 1));
    }
    else
    {
      filename.assign(relativePath);
    }
    if (validateContainerRelativePathComponent(filename, relativePath, failureReport) == false)
    {
      return false;
    }

    int parentFD = -1;
    if (parentPath.size() > 0)
    {
      String openFailure = {};
      if (openContainerDirectoryTreeAt(rootFD, parentPath, false, 0, parentFD, &openFailure) == false)
      {
        if (errno == ENOENT)
        {
          return true;
        }
        if (failureReport)
        {
          *failureReport = std::move(openFailure);
        }
        return false;
      }
    }
    else if ((parentFD = dup(rootFD)) < 0)
    {
      return false;
    }

    int fd = Filesystem::openFileAt(parentFD, filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0, secureContainerResolveFlags);
    int openErrno = errno;
    close(parentFD);
    if (fd < 0)
    {
      if (openErrno == ENOENT)
      {
        return true;
      }
      if (failureReport)
      {
        failureReport->snprintf<"failed to open container log {} errno={itoa}({})"_ctv>(relativePath, openErrno, String(strerror(openErrno)));
      }
      return false;
    }

    struct stat metadata = {};
    if (fstat(fd, &metadata) != 0 || S_ISREG(metadata.st_mode) == 0 || metadata.st_size < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container log {} is not a readable regular file"_ctv>(relativePath);
      }
      close(fd);
      return false;
    }

    uint64_t fileBytes = uint64_t(metadata.st_size);
    uint64_t readBytes = std::min<uint64_t>(fileBytes, maximumBytes);
    truncated |= readBytes < fileBytes;
    if (readBytes > 0)
    {
      if (lseek(fd, off_t(fileBytes - readBytes), SEEK_SET) < 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to seek container log {} errno={itoa}({})"_ctv>(relativePath, errno, String(strerror(errno)));
        }
        close(fd);
        return false;
      }
      output.reserve(readBytes);
      char buffer[4096];
      while (readBytes > 0)
      {
        ssize_t received = read(fd, buffer, std::min<uint64_t>(sizeof(buffer), readBytes));
        if (received <= 0)
        {
          if (received < 0 && errno == EINTR)
          {
            continue;
          }
          if (failureReport)
          {
            failureReport->snprintf<"failed to read container log {} errno={itoa}({})"_ctv>(relativePath, errno, String(strerror(errno)));
          }
          close(fd);
          return false;
        }
        output.append(buffer, uint64_t(received));
        readBytes -= uint64_t(received);
      }
    }
    close(fd);
    return true;
  }

  static bool readContainerOutputLogsAt(int rootFD, uint32_t maximumBytes, ContainerLogEntry& entry, String *failureReport)
  {
    uint32_t stdoutBytes = maximumBytes / 2;
    uint32_t stderrBytes = maximumBytes - stdoutBytes;
    return readContainerLogAt(rootFD, "logs/stdout.log"_ctv, stdoutBytes, entry.standardOutput, entry.truncated, failureReport) &&
           readContainerLogAt(rootFD, "logs/stderr.log"_ctv, stderrBytes, entry.standardError, entry.truncated, failureReport);
  }

  static bool readRunningContainerLogs(Container *container, uint32_t maximumBytes, ContainerLogEntry& entry, String *failureReport)
  {
    int rootFD = -1;
    if (openVerifiedContainerRootfs(container, rootFD, failureReport) == false)
    {
      return false;
    }
    bool read = readContainerOutputLogsAt(rootFD, maximumBytes, entry, failureReport);
    close(rootFD);
    return read;
  }

  static bool forEachDirectoryName(int directoryFD, auto&& visitor, String *failureReport)
  {
    int duplicate = dup(directoryFD);
    if (duplicate < 0)
    {
      return false;
    }
    DIR *directory = fdopendir(duplicate);
    if (directory == nullptr)
    {
      close(duplicate);
      return false;
    }
    errno = 0;
    while (dirent *entry = readdir(directory))
    {
      if (entry->d_name[0] == '.' && (entry->d_name[1] == '\0' || (entry->d_name[1] == '.' && entry->d_name[2] == '\0')))
      {
        continue;
      }
      visitor(entry->d_name);
      errno = 0;
    }
    int iterationErrno = errno;
    closedir(directory);
    if (iterationErrno != 0 && failureReport)
    {
      failureReport->snprintf<"failed to enumerate retained container logs errno={itoa}({})"_ctv>(iterationErrno, String(strerror(iterationErrno)));
    }
    return iterationErrno == 0;
  }

  static bool collectRetainedContainerLogs(
      const String& rootPath,
      const ContainerLogsOperation& operation,
      Vector<RetainedContainerLog>& retained,
      String *failureReport)
  {
    int rootFD = Filesystem::openDirectoryAt(
        -1, rootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (rootFD < 0)
    {
      return errno == ENOENT;
    }
    String applicationID = {};
    applicationID.assignItoa(operation.applicationID);
    int applicationFD = Filesystem::openDirectoryAt(rootFD, applicationID, O_RDONLY | O_DIRECTORY | O_CLOEXEC, secureContainerResolveFlags);
    close(rootFD);
    if (applicationFD < 0)
    {
      return errno == ENOENT;
    }

    bool ok = true;
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    const int64_t oldestFailureTimeMs = nowMs - failedContainerArtifactRetentionMs;
    ok &= forEachDirectoryName(applicationFD, [&](const char *containerName) {
      uint128_t containerUUID = 0;
      if (prodigyParseDecimal128(containerName, containerUUID) == false ||
          (operation.containerUUID != 0 && operation.containerUUID != containerUUID))
      {
        return;
      }
      String containerComponent = {};
      containerComponent.assign(containerName);
      int containerFD = Filesystem::openDirectoryAt(applicationFD, containerComponent, O_RDONLY | O_DIRECTORY | O_CLOEXEC, secureContainerResolveFlags);
      if (containerFD < 0)
      {
        ok = false;
        return;
      }
      ok &= forEachDirectoryName(containerFD, [&](const char *failureTimeName) {
        uint128_t failureTime = 0;
        if (prodigyParseDecimal128(failureTimeName, failureTime) && failureTime <= uint128_t(INT64_MAX) &&
            int64_t(failureTime) >= oldestFailureTimeMs && int64_t(failureTime) <= nowMs &&
            failedContainerArtifactBundleIsCompleteAt(containerFD, failureTimeName))
        {
          retained.push_back({operation.applicationID, containerUUID, int64_t(failureTime)});
        }
      }, failureReport);
      close(containerFD);
    }, failureReport);
    close(applicationFD);
    std::sort(retained.begin(), retained.end(), [](const RetainedContainerLog& lhs, const RetainedContainerLog& rhs) {
      return lhs.failureTimeMs > rhs.failureTimeMs;
    });
    return ok;
  }

  static bool readRetainedContainerLogs(
      const String& rootPath,
      const RetainedContainerLog& retained,
      uint32_t maximumBytes,
      ContainerLogEntry& entry,
      String *failureReport)
  {
    int rootFD = Filesystem::openDirectoryAt(
        -1, rootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (rootFD < 0)
    {
      return false;
    }
    String relative = {};
    relative.snprintf<"{itoa}/{itoa}/{itoa}"_ctv>(retained.applicationID, retained.containerUUID, retained.failureTimeMs);
    int bundleFD = -1;
    bool opened = openContainerDirectoryTreeAt(rootFD, relative, false, 0, bundleFD, failureReport);
    close(rootFD);
    if (opened == false)
    {
      return false;
    }
    bool read = readContainerOutputLogsAt(bundleFD, maximumBytes, entry, failureReport);
    close(bundleFD);
    return read;
  }

  static int failedContainerTerminalSignal(const siginfo_t& infop)
  {
    if (infop.si_code == CLD_EXITED)
    {
      return 0;
    }

    if (infop.si_code == CLD_KILLED || infop.si_code == CLD_DUMPED)
    {
      return infop.si_status;
    }

    return infop.si_code;
  }

  static bool failedContainerArtifactBundleIsCompleteAt(int containerFD, const char *failureTimeName)
  {
    String failureTimeComponent = {};
    failureTimeComponent.assign(failureTimeName);
    int bundleFD = Filesystem::openDirectoryAt(
        containerFD,
        failureTimeComponent,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (bundleFD < 0)
    {
      return false;
    }

    int markerFD = Filesystem::openFileAt(
        bundleFD,
        "complete"_ctv,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
        0,
        secureContainerResolveFlags);
    close(bundleFD);
    if (markerFD < 0)
    {
      return false;
    }

    constexpr char expected[] = "complete\n";
    char contents[sizeof(expected)] = {};
    ssize_t bytesRead = ::read(markerFD, contents, sizeof(contents));
    close(markerFD);
    return bytesRead == ssize_t(sizeof(expected) - 1) &&
           memcmp(contents, expected, sizeof(expected) - 1) == 0;
  }

  static bool ensureDirectoryTree(const std::filesystem::path& directoryPath, String *failureReport = nullptr)
  {
    std::error_code error = {};
    if (std::filesystem::create_directories(directoryPath, error) == false && error)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create directory tree {} reason={}"_ctv>(
            prodigyStringFromFilesystemPath(directoryPath),
            String(error.message().c_str()));
      }

      return false;
    }

    return true;
  }

  static bool copyRegularFileIfPresent(
      const std::filesystem::path& sourcePath,
      const std::filesystem::path& destinationPath,
      String *failureReport = nullptr)
  {
    std::error_code statusError = {};
    std::filesystem::file_status status = std::filesystem::symlink_status(sourcePath, statusError);
    if (statusError)
    {
      if (statusError == std::make_error_code(std::errc::no_such_file_or_directory) || statusError.value() == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to stat failure artifact {} reason={}"_ctv>(
            prodigyStringFromFilesystemPath(sourcePath),
            String(statusError.message().c_str()));
      }

      return false;
    }

    if (std::filesystem::exists(status) == false)
    {
      return true;
    }

    if (std::filesystem::is_regular_file(status) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failure artifact {} is not a regular file"_ctv>(
            prodigyStringFromFilesystemPath(sourcePath));
      }

      return false;
    }

    if (ensureDirectoryTree(destinationPath.parent_path(), failureReport) == false)
    {
      return false;
    }

    // The container wrote these files and its logs grow without bound, and
    // this copy runs on the Ring when a container fails: keep at most the
    // last failedContainerArtifactMaximumBytes of each file, opened without
    // following a link and without blocking on anything but a regular file.
    auto copyFailure = [&](int error) -> bool {
      if (failureReport)
      {
        failureReport->snprintf<"failed to copy failure artifact {} to {} reason={}"_ctv>(
            prodigyStringFromFilesystemPath(sourcePath),
            prodigyStringFromFilesystemPath(destinationPath),
            String(strerror(error)));
      }
      return false;
    };
    const int source = ::open(sourcePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (source < 0)
    {
      if (errno == ENOENT) return true;
      return copyFailure(errno);
    }
    struct stat sourceStatus = {};
    const bool statted = ::fstat(source, &sourceStatus) == 0;
    if (statted == false || S_ISREG(sourceStatus.st_mode) == false)
    {
      const int error = statted ? EINVAL : errno;
      ::close(source);
      return copyFailure(error);
    }
    const uint64_t sourceBytes = uint64_t(sourceStatus.st_size);
    const uint64_t keptBytes = std::min<uint64_t>(sourceBytes, failedContainerArtifactMaximumBytes);
    const int destination = ::open(destinationPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                                   sourceStatus.st_mode & 0777);
    if (destination < 0)
    {
      const int error = errno;
      ::close(source);
      return copyFailure(error);
    }
    (void)::fchmod(destination, sourceStatus.st_mode & 0777);
    off_t readOffset = off_t(sourceBytes - keptBytes);
    uint64_t copied = 0;
    int error = 0;
    uint8_t buffer[64 * 1024];
    while (copied < keptBytes)
    {
      const ssize_t got = ::pread(source, buffer, size_t(std::min<uint64_t>(sizeof(buffer), keptBytes - copied)), readOffset);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0)
      {
        error = got < 0 ? errno : 0;
        break;
      }
      ssize_t written = 0;
      while (written < got)
      {
        const ssize_t put = ::write(destination, buffer + written, size_t(got - written));
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0)
        {
          error = put < 0 ? errno : EIO;
          break;
        }
        written += put;
      }
      if (error != 0) break;
      readOffset += got;
      copied += uint64_t(got);
    }
    ::close(source);
    if (::close(destination) != 0 && error == 0) error = errno;
    if (error != 0) return copyFailure(error);
    return true;
  }

  static bool writeFailureArtifactTextFile(
      const std::filesystem::path& destinationPath,
      const String& contents,
      String *failureReport = nullptr)
  {
    if (ensureDirectoryTree(destinationPath.parent_path(), failureReport) == false)
    {
      return false;
    }

    int fd = ::open(destinationPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open failure artifact {} for write errno={itoa}({})"_ctv>(
            prodigyStringFromFilesystemPath(destinationPath),
            errno,
            String(strerror(errno)));
      }

      return false;
    }

    bool ok = true;
    int writeErrno = 0;
    uint64_t totalWritten = 0;
    while (totalWritten < contents.size())
    {
      ssize_t wrote = ::write(
          fd,
          reinterpret_cast<const char *>(contents.data()) + totalWritten,
          contents.size() - totalWritten);
      if (wrote < 0 && errno == EINTR)
      {
        continue;
      }
      if (wrote <= 0)
      {
        writeErrno = (wrote == 0) ? EIO : errno;
        ok = false;
        break;
      }
      totalWritten += uint64_t(wrote);
    }

    if (ok && ::fsync(fd) != 0)
    {
      writeErrno = errno;
      ok = false;
    }

    if (::close(fd) != 0 && writeErrno == 0)
    {
      writeErrno = errno;
      ok = false;
    }

    if (ok == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to write failure artifact {} errno={itoa}({})"_ctv>(
            prodigyStringFromFilesystemPath(destinationPath),
            writeErrno,
            String(strerror(writeErrno)));
      }

      return false;
    }

    return true;
  }

  static bool completeFailedContainerArtifactBundle(
      const std::filesystem::path& bundlePath,
      String *failureReport = nullptr)
  {
    std::filesystem::path temporaryMarkerPath = bundlePath / ".complete.tmp";
    if (writeFailureArtifactTextFile(temporaryMarkerPath, String("complete\n"), failureReport) == false)
    {
      return false;
    }

    std::error_code renameError = {};
    std::filesystem::rename(temporaryMarkerPath, bundlePath / "complete", renameError);
    if (renameError)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to publish failure artifact completion marker {} reason={}"_ctv>(
            prodigyStringFromFilesystemPath(bundlePath),
            String(renameError.message().c_str()));
      }
      return false;
    }

    int bundleFD = ::open(bundlePath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (bundleFD < 0 || ::fsync(bundleFD) != 0)
    {
      int syncErrno = errno;
      if (bundleFD >= 0)
      {
        close(bundleFD);
      }
      if (failureReport)
      {
        failureReport->snprintf<"failed to sync failure artifact bundle {} errno={itoa}({})"_ctv>(
            prodigyStringFromFilesystemPath(bundlePath),
            syncErrno,
            String(strerror(syncErrno)));
      }
      return false;
    }
    close(bundleFD);
    return true;
  }

  static bool preserveFailedContainerArtifactsAtPath(
      const String& retentionRootPath,
      const Container *container,
      const siginfo_t& infop,
      int64_t failureTimeMs,
      int terminalSignal,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    if (container == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("container missing for failed-container artifact retention"_ctv);
      }
      return false;
    }

    std::filesystem::path retentionRoot = prodigyFilesystemPathFromString(retentionRootPath);
    String applicationIDText = {};
    applicationIDText.assignItoa(unsigned(container->plan.config.applicationID));
    String containerNameText = {};
    containerNameText.assign(container->name);
    String failureTimeText = {};
    failureTimeText.assignItoa(uint64_t(failureTimeMs));
    std::filesystem::path bundlePath =
        retentionRoot / applicationIDText.c_str() / containerNameText.c_str() / failureTimeText.c_str();

    if (ensureDirectoryTree(bundlePath, failureReport) == false)
    {
      return false;
    }

    String metadata = {};
    metadata.snprintf<
        "applicationID={itoa}\ncontainerName={}\nfailureTimeMs={itoa}\nterminalSignal={itoa}\nsiCode={itoa}\nsiStatus={itoa}\npid={itoa}\nstate={itoa}\nkilledOnPurpose={itoa}\nrestartOnFailure={itoa}\nartifactRoot={}\nrootfs={}\n"_ctv>(
        unsigned(container->plan.config.applicationID),
        container->name,
        static_cast<long long>(failureTimeMs),
        terminalSignal,
        int(infop.si_code),
        int(infop.si_status),
        int(container->pid),
        unsigned(container->plan.state),
        int(container->killedOnPurpose),
        int(container->plan.restartOnFailure),
        container->artifactRootPath,
        container->rootfsPath);

    if (writeFailureArtifactTextFile(bundlePath / "metadata.txt", metadata, failureReport) == false)
    {
      return false;
    }

    std::filesystem::path artifactRoot = prodigyFilesystemPathFromString(container->artifactRootPath);
    std::filesystem::path rootfsRoot = prodigyFilesystemPathFromString(container->rootfsPath);
    struct FailedArtifactCopy {
      const std::filesystem::path *sourceRoot;
      const char *sourceRelative;
      const char *destinationRelative;
    };
    const FailedArtifactCopy copies[] = {
        {&rootfsRoot,   "bootstage.txt",                    "bootstage.txt"                },
        {&rootfsRoot,   "crashreport.txt",                  "crashreport.txt"              },
        {&rootfsRoot,   "readytrace.log",                   "readytrace.log"               },
        {&rootfsRoot,   "neuron.trace.log",                 "neuron.trace.log"             },
        {&rootfsRoot,   "neuron.hosttrace.log",             "neuron.hosttrace.log"         },
        {&rootfsRoot,   "aegis.hash.log",                   "aegis.hash.log"               },
        {&rootfsRoot,   "whitehole_probe_trace.log",        "whitehole_probe_trace.log"    },
        {&rootfsRoot,   "quic_wormhole_probe_trace.log",    "quic_wormhole_probe_trace.log"},
        {&rootfsRoot,   "params.dump",                      "params.dump"                  },
        {&artifactRoot, ".prodigy-private/launch.metadata", "launch.metadata"              },
        {&rootfsRoot,   "logs/stdout.log",                  "logs/stdout.log"              },
        {&rootfsRoot,   "logs/stderr.log",                  "logs/stderr.log"              }
    };

    for (const FailedArtifactCopy& copy : copies)
    {
      if (copyRegularFileIfPresent(
              (*copy.sourceRoot) / copy.sourceRelative,
              bundlePath / copy.destinationRelative,
              failureReport) == false)
      {
        return false;
      }
    }

    if (completeFailedContainerArtifactBundle(bundlePath, failureReport) == false)
    {
      return false;
    }

    if (retainedBundlePath)
    {
      retainedBundlePath->assign(prodigyStringFromFilesystemPath(bundlePath));
    }

    return true;
  }

  static bool preserveFailedContainerArtifactsIfNeededAtPath(
      const String& retentionRootPath,
      Container *container,
      int64_t failureTimeMs,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    if (container == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("container missing for failed-container artifact retention"_ctv);
      }
      return false;
    }

    if (retainedBundlePath)
    {
      retainedBundlePath->clear();
    }

    if (container->killedOnPurpose || container->failedArtifactsPreserved)
    {
      return true;
    }

    if (container->infop.si_pid <= 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed-container artifact retention requires waitid siginfo"_ctv);
      }
      return false;
    }

    if (container->failedArtifactsObservedAtMs <= 0)
    {
      container->failedArtifactsObservedAtMs = failureTimeMs;
    }

    String localRetainedBundlePath = {};
    bool preserved = preserveFailedContainerArtifactsAtPath(
        retentionRootPath,
        container,
        container->infop,
        container->failedArtifactsObservedAtMs,
        failedContainerTerminalSignal(container->infop),
        &localRetainedBundlePath,
        failureReport);
    if (preserved == false)
    {
      return false;
    }

    container->failedArtifactsPreserved = true;
    if (retainedBundlePath)
    {
      retainedBundlePath->assign(localRetainedBundlePath);
    }

    return true;
  }

  static bool preserveFailedContainerArtifactsWithDefaultRoot(
      const Container *container,
      const siginfo_t& infop,
      int64_t failureTimeMs,
      int terminalSignal,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsAtPath(
        failedContainerArtifactRootPath(),
        container,
        infop,
        failureTimeMs,
        terminalSignal,
        retainedBundlePath,
        failureReport);
  }

  static bool preserveFailedContainerArtifactsIfNeededWithDefaultRoot(
      Container *container,
      int64_t failureTimeMs,
      String *retainedBundlePath = nullptr,
      String *failureReport = nullptr)
  {
    return preserveFailedContainerArtifactsIfNeededAtPath(
        failedContainerArtifactRootPath(),
        container,
        failureTimeMs,
        retainedBundlePath,
        failureReport);
  }

  static bool cleanupExpiredFailedContainerArtifactsAtPath(
      const String& retentionRootPath,
      int64_t nowMs,
      int64_t retentionMs,
      String *failureReport = nullptr)
  {
    std::filesystem::path retentionRoot = prodigyFilesystemPathFromString(retentionRootPath);
    std::error_code rootError = {};
    std::filesystem::file_status rootStatus = std::filesystem::symlink_status(retentionRoot, rootError);
    if (rootError)
    {
      if (rootError.value() == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to inspect failure artifact root {} reason={}"_ctv>(
            retentionRootPath,
            String(rootError.message().c_str()));
      }

      return false;
    }

    if (std::filesystem::exists(rootStatus) == false)
    {
      return true;
    }

    if (std::filesystem::is_directory(rootStatus) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failure artifact root {} is not a directory"_ctv>(retentionRootPath);
      }

      return false;
    }

    bool allCleaned = true;
    auto directoryChildren = [&](const std::filesystem::path& directoryPath) -> Vector<std::filesystem::path> {
      Vector<std::filesystem::path> children = {};
      std::error_code iteratorError = {};
      for (std::filesystem::directory_iterator it(directoryPath, iteratorError), end; it != end; it.increment(iteratorError))
      {
        if (iteratorError)
        {
          break;
        }

        std::error_code statusError = {};
        std::filesystem::file_status status = it->symlink_status(statusError);
        if (statusError)
        {
          iteratorError = statusError;
          break;
        }

        if (std::filesystem::is_directory(status))
        {
          children.push_back(it->path());
        }
      }

      if (iteratorError)
      {
        allCleaned = false;
        if (failureReport && failureReport->size() == 0)
        {
          failureReport->snprintf<"failed to iterate failure artifact directory {} reason={}"_ctv>(
              prodigyStringFromFilesystemPath(directoryPath),
              String(iteratorError.message().c_str()));
        }
      }

      return children;
    };

    for (const std::filesystem::path& appPath : directoryChildren(retentionRoot))
    {
      for (const std::filesystem::path& containerPath : directoryChildren(appPath))
      {
        for (const std::filesystem::path& bundlePath : directoryChildren(containerPath))
        {
          struct stat bundleStat = {};
          if (::stat(bundlePath.c_str(), &bundleStat) != 0)
          {
            allCleaned = false;
            if (failureReport && failureReport->size() == 0)
            {
              failureReport->snprintf<"failed to stat failure artifact bundle {} errno={itoa}({})"_ctv>(
                  prodigyStringFromFilesystemPath(bundlePath),
                  errno,
                  String(strerror(errno)));
            }
            continue;
          }

          int64_t modifiedMs = int64_t(bundleStat.st_mtime) * 1000LL;
          if (modifiedMs + retentionMs > nowMs)
          {
            continue;
          }

          std::error_code removeError = {};
          std::filesystem::remove_all(bundlePath, removeError);
          if (removeError)
          {
            allCleaned = false;
            if (failureReport && failureReport->size() == 0)
            {
              failureReport->snprintf<"failed to remove expired failure artifact bundle {} reason={}"_ctv>(
                  prodigyStringFromFilesystemPath(bundlePath),
                  String(removeError.message().c_str()));
            }
          }
        }

        std::error_code emptyError = {};
        if (std::filesystem::is_empty(containerPath, emptyError))
        {
          (void)std::filesystem::remove(containerPath, emptyError);
        }
      }

      std::error_code emptyError = {};
      if (std::filesystem::is_empty(appPath, emptyError))
      {
        (void)std::filesystem::remove(appPath, emptyError);
      }
    }

    if (allCleaned == false && failureReport && failureReport->size() == 0)
    {
      failureReport->assign("failed to clean one or more expired failed container artifact bundles"_ctv);
    }

    return allCleaned;
  }

  static bool cleanupExpiredFailedContainerArtifactsWithDefaultRoot(int64_t nowMs, String *failureReport = nullptr)
  {
    return cleanupExpiredFailedContainerArtifactsAtPath(
        failedContainerArtifactRootPath(),
        nowMs,
        failedContainerArtifactRetentionMs,
        failureReport);
  }

  // Names of live containers and of held in-place members, captured on Ring
  // for a janitor pass that runs on the artifact worker.
  static bytell_hash_set<std::string> retainedContainerArtifactNames(void)
  {
    bytell_hash_set<std::string> names;
    if (thisNeuron)
      for (const auto& [uuid, container] : thisNeuron->containers)
        if (container) names.insert(std::string(reinterpret_cast<const char *>(container->name.data()), container->name.size()));
    for (const auto& [uuid, reason] : heldInPlaceRecoveries)
    {
      String name;
      name.assignItoa(uuid);
      names.insert(std::string(reinterpret_cast<const char *>(name.data()), name.size()));
    }
    return names;
  }

  static bool cleanupRejectedOrphanedContainerArtifactsAtPath(const String& containersRootPath,
                                                              const bytell_hash_set<std::string>& retained,
                                                              String *failureReport = nullptr)
  {
    int containersRootFD = Filesystem::openDirectoryAt(
        -1,
        containersRootPath,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (containersRootFD < 0)
    {
      if (errno == ENOENT)
      {
        return true;
      }

      if (failureReport)
      {
        failureReport->snprintf<"failed to open containers root {} without following symlinks errno={itoa}({})"_ctv>(containersRootPath, errno, String(strerror(errno)));
      }
      return false;
    }

    Vector<String> entries = {};
    bool listed = ProdigyReceive::listDirectoryEntriesAt(containersRootFD, entries, failureReport);
    close(containersRootFD);
    if (listed == false)
    {
      return false;
    }

    bool allCleaned = true;
    for (const String& entryName : entries)
    {
      // A live container's root, and a held member's roots, which stay
      // untouched until authoritative recovery resolves them.
      std::string_view name(reinterpret_cast<const char *>(entryName.data()), entryName.size());
      if (isJanitorExcludedContainerArtifactName(entryName) || retained.contains(std::string(name)))
      {
        continue;
      }

      // Only authoritative recovery can classify an in-place pair, even
      // when the received root still has its dead creator's marker.
      if (name.ends_with(".inplace") || name.ends_with(".inplace.journal")) continue;

      String artifactRootPath = {};
      artifactRootPath.assign(containersRootPath);
      if (artifactRootPath.size() > 0 && artifactRootPath[artifactRootPath.size() - 1] != '/')
      {
        artifactRootPath.append('/');
      }
      artifactRootPath.append(entryName);

      bool markerPresent = false;
      pid_t creatorPID = -1;
      uint64_t creatorStartTime = 0;
      String markerFailure = {};
      if (readContainerCreatePendingMarker(
              artifactRootPath, markerPresent, creatorPID, creatorStartTime, &markerFailure) == false)
      {
        basics_log("cleanupRejectedOrphanedContainerArtifacts marker inspection failed path=%s reason=%s\n",
                   artifactRootPath.c_str(),
                   markerFailure.c_str());
        allCleaned = false;
        continue;
      }

      if (markerPresent == false || creatorPID <= 0 ||
          ProdigyReceive::isLivePendingCreateOwner(creatorPID, creatorStartTime))
      {
        continue;
      }

      String sibling = artifactRootPath;
      sibling.append(".inplace"_ctv);
      struct stat status = {};
      if (!::lstat(sibling.c_str(), &status) || errno != ENOENT) continue;
      sibling.append(".journal"_ctv);
      if (!::lstat(sibling.c_str(), &status) || errno != ENOENT) continue;

      String deleteFailure = {};
      if (deleteContainerArtifactTree(artifactRootPath, &deleteFailure) == false)
      {
        basics_log("cleanupRejectedOrphanedContainerArtifacts delete failed path=%s reason=%s\n",
                   artifactRootPath.c_str(),
                   deleteFailure.c_str());
        allCleaned = false;
      }
    }

    if (allCleaned == false && failureReport && failureReport->size() == 0)
    {
      failureReport->assign("failed to clean one or more rejected/orphaned container artifacts"_ctv);
    }

    return allCleaned;
  }

  // Keep the historical per-deployment lock alongside the machine lease.
  static String containerExtractionLockPath(const String& artifactKey)
  {
    String name = {};
    name.assign(".extract."_ctv);
    name.append(artifactKey);
    name.append(".lock"_ctv);
    return ContainerStoreRoot::appEntry(name);
  }

  static bool selectReceivedContainerArtifactFromScratch(
      const String& receiveScratchPath,
      String& receivedArtifactName,
      String& receivedArtifactPath,
      String *failureReport = nullptr)
  {
    receivedArtifactName.clear();
    receivedArtifactPath.clear();

    int scratchFD = Filesystem::openDirectoryAt(
        -1,
        receiveScratchPath,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (scratchFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open receive scratch {} without following symlinks errno={itoa}({})"_ctv>(
            receiveScratchPath,
            errno,
            String(strerror(errno)));
      }
      return false;
    }

    Vector<String> entries = {};
    bool listed = ProdigyReceive::listDirectoryEntriesAt(scratchFD, entries, failureReport);
    close(scratchFD);
    if (listed == false)
    {
      return false;
    }

    if (entries.size() == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"receive scratch {} produced no artifact"_ctv>(receiveScratchPath);
      }
      return false;
    }

    if (entries.size() != 1)
    {
      if (failureReport)
      {
        failureReport->snprintf<"receive scratch {} must contain exactly one top-level artifact entry, got {itoa}"_ctv>(
            receiveScratchPath,
            uint32_t(entries.size()));
      }
      return false;
    }

    if (entries[0].size() == 0 || entries[0][0] == '.')
    {
      if (failureReport)
      {
        failureReport->snprintf<"receive scratch {} must not contain hidden top-level artifact entries"_ctv>(receiveScratchPath);
      }
      return false;
    }

    receivedArtifactName.assign(entries[0]);
    receivedArtifactPath.assign(receiveScratchPath);
    if (receivedArtifactPath[receivedArtifactPath.size() - 1] != '/')
    {
      receivedArtifactPath.append('/');
    }
    receivedArtifactPath.append(receivedArtifactName);
    return true;
  }

  static uint64_t storageBytesForMB(uint64_t sizeMB)
  {
    return sizeMB * 1024ULL * 1024ULL;
  }

  static bool statDeviceID(const String& path, dev_t& deviceID)
  {
    std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
    struct stat statbuf = {};
    if (stat(nativePath.c_str(), &statbuf) != 0)
    {
      return false;
    }

    deviceID = statbuf.st_dev;
    return true;
  }

  static bool statFilesystemAvailability(const String& path, uint64_t& availableBytes)
  {
    std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
    struct statvfs statbuf = {};
    if (statvfs(nativePath.c_str(), &statbuf) != 0)
    {
      return false;
    }

    availableBytes = uint64_t(statbuf.f_bavail) * uint64_t(statbuf.f_frsize);
    return true;
  }

  // Never weaken outer checksumming or change CoW policy. A Btrfs file is
  // eligible only if its owner already provisioned it as non-CoW.
  static bool supportsStorageReservation(int fd)
  {
    struct statfs filesystem = {};
    int flags = 0;
    return fstatfs(fd, &filesystem) == 0 &&
           (filesystem.f_type == EXT4_SUPER_MAGIC || filesystem.f_type == XFS_SUPER_MAGIC ||
            (filesystem.f_type == BTRFS_SUPER_MAGIC && ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 &&
             (flags & FS_NOCOW_FL)));
  }

public:

  // st_blocks can include allocation beyond the grant and skip holes inside it.
  // Walk precisely the promised prefix. Unwritten fallocate extents are reserved.
  // Btrfs (7.3) reports dirty pages as delalloc with no physical address,
  // whether they sit inside a preallocated extent or over a hole, so such a
  // range is written back alone (sync_file_range) and mapped again until its
  // ordered extent reports an address; all such waits of one call share a
  // 500 ms budget, beyond the write back itself. The map is
  // never read with FIEMAP_FLAG_SYNC, which would flush the whole file of a
  // live volume. Shared, encoded or still-uncertain extents are refused.
  static bool measureStorageBacking(int fd, uint64_t targetBytes, uint64_t& backed, String *failureReport,
                                    bool anonymousReceive = false)
  {
    backed = 0;
    auto fail = [&](const char *reason) {
      if (failureReport) failureReport->assign(reason);
      return false;
    };
    constexpr unsigned batch = 64;
    alignas(struct fiemap) unsigned char buffer[sizeof(struct fiemap) + batch * sizeof(struct fiemap_extent)] = {};
    auto *map = reinterpret_cast<struct fiemap *>(buffer);
    uint64_t covered = 0;
    uint64_t flushedAt = UINT64_MAX;
    constexpr int64_t settleBudgetMs = 500;
    int64_t settleDeadlineMs = 0;
    // A refused map names the rule and every extent it was judged on.
    auto refuse = [&](const char *rule, const char *reason) {
#if PRODIGY_DEBUG
      std::fprintf(stderr, "storage-backing refused rule=%s covered=%llu flushedAt=%lld mapped=%u\n", rule,
                   (unsigned long long)covered, flushedAt == UINT64_MAX ? -1LL : (long long)flushedAt, map->fm_mapped_extents);
      for (uint32_t index = 0; index < map->fm_mapped_extents && index < batch; ++index)
      {
        const auto& extent = map->fm_extents[index];
        std::fprintf(stderr, "storage-backing extent logical=%llu physical=%llu length=%llu flags=0x%x\n",
                     (unsigned long long)extent.fe_logical, (unsigned long long)extent.fe_physical,
                     (unsigned long long)extent.fe_length, extent.fe_flags);
      }
#else
      (void)rule;
#endif
      return fail(reason);
    };
    struct stat file = {};
    const int mode = anonymousReceive ? fcntl(fd, F_GETFL) : 0;
    if (!targetBytes || fstat(fd, &file) != 0 || !S_ISREG(file.st_mode) || file.st_size < 0 ||
        (anonymousReceive ? file.st_nlink || mode < 0 || (mode & O_TMPFILE) != O_TMPFILE : file.st_nlink != 1))
      return fail("storage backing is not a private file covering the grant");
    if (!supportsStorageReservation(fd))
      return fail("storage backing requires a supported non-CoW file");
    targetBytes = std::min(targetBytes, uint64_t(file.st_size));

    while (covered < targetBytes)
    {
      map->fm_start = covered;
      map->fm_length = targetBytes - covered;
      map->fm_flags = 0;
      map->fm_extent_count = batch;
      map->fm_mapped_extents = 0;
      if (ioctl(fd, FS_IOC_FIEMAP, map) != 0 || map->fm_mapped_extents > batch)
        return fail("storage backing has an unavailable extent map");
      if (!map->fm_mapped_extents) break;
      const uint64_t mappedFrom = covered;
      bool remap = false;
      for (uint32_t index = 0; index < map->fm_mapped_extents && covered < targetBytes; ++index)
      {
        const auto& extent = map->fm_extents[index];
        constexpr uint32_t reserved = FIEMAP_EXTENT_LAST | FIEMAP_EXTENT_UNWRITTEN;
        constexpr uint32_t pending = FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_UNKNOWN;
        const uint32_t flags = extent.fe_flags & ~reserved;
        // FIEMAP returns the extent overlapping fm_start, so a map read from
        // inside the file can begin earlier: Btrfs merges a written-back range
        // into the extent before it, or reports the extent ending exactly at
        // fm_start. Only that first extent may start before covered; only its
        // part from covered counts, and one ending by covered counts nothing.
        if (!extent.fe_length || extent.fe_length > UINT64_MAX - extent.fe_logical ||
            (extent.fe_logical < covered && index))
          return refuse("range", "storage backing has ambiguous or non-exclusive physical extents");
        if (extent.fe_logical + extent.fe_length <= covered) continue;
        const uint64_t from = std::max(covered, uint64_t(extent.fe_logical));
        if (from >= targetBytes) return true;
        const uint64_t end = std::min(targetBytes, uint64_t(extent.fe_logical + extent.fe_length));
        if (flags == pending && !extent.fe_physical)
        {
          // Btrfs records a written range's address only when its ordered
          // extent finishes, which can follow the end of page writeback. A
          // range still pending after its write back is waited for and
          // counted only once the map reports where it lives. The waits of
          // one call share a single deadline, since callers include Ring.
          if (flushedAt == from)
          {
            const int64_t now = Time::now<TimeResolution::ms>();
            if (!settleDeadlineMs) settleDeadlineMs = now + settleBudgetMs;
            if (now >= settleDeadlineMs)
              return refuse("unsettled", "storage backing has a delayed range that did not settle after write back");
            struct timespec pause = {0, 1'000'000};
            (void)nanosleep(&pause, nullptr);
          }
          flushedAt = from;
          // Write back only this delayed range (again, if a writer dirtied
          // it meanwhile), then map from it again.
          if (sync_file_range(fd, off_t(from), off_t(end - from),
                              SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER))
            return fail("storage backing could not write back a delayed range");
          covered = from;
          remap = true;
          break;
        }
        if ((flags && flags != pending) || !extent.fe_physical)
          return refuse(flags && flags != pending ? "flags" : "no-physical",
                        "storage backing has ambiguous or non-exclusive physical extents");
        covered = end;
        backed += covered - from;
      }
      // Nothing past covered was mapped: the rest of the prefix is a hole.
      if (!remap && covered == mappedFrom) break;
    }
    return true;
  }

private:

  static bool verifyStorageBacking(int fd, uint64_t targetBytes, String *failureReport, bool anonymousReceive = false)
  {
    uint64_t backed = 0;
    if (!measureStorageBacking(fd, targetBytes, backed, failureReport, anonymousReceive)) return false;
    if (backed == targetBytes) return true;
    if (failureReport) failureReport->assign("storage backing has a hole or truncated prefix"_ctv);
    return false;
  }

  // Fresh launch owns only files created with O_EXCL. A retained backend must
  // already contain its entire old image: never synthesize missing data.
  static bool ensureSizedBackingFile(const String& path, uint64_t targetBytes, String *failureReport = nullptr,
                                     uint64_t retainedBytes = 0, bool exclusive = false,
                                     ProdigyBundleArtifactFD *verified = nullptr)
  {
    size_t slash = size_t(path.rfindChar('/'));
    String parent;
    if (slash != size_t(-1))
    {
      parent.assign(path.data(), slash);
      if (!retainedBytes && parent.size() > 0 && createDirectoryTree(parent) == false)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to create backing file parent {}"_ctv>(parent);
        }
        return false;
      }
    }

    std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
    const int openFlags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    int fd = open(nativePath.c_str(), openFlags | (retainedBytes ? 0 : O_CREAT | O_EXCL), 0600);
    const bool created = !retainedBytes && fd >= 0;
    if (!retainedBytes && !exclusive && fd < 0 && errno == EEXIST)
      fd = open(nativePath.c_str(), openFlags);
    if (fd < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open backing file {}: {}"_ctv>(path, String(strerror(errno)));
      }
      return false;
    }

    auto fail = [&](const char *reason) {
      const int saved = errno;
      if (failureReport && reason)
        failureReport->snprintf<"{}: {}"_ctv>(String(reason), String(strerror(saved)));
      close(fd);
      if (created) (void)unlink(nativePath.c_str());
      errno = saved;
      return false;
    };
    struct stat statbuf = {};
    if (fstat(fd, &statbuf) != 0)
      return fail("could not identify storage backing");
    if (!S_ISREG(statbuf.st_mode) || statbuf.st_nlink != 1 || statbuf.st_size < 0 ||
        uint64_t(statbuf.st_size) < retainedBytes || !targetBytes || targetBytes > uint64_t(std::numeric_limits<off_t>::max()))
    {
      errno = EINVAL;
      return fail("invalid or truncated storage backing");
    }
    if (!supportsStorageReservation(fd))
    {
      errno = EOPNOTSUPP;
      return fail("storage backing requires a supported non-CoW file");
    }
    // Native allocation has no emulated sparse fallback. Include the whole
    // prefix on reopen and growth to cover holes left by earlier releases.
    if (::fallocate(fd, 0, 0, off_t(targetBytes)) != 0 || fsync(fd) != 0)
      return fail("could not reserve storage backing");
    if (!verifyStorageBacking(fd, targetBytes, failureReport)) return fail(nullptr);
    if (created)
    {
      const int directory = open(parent.size() ? parent.c_str() : (slash == 0 ? "/" : "."),
                                 O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (directory < 0) return fail("could not open storage backing parent");
      const int synced = fsync(directory);
      close(directory);
      if (synced != 0) return fail("could not sync storage backing parent");
    }
    if (verified) *verified = fd;
    else close(fd);
    return true;
  }

  // The free number is a hint. Only successful atomic configuration claims
  // a device, with last-close release already armed even if Neuron exits.
  static bool configureStorageLoop(int backing, String& device, ProdigyBundleArtifactFD& loop,
                                   String *failure, const String *backingPath = nullptr)
  {
    auto fail = [&](const char *receiveError) {
      if (!backingPath) return ProdigyStorageOwnership::fail(failure, receiveError);
      if (failure) failure->snprintf<"failed to attach storage backing {}: {}"_ctv>(*backingPath, String(strerror(errno)));
      return false;
    };
    ProdigyBundleArtifactFD control;
    control = open("/dev/loop-control", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (control < 0) return fail("no temporary receive loop is available");
    struct loop_config config = {};
    config.fd = backing;
    config.info.lo_flags = LO_FLAGS_AUTOCLEAR;
    for (unsigned attempt = 0; attempt < 16; ++attempt)
    {
      const int index = ioctl(control, LOOP_CTL_GET_FREE);
      if (index < 0) return fail("no temporary receive loop is available");
      device.snprintf<"/dev/loop{itoa}"_ctv>(unsigned(index));
      loop = open(device.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
      if (loop < 0) return fail("could not bind private receive device");
      if (!ioctl(loop, LOOP_CONFIGURE, &config)) return true;
      if (errno != EBUSY) return fail("could not bind private receive device");
      loop = -1;
    }
    errno = EBUSY;
    return fail("could not bind private receive device");
  }

  struct StorageLoopPins {
    ProdigyBundleArtifactFD backing, loop;
  };

  static bool refreshLoopDeviceCapacity(const String& loopDevicePath, String *failureReport = nullptr)
  {
    String path = loopDevicePath;
    ProdigyBundleArtifactFD loop;
    loop = open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (loop >= 0 && ioctl(loop, LOOP_SET_CAPACITY, 0) == 0) return true;
    if (failureReport)
      failureReport->snprintf<"failed to refresh loop capacity {}: {}"_ctv>(loopDevicePath, String(strerror(errno)));
    return false;
  }

  static bool pathExists(const String& path)
  {
    std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
    return (access(nativePath.c_str(), F_OK) == 0);
  }

  static void appendAssignedGPUPciBusVariants(const String& busAddress, Vector<String>& variants)
  {
    variants.clear();
    if (busAddress.size() == 0)
    {
      return;
    }

    auto appendUnique = [&](const String& candidate) -> void {
      for (const String& existing : variants)
      {
        if (existing.equals(candidate))
        {
          return;
        }
      }

      variants.push_back(candidate);
    };

    String lowered = {};
    lowered.reserve(busAddress.size());
    for (uint64_t index = 0; index < busAddress.size(); ++index)
    {
      lowered.append(char(std::tolower(unsigned(busAddress[index]))));
    }

    appendUnique(busAddress);
    appendUnique(lowered);

    auto appendTrimmedDomainVariant = [&](const String& candidate) -> void {
      int32_t firstColon = -1;
      for (uint64_t index = 0; index < candidate.size(); ++index)
      {
        if (candidate[index] == ':')
        {
          firstColon = int32_t(index);
          break;
        }
      }

      if (firstColon == 8)
      {
        bool leadingZeroDomain = true;
        for (int32_t index = 0; index < 4; ++index)
        {
          if (candidate[uint64_t(index)] != '0')
          {
            leadingZeroDomain = false;
            break;
          }
        }

        if (leadingZeroDomain)
        {
          appendUnique(candidate.substr(4, candidate.size() - 4, Copy::yes));
        }
      }
    };

    appendTrimmedDomainVariant(busAddress);
    appendTrimmedDomainVariant(lowered);
  }

  static void collectAssignedGPUDevicePathCandidates(const AssignedGPUDevice& gpu, Vector<String>& paths)
  {
    paths.clear();

    Vector<String> busVariants = {};
    appendAssignedGPUPciBusVariants(gpu.busAddress, busVariants);

    for (const String& busVariant : busVariants)
    {
      String path = {};
      path.snprintf<"/dev/dri/by-path/pci-{}-render"_ctv>(busVariant);
      paths.push_back(path);
      path.snprintf<"/dev/dri/by-path/pci-{}-card"_ctv>(busVariant);
      paths.push_back(path);
    }
  }

  static bool canonicalGPUDevicePathMatchesNumericSuffix(const String& path, const String& prefix)
  {
    if (path.size() <= prefix.size())
    {
      return false;
    }

    if (memcmp(path.data(), prefix.data(), prefix.size()) != 0)
    {
      return false;
    }

    for (uint64_t index = prefix.size(); index < path.size(); ++index)
    {
      if (std::isdigit(unsigned(path[index])) == 0)
      {
        return false;
      }
    }

    return true;
  }

  static bool isAllowlistedCanonicalGPUDevicePath(const String& canonicalPath)
  {
    if (canonicalPath.equal("/dev/nvidiactl"_ctv) || canonicalPath.equal("/dev/nvidia-uvm"_ctv) || canonicalPath.equal("/dev/nvidia-uvm-tools"_ctv) || canonicalPath.equal("/dev/nvidia-modeset"_ctv))
    {
      return true;
    }

    return canonicalGPUDevicePathMatchesNumericSuffix(canonicalPath, "/dev/nvidia"_ctv) || canonicalGPUDevicePathMatchesNumericSuffix(canonicalPath, "/dev/dri/card"_ctv) || canonicalGPUDevicePathMatchesNumericSuffix(canonicalPath, "/dev/dri/renderD"_ctv);
  }

  static bool resolveCanonicalPath(const String& path, String& canonicalPath)
  {
    canonicalPath.clear();
    if (path.size() == 0 || pathExists(path) == false)
    {
      return false;
    }

    std::error_code error = {};
    std::filesystem::path resolved = std::filesystem::canonical(std::string(reinterpret_cast<const char *>(path.data()), path.size()), error);
    if (error.value() != 0)
    {
      canonicalPath.assign(path);
      return true;
    }

    std::string resolvedNative = resolved.string();
    canonicalPath.assign(resolvedNative.data(), resolvedNative.size());
    return canonicalPath.size() > 0;
  }

  static bool pathStat(const String& path, struct stat& statbuf)
  {
    std::string nativePath(reinterpret_cast<const char *>(path.data()), path.size());
    return stat(nativePath.c_str(), &statbuf) == 0;
  }

  constexpr static uint64_t secureContainerResolveFlags =
      prodigySecureContainerResolveFlags;

  static bool validateContainerRelativePathComponent(const String& component, const String& fullPath, String *failureReport = nullptr)
  {
    if (component.size() == 0 || component.equal("."_ctv) || component.equal(".."_ctv))
    {
      if (failureReport)
      {
        failureReport->snprintf<"container rootfs path {} contains an unsafe path component"_ctv>(fullPath);
      }
      return false;
    }

    return true;
  }

  static bool openContainerDirectoryTreeAt(int rootfd, const String& relativePath, bool create, int createFlags, int& directoryFD, String *failureReport = nullptr)
  {
    directoryFD = -1;
    if (rootfd < 0)
    {
      if (failureReport)
      {
        failureReport->assign("container rootfs fd is invalid"_ctv);
      }
      return false;
    }

    if (relativePath.size() == 0)
    {
      directoryFD = dup(rootfd);
      if (directoryFD < 0 && failureReport)
      {
        failureReport->snprintf<"failed to duplicate container rootfs fd errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return directoryFD >= 0;
    }

    int currentFD = dup(rootfd);
    if (currentFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to duplicate container rootfs fd errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    uint64_t cursor = 0;
    while (cursor < relativePath.size())
    {
      while (cursor < relativePath.size() && relativePath[cursor] == '/')
      {
        cursor += 1;
      }

      if (cursor >= relativePath.size())
      {
        break;
      }

      uint64_t componentStart = cursor;
      while (cursor < relativePath.size() && relativePath[cursor] != '/')
      {
        cursor += 1;
      }

      String component = {};
      component.append(relativePath.data() + componentStart, cursor - componentStart);
      if (validateContainerRelativePathComponent(component, relativePath, failureReport) == false)
      {
        close(currentFD);
        return false;
      }

      if (create)
      {
        if (mkdirat(currentFD, component.c_str(), createFlags) != 0 && errno != EEXIST)
        {
          if (failureReport)
          {
            failureReport->snprintf<"failed to create container rootfs directory {} errno={itoa}({})"_ctv>(
                relativePath,
                errno,
                String(strerror(errno)));
          }
          close(currentFD);
          return false;
        }
      }

      int nextFD = Filesystem::openDirectoryAt(
          currentFD,
          component,
          O_PATH | O_DIRECTORY | O_CLOEXEC,
          secureContainerResolveFlags);
      if (nextFD < 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to open container rootfs directory {} without following symlinks errno={itoa}({})"_ctv>(
              relativePath,
              errno,
              String(strerror(errno)));
        }
        close(currentFD);
        return false;
      }

      close(currentFD);
      currentFD = nextFD;
    }

    directoryFD = currentFD;
    return true;
  }

  static bool openContainerRuntimeRoot(int& runtimeRootFD, String *failureReport = nullptr)
  {
    runtimeRootFD = -1;
    String runtimeParent = {};
    runtimeParent.assign(ContainerStoreRoot::runtimeParent());
    int runFD = open(runtimeParent.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (runFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open /run errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    struct statfs runtimeFS = {};
    if (fstatfs(runFD, &runtimeFS) != 0)
    {
      int runtimeErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"failed to inspect /run filesystem errno={itoa}({})"_ctv>(
            runtimeErrno,
            String(strerror(runtimeErrno)));
      }
      close(runFD);
      errno = runtimeErrno;
      return false;
    }
    if (runtimeFS.f_type != TMPFS_MAGIC)
    {
      if (failureReport)
      {
        failureReport->snprintf<"/run is not verified tmpfs type={itoa}"_ctv>(uint64_t(runtimeFS.f_type));
      }
      close(runFD);
      errno = EINVAL;
      return false;
    }

    bool opened = openContainerDirectoryTreeAt(runFD, "prodigy/containers"_ctv, true, 0700, runtimeRootFD, failureReport);
    close(runFD);
    if (opened == false)
    {
      return false;
    }

    struct stat runtimeRootStat = {};
    int runtimeRootStatResult = fstat(runtimeRootFD, &runtimeRootStat);
    if (runtimeRootStatResult != 0 ||
        S_ISDIR(runtimeRootStat.st_mode) == false ||
        runtimeRootStat.st_uid != 0 ||
        (runtimeRootStat.st_mode & (S_IWGRP | S_IWOTH)) != 0)
    {
      int runtimeErrno = (runtimeRootStatResult != 0) ? errno : EPERM;
      if (failureReport)
      {
        failureReport->snprintf<"container runtime root failed ownership/mode validation uid={itoa} mode={itoa} errno={itoa}({})"_ctv>(
            uint64_t(runtimeRootStat.st_uid),
            uint64_t(runtimeRootStat.st_mode),
            runtimeErrno,
            String(strerror(runtimeErrno)));
      }
      close(runtimeRootFD);
      runtimeRootFD = -1;
      errno = (runtimeErrno != 0) ? runtimeErrno : EPERM;
      return false;
    }
    return true;
  }

  static bool prepareContainerNeuronListener(Container *container, int& listenerFD, String *failureReport = nullptr)
  {
    listenerFD = -1;
    if (container == nullptr)
    {
      return true;
    }
    container->assignNeuronListenerPath();

    int runtimeRootFD = -1;
    if (openContainerRuntimeRoot(runtimeRootFD, failureReport) == false)
    {
      return false;
    }

    String runtimeName = {};
    runtimeName.assignItoa(container->plan.uuid);
    if (mkdirat(runtimeRootFD, runtimeName.c_str(), 0700) != 0 && errno != EEXIST)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create container runtime directory {} errno={itoa}({})"_ctv>(
            runtimeName,
            errno,
            String(strerror(errno)));
      }
      close(runtimeRootFD);
      return false;
    }

    int containerRuntimeFD = Filesystem::openDirectoryAt(
        runtimeRootFD,
        runtimeName,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    close(runtimeRootFD);
    if (containerRuntimeFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to securely open container runtime directory {} errno={itoa}({})"_ctv>(
            runtimeName,
            errno,
            String(strerror(errno)));
      }
      return false;
    }

    struct stat runtimeStat = {};
    int runtimeStatResult = fstat(containerRuntimeFD, &runtimeStat);
    if (runtimeStatResult != 0 || S_ISDIR(runtimeStat.st_mode) == false || runtimeStat.st_uid != 0)
    {
      int runtimeErrno = (runtimeStatResult != 0) ? errno : EPERM;
      if (failureReport)
      {
        failureReport->snprintf<"container runtime directory {} failed ownership/type validation uid={itoa} mode={itoa} errno={itoa}({})"_ctv>(
            runtimeName,
            uint64_t(runtimeStat.st_uid),
            uint64_t(runtimeStat.st_mode),
            runtimeErrno,
            String(strerror(runtimeErrno)));
      }
      close(containerRuntimeFD);
      errno = (runtimeErrno != 0) ? runtimeErrno : EPERM;
      return false;
    }

    if (fchmodat(containerRuntimeFD, "", 0700, AT_EMPTY_PATH) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to secure container runtime directory {} errno={itoa}({})"_ctv>(
            runtimeName,
            errno,
            String(strerror(errno)));
      }
      close(containerRuntimeFD);
      return false;
    }


    if (unlinkat(containerRuntimeFD, "neuron.soc", 0) != 0 && errno != ENOENT)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to remove stale neuron listener for {} errno={itoa}({})"_ctv>(
            runtimeName,
            errno,
            String(strerror(errno)));
      }
      close(containerRuntimeFD);
      return false;
    }

    listenerFD = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenerFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create neuron listener for {} errno={itoa}({})"_ctv>(
            runtimeName,
            errno,
            String(strerror(errno)));
      }
      close(containerRuntimeFD);
      return false;
    }

    struct sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    if (container->neuronListenerPath.size() >= sizeof(address.sun_path))
    {
      if (failureReport)
      {
        failureReport->snprintf<"neuron listener path is too long: {}"_ctv>(container->neuronListenerPath);
      }
      close(listenerFD);
      listenerFD = -1;
      close(containerRuntimeFD);
      errno = ENAMETOOLONG;
      return false;
    }
    memcpy(address.sun_path, container->neuronListenerPath.data(), container->neuronListenerPath.size());
    socklen_t addressLength = socklen_t(offsetof(struct sockaddr_un, sun_path) + container->neuronListenerPath.size() + 1);
    if (bind(listenerFD, reinterpret_cast<const struct sockaddr *>(&address), addressLength) != 0 ||
        listen(listenerFD, SOMAXCONN) != 0)
    {
      int listenerErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"failed to bind/listen neuron endpoint {} errno={itoa}({})"_ctv>(
            container->neuronListenerPath,
            listenerErrno,
            String(strerror(listenerErrno)));
      }
      close(listenerFD);
      listenerFD = -1;
      (void)unlinkat(containerRuntimeFD, "neuron.soc", 0);
      close(containerRuntimeFD);
      errno = listenerErrno;
      return false;
    }

    close(containerRuntimeFD);
    return true;
  }

  static void cleanupContainerNeuronListener(Container *container)
  {
    if (container == nullptr)
    {
      return;
    }
    container->assignNeuronListenerPath();

    int runtimeRootFD = -1;
    if (openContainerRuntimeRoot(runtimeRootFD) == false)
    {
      return;
    }

    String runtimeName = {};
    runtimeName.assignItoa(container->plan.uuid);
    int containerRuntimeFD = Filesystem::openDirectoryAt(
        runtimeRootFD,
        runtimeName,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (containerRuntimeFD >= 0)
    {
      (void)unlinkat(containerRuntimeFD, "neuron.soc", 0);

      close(containerRuntimeFD);
      (void)unlinkat(runtimeRootFD, runtimeName.c_str(), AT_REMOVEDIR);
    }
    close(runtimeRootFD);
    container->runtimePath.clear();
    container->neuronListenerPath.clear();
  }

  static bool assignContainerDescriptorOwnership(int descriptor, uid_t userID, gid_t groupID, String *failureReport = nullptr)
  {
    if (descriptor < 0)
    {
      if (failureReport)
      {
        failureReport->assign("container descriptor is invalid"_ctv);
      }
      return false;
    }

    if (fchownat(descriptor, "", userID, groupID, AT_EMPTY_PATH) != 0 && fchown(descriptor, userID, groupID) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to chown container descriptor via descriptor errno={itoa}({})"_ctv>(
            errno,
            String(strerror(errno)));
      }
      return false;
    }

    return true;
  }

  static bool openContainerFileAtNoSymlinks(
      int rootfd,
      const String& relativePath,
      bool create,
      int createMode,
      int& fileFD,
      String *failureReport = nullptr)
  {
    fileFD = -1;
    int32_t slash = relativePath.rfindChar('/');
    String filename = {};
    filename.assign(relativePath.data() + slash + 1, relativePath.size() - uint64_t(slash + 1));
    if (validateContainerRelativePathComponent(filename, relativePath, failureReport) == false)
    {
      return false;
    }

    int parentFD = -1;
    if (slash >= 0)
    {
      String parentPath = {};
      parentPath.assign(relativePath.data(), uint64_t(slash));
      if (openContainerDirectoryTreeAt(rootfd, parentPath, true, S_IRWXU, parentFD, failureReport) == false)
      {
        return false;
      }
    }
    else
    {
      parentFD = dup(rootfd);
      if (parentFD < 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to duplicate container rootfs fd errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
        }
        return false;
      }
    }

    int openFlags = O_CLOEXEC | O_NOFOLLOW | O_RDWR;
    if (create)
    {
      openFlags |= O_CREAT;
    }

    fileFD = Filesystem::openFileAt(
        parentFD,
        filename,
        openFlags,
        createMode,
        secureContainerResolveFlags);
    int openErrno = errno;
    close(parentFD);

    if (fileFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create container rootfs file {} without following symlinks errno={itoa}({})"_ctv>(
            relativePath,
            openErrno,
            String(strerror(openErrno)));
      }
      return false;
    }

    return true;
  }

  static bool createContainerFileAtNoSymlinks(int rootfd, const String& relativePath, int createMode = S_IRUSR | S_IWUSR, String *failureReport = nullptr)
  {
    int fileFD = -1;
    bool opened = openContainerFileAtNoSymlinks(rootfd, relativePath, true, createMode, fileFD, failureReport);
    if (fileFD >= 0)
    {
      close(fileFD);
    }
    return opened;
  }

  static bool prepareContainerOutputLogs(Container *container, int& stdoutFD, int& stderrFD, String *failureReport = nullptr)
  {
    stdoutFD = -1;
    stderrFD = -1;
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }

    auto openLog = [&](const String& path, int& fd) -> bool {
      if (openContainerFileAtNoSymlinks(rootfd, path, true, S_IRUSR | S_IWUSR, fd, failureReport) == false)
      {
        return false;
      }

      struct stat statbuf = {};
      if (fstat(fd, &statbuf) != 0 || S_ISREG(statbuf.st_mode) == 0 || ftruncate(fd, 0) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"container output log {} is not a writable regular file errno={itoa}({})"_ctv>(
              path,
              errno,
              String(strerror(errno)));
        }
        close(fd);
        fd = -1;
        return false;
      }

      return true;
    };

    bool opened = openLog("logs/stdout.log"_ctv, stdoutFD) &&
                  openLog("logs/stderr.log"_ctv, stderrFD);
    close(rootfd);
    if (opened == false)
    {
      if (stdoutFD >= 0)
      {
        close(stdoutFD);
        stdoutFD = -1;
      }
      if (stderrFD >= 0)
      {
        close(stderrFD);
        stderrFD = -1;
      }
    }
    return opened;
  }

  static bool openVerifiedContainerArtifactRoot(Container *container, int& artifactRootFD, String *failureReport = nullptr)
  {
    artifactRootFD = -1;
    if (container == nullptr || container->artifactRootPath.size() == 0)
    {
      if (failureReport)
      {
        failureReport->assign("container artifact root path is missing"_ctv);
      }
      return false;
    }

    artifactRootFD = Filesystem::openDirectoryAt(
        -1,
        container->artifactRootPath,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (artifactRootFD < 0 && failureReport)
    {
      failureReport->snprintf<"failed to open artifact root {} without following symlinks errno={itoa}({})"_ctv>(
          container->artifactRootPath,
          errno,
          String(strerror(errno)));
    }

    return artifactRootFD >= 0;
  }

  static bool openVerifiedContainerRootfs(Container *container, int& rootfd, String *failureReport = nullptr)
  {
    rootfd = -1;
    int artifactRootFD = -1;
    if (openVerifiedContainerArtifactRoot(container, artifactRootFD, failureReport) == false)
    {
      return false;
    }

    bool opened = openContainerDirectoryTreeAt(artifactRootFD, "rootfs"_ctv, false, 0, rootfd, failureReport);
    close(artifactRootFD);
    if (opened == false)
    {
      rootfd = -1;
      return false;
    }

    struct stat rootStat = {};
    if (fstat(rootfd, &rootStat) != 0 || S_ISDIR(rootStat.st_mode) == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container rootfs is not a directory errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(rootfd);
      rootfd = -1;
      return false;
    }

    return true;
  }

public:

  template <typename... Args>
  static void appendContainerTrace(Container *container, const char *format, Args... args)
  {
#if !PRODIGY_DEBUG
    (void)container;
    (void)format;
    (void)sizeof...(args);
    return;
#else
    if (container == nullptr || format == nullptr)
    {
      return;
    }

    String tracePath = {};
    if (container->rootfsPath.size() > 0)
    {
      tracePath.assign(container->rootfsPath);
    }
    else if (container->artifactRootPath.size() > 0)
    {
      tracePath.assign(container->artifactRootPath);
      tracePath.append("/rootfs"_ctv);
    }
    else if (container->name.size() > 0)
    {
      if (ContainerStoreRoot::containersEntry(container->name, tracePath, "startup trace", "/rootfs") == false) return;
    }
    else
    {
      return;
    }
    tracePath.append("/neuron.hosttrace.log"_ctv);

    int fd = open(tracePath.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
    {
      return;
    }

    (void)dprintf(fd, format, args...);
    (void)close(fd);
#endif
  }

private:

  static bool assignContainerRootfsOwnership(int rootfd, uid_t userID, gid_t groupID, String *failureReport = nullptr)
  {
    return assignContainerDescriptorOwnership(rootfd, userID, groupID, failureReport);
  }

  static bool validateContainerArtifactShapeAt(int artifactRootFD, String *failureReport = nullptr)
  {
    Vector<String> topLevelEntries = {};
    if (ProdigyReceive::listDirectoryEntriesAt(artifactRootFD, topLevelEntries, failureReport) == false)
    {
      return false;
    }

    bool sawRootfs = false;
    bool sawPrivateMetadataDirectory = false;
    for (const String& entryName : topLevelEntries)
    {
      if (entryName.equal("rootfs"_ctv))
      {
        sawRootfs = true;
        continue;
      }

      if (entryName.equal(".prodigy-private"_ctv))
      {
        sawPrivateMetadataDirectory = true;
        continue;
      }

      if (failureReport)
      {
        failureReport->snprintf<"unexpected top-level artifact entry {}"_ctv>(entryName);
      }
      return false;
    }

    if (sawRootfs == false)
    {
      if (failureReport)
      {
        failureReport->assign("container artifact is missing required top-level rootfs directory"_ctv);
      }
      return false;
    }

    if (sawPrivateMetadataDirectory == false)
    {
      if (failureReport)
      {
        failureReport->assign("container artifact is missing required .prodigy-private directory"_ctv);
      }
      return false;
    }

    int rootfsFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        "rootfs"_ctv,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (rootfsFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact rootfs without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    struct stat rootfsStat = {};
    if (fstat(rootfsFD, &rootfsStat) != 0 || S_ISDIR(rootfsStat.st_mode) == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"artifact rootfs is not a directory errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(rootfsFD);
      return false;
    }
    close(rootfsFD);

    int privateFD = Filesystem::openDirectoryAt(
        artifactRootFD,
        ".prodigy-private"_ctv,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        secureContainerResolveFlags);
    if (privateFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact private metadata directory without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    Vector<String> privateEntries = {};
    bool listedPrivateEntries = ProdigyReceive::listDirectoryEntriesAt(privateFD, privateEntries, failureReport);
    if (listedPrivateEntries == false)
    {
      close(privateFD);
      return false;
    }

    bool sawLaunchMetadata = false;
    for (const String& privateEntryName : privateEntries)
    {
      if (privateEntryName.equal("launch.metadata"_ctv))
      {
        sawLaunchMetadata = true;
        continue;
      }

      if (failureReport)
      {
        failureReport->snprintf<"artifact private metadata directory contains unexpected entry {}"_ctv>(privateEntryName);
      }
      close(privateFD);
      return false;
    }

    if (sawLaunchMetadata == false)
    {
      if (failureReport)
      {
        failureReport->assign("artifact private metadata directory is missing launch.metadata"_ctv);
      }
      close(privateFD);
      return false;
    }

    int metadataFD = Filesystem::openFileAt(
        privateFD,
        "launch.metadata"_ctv,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
        0,
        secureContainerResolveFlags);
    if (metadataFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open launch.metadata without following symlinks errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(privateFD);
      return false;
    }

    struct stat metadataStat = {};
    bool metadataIsRegular = (fstat(metadataFD, &metadataStat) == 0 && S_ISREG(metadataStat.st_mode) != 0);
    if (metadataIsRegular == false && failureReport)
    {
      failureReport->snprintf<"artifact launch.metadata is not a regular file errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
    }
    else if (metadataIsRegular && uint64_t(metadataStat.st_size) > maxLaunchMetadataBytes)
    {
      if (failureReport)
      {
        failureReport->snprintf<"artifact launch.metadata exceeds maximum size: {itoa} > {itoa}"_ctv>(
            uint64_t(metadataStat.st_size),
            maxLaunchMetadataBytes);
      }
      metadataIsRegular = false;
    }

    close(metadataFD);

    if (metadataIsRegular == false)
    {
      close(privateFD);
      return false;
    }

    close(privateFD);

    return true;
  }

  static bool validateContainerArtifactShape(const String& artifactRootPath, String *failureReport = nullptr)
  {
    int artifactRootFD = Filesystem::openDirectoryAt(
        -1,
        artifactRootPath,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (artifactRootFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open artifact root {} without following symlinks errno={itoa}({})"_ctv>(artifactRootPath, errno, String(strerror(errno)));
      }
      return false;
    }

    bool valid = validateContainerArtifactShapeAt(artifactRootFD, failureReport);
    close(artifactRootFD);
    return valid;
  }

  static bool verifyCompressedContainerBlob(
      const String& compressedContainerPath,
      const String& expectedDigest,
      uint64_t expectedBytes,
      String *failureReport = nullptr)
  {
    if (expectedDigest.size() == 0)
    {
      if (failureReport)
      {
        failureReport->assign("container blob sha256 is missing from the plan"_ctv);
      }
      return false;
    }

    if (expectedBytes == 0)
    {
      if (failureReport)
      {
        failureReport->assign("container blob size is missing from the plan"_ctv);
      }
      return false;
    }

    if (expectedBytes > maxCompressedContainerBlobBytes)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container blob size exceeds maximum: {itoa} > {itoa}"_ctv>(
            expectedBytes,
            maxCompressedContainerBlobBytes);
      }
      return false;
    }

    String actualDigest = {};
    uint64_t actualBytes = 0;
    if (prodigyFileMatchesExpectedSHA256HexAndSize(compressedContainerPath, expectedDigest, expectedBytes, actualDigest, &actualBytes, failureReport) == false)
    {
      return false;
    }

    if (prodigyValidateDiscombobulatorContainerBlobHeader(compressedContainerPath, failureReport) == false)
    {
      return false;
    }

    return true;
  }

  // Hash and validate the contract on the artifact worker before touching
  // a predecessor. Each launch owns its path and expected bytes across waits.
  static ProdigyHostTask<bool> verifyCompressedContainerBlobAsync(
      String compressedContainerPath, String expectedDigest, uint64_t expectedBytes,
      uint128_t containerUUID, uint64_t admissionGeneration, String *failureReport)
  {
    NeuronBase *launchNeuron = thisNeuron;
    co_return co_await verifyCompressedContainerBlobWhileCurrentAsync(
        std::move(compressedContainerPath), std::move(expectedDigest), expectedBytes,
        [launchNeuron, containerUUID, admissionGeneration]() -> bool {
          return launchNeuron != nullptr && launchNeuron->pendingContainerLaunchIsCurrent(containerUUID, admissionGeneration);
        },
        "container launch retired during artifact verification"_ctv, failureReport);
  }

  // The same worker verification for any owner that can be retired while the
  // worker runs: `current` is checked before submission and after completion.
  static ProdigyHostTask<bool> verifyCompressedContainerBlobWhileCurrentAsync(
      String compressedContainerPath, String expectedDigest, uint64_t expectedBytes,
      std::function<bool()> current, String retiredReport, String *failureReport)
  {
    NeuronBase *neuron = thisNeuron;
    ProdigyArtifactIO *io = nullptr;
    for (;;)
    {
      if (!neuron || !current())
      {
        failureReport->assign(retiredReport);
        co_return false;
      }
      io = neuron->containerArtifactIO();
      if (!io)
      {
        failureReport->assign("container artifact verification worker unavailable"_ctv);
        co_return false;
      }
      // The worker streams a file and retains no image buffer. Only its job
      // limit can block this zero-byte submission while the worker is running.
      if (io->admission(0) != ProdigyArtifactIO::Admission::jobCapacity) break;
      const bool available = co_await ProdigyHostCompletion<bool>(
          [io](auto resume) { io->whenJobSlotAvailable(std::move(resume)); });
      if (!available)
      {
        failureReport->assign("container artifact verification worker stopped"_ctv);
        co_return false;
      }
    }

    struct Result {
      bool verified = false;
      String failure = {};
    };
    auto result = std::make_shared<Result>();
    const bool submitted = co_await ProdigyHostCompletion<bool>(
        [io, path = std::move(compressedContainerPath), digest = std::move(expectedDigest), expectedBytes, result](auto complete) {
          if (!io->submitFinal(0, [path, digest, expectedBytes, result] {
                result->verified = verifyCompressedContainerBlob(path, digest, expectedBytes, &result->failure);
              }, [complete] { complete(true); }, [result, complete](std::exception_ptr) {
                result->failure.assign("container artifact verification worker failed"_ctv);
                complete(true);
              }))
          {
            result->failure.assign("container artifact verification worker admission rejected"_ctv);
            complete(false);
          }
        });
    if (!current())
    {
      failureReport->assign(retiredReport);
      co_return false;
    }
    *failureReport = std::move(result->failure);
    co_return submitted && result->verified;
  }

  static bool prepareContainerDeviceMountTarget(
      int rootfd,
      int devFD,
      const String& deviceName,
      uid_t userID,
      gid_t groupID,
      dev_t deviceNumber,
      String *failureReport = nullptr)
  {
    String deviceNameText = {};
    deviceNameText.assign(deviceName);
    if (mknodat(devFD, deviceNameText.c_str(), S_IFCHR | 0666, deviceNumber) == 0 || errno == EEXIST)
    {
      if (fchownat(devFD, deviceNameText.c_str(), userID, groupID, AT_SYMLINK_NOFOLLOW) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to chown container device node {} errno={itoa}({})"_ctv>(
              deviceName,
              errno,
              String(strerror(errno)));
        }
        return false;
      }

      return true;
    }

    int createErrno = errno;
    if (createErrno != EPERM && createErrno != EACCES)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create container device node {} errno={itoa}({})"_ctv>(
            deviceName,
            createErrno,
            String(strerror(createErrno)));
      }
      return false;
    }

    String relativePath = {};
    relativePath.assign("dev/"_ctv);
    relativePath.append(deviceName);
    if (createContainerFileAtNoSymlinks(rootfd, relativePath, S_IRUSR | S_IWUSR, failureReport) == false)
    {
      return false;
    }

    if (fchownat(devFD, deviceNameText.c_str(), userID, groupID, AT_SYMLINK_NOFOLLOW) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to chown container device placeholder {} errno={itoa}({})"_ctv>(
            deviceName,
            errno,
            String(strerror(errno)));
      }
      return false;
    }

    return true;
  }

  static bool prepareContainerRootFSMountTargets(Container *container, int rootfd, String *failureReport = nullptr)
  {
    // The rootfs is always mounted idmapped for the container's user
    // namespace, so on-disk IDs inside it are namespace IDs: the targets
    // belong to runAsID as the application sees it.
    uid_t userID = container ? uid_t(container->plan.config.runAsID) : 0;
    gid_t groupID = container ? gid_t(container->plan.config.runAsID) : 0;

    int devFD = -1;
    if (openContainerDirectoryTreeAt(rootfd, "dev"_ctv, true, S_IRWXU, devFD, failureReport) == false)
    {
      return false;
    }

    if (assignContainerDescriptorOwnership(devFD, userID, groupID, failureReport) == false || prepareContainerDeviceMountTarget(rootfd, devFD, "null"_ctv, userID, groupID, makedev(1, 3), failureReport) == false || prepareContainerDeviceMountTarget(rootfd, devFD, "zero"_ctv, userID, groupID, makedev(1, 5), failureReport) == false || prepareContainerDeviceMountTarget(rootfd, devFD, "random"_ctv, userID, groupID, makedev(1, 8), failureReport) == false || prepareContainerDeviceMountTarget(rootfd, devFD, "urandom"_ctv, userID, groupID, makedev(1, 9), failureReport) == false)
    {
      close(devFD);
      return false;
    }
    close(devFD);

    int procFD = -1;
    if (openContainerDirectoryTreeAt(rootfd, "proc"_ctv, true, S_IRWXU, procFD, failureReport) == false)
    {
      return false;
    }
    if (assignContainerDescriptorOwnership(procFD, userID, groupID, failureReport) == false)
    {
      close(procFD);
      return false;
    }
    close(procFD);

    int etcFD = -1;
    if (openContainerDirectoryTreeAt(rootfd, "etc"_ctv, true, 0755, etcFD, failureReport) == false)
    {
      return false;
    }
    if (fchmodat(etcFD, "", 0755, AT_EMPTY_PATH) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to set container /etc mode errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(etcFD);
      return false;
    }
    if (assignContainerDescriptorOwnership(etcFD, userID, groupID, failureReport) == false)
    {
      close(etcFD);
      return false;
    }
    close(etcFD);

    int resolvFD = -1;
    if (openContainerFileAtNoSymlinks(rootfd, "etc/resolv.conf"_ctv, true, S_IRUSR | S_IWUSR, resolvFD, failureReport) == false)
    {
      return false;
    }
    bool resolvOwned = assignContainerDescriptorOwnership(resolvFD, userID, groupID, failureReport);
    close(resolvFD);
    if (resolvOwned == false)
    {
      return false;
    }

    if (container != nullptr && container->plan.config.storageMB > 0)
    {
      int storageFD = -1;
      if (openContainerDirectoryTreeAt(rootfd, "storage"_ctv, true, S_IRWXU, storageFD, failureReport) == false)
      {
        return false;
      }
      if (assignContainerDescriptorOwnership(storageFD, userID, groupID, failureReport) == false)
      {
        close(storageFD);
        return false;
      }
      close(storageFD);
    }

    return true;
  }

  static bool bindMountHostDeviceIntoRootFS(const String& sourcePath, const String& containerRoot, String *failureReport = nullptr)
  {
    if (sourcePath.size() == 0 || containerRoot.size() == 0 || sourcePath[0] != '/')
    {
      if (failureReport)
      {
        failureReport->assign("host device mount source path must be absolute"_ctv);
      }
      return false;
    }

    struct stat sourceStat = {};
    if (pathStat(sourcePath, sourceStat) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"host device source {} missing"_ctv>(sourcePath);
      }
      return false;
    }

    if (S_ISCHR(sourceStat.st_mode) == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"host device source {} is not a character device"_ctv>(sourcePath);
      }
      return false;
    }

    String targetPath = {};
    targetPath.assign(containerRoot);
    targetPath.append(sourcePath);

    String sourcePathText = {};
    sourcePathText.assign(sourcePath);
    if (mount(sourcePathText.c_str(), targetPath.c_str(), nullptr, MS_BIND, nullptr) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to bind mount host device {}"_ctv>(sourcePath);
      }
      return false;
    }

    return true;
  }

  static bool bindMountFileIntoRootFS(const String& sourcePath, const String& containerRoot, int containerRootFD, String *failureReport = nullptr)
  {
    if (sourcePath.size() == 0 || containerRoot.size() == 0 || containerRootFD < 0)
    {
      return false;
    }

    if (isAllowlistedCanonicalGPUDevicePath(sourcePath) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"gpu device source {} is not allowlisted"_ctv>(sourcePath);
      }
      return false;
    }

    struct stat sourceStat = {};
    if (pathStat(sourcePath, sourceStat) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"gpu device source {} missing"_ctv>(sourcePath);
      }
      return false;
    }

    if (S_ISCHR(sourceStat.st_mode) == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"gpu device source {} is not a character device"_ctv>(sourcePath);
      }
      return false;
    }

    String relativeTargetPath = {};
    relativeTargetPath.assign(sourcePath.data() + 1, sourcePath.size() - 1);
    if (createContainerFileAtNoSymlinks(containerRootFD, relativeTargetPath, S_IRUSR | S_IWUSR, failureReport) == false)
    {
      return false;
    }

    String targetPath = {};
    targetPath.assign(containerRoot);
    targetPath.append(sourcePath);

    std::string nativeSourcePath(reinterpret_cast<const char *>(sourcePath.data()), sourcePath.size());
    if (mount(nativeSourcePath.c_str(), targetPath.c_str(), nullptr, MS_BIND, nullptr) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to bind mount gpu device {}"_ctv>(sourcePath);
      }
      return false;
    }

    return true;
  }

  static bool parseNvidiaDeviceMinor(const String& informationPath, uint32_t& deviceMinor)
  {
    deviceMinor = 0;
    String information = {};
    String mutableInformationPath = informationPath;
    Filesystem::openReadAtClose(-1, mutableInformationPath, information);
    if (information.size() == 0)
    {
      return false;
    }

    const String prefix = "Device Minor:"_ctv;
    uint64_t lineHead = 0;
    for (uint64_t index = 0; index <= information.size(); ++index)
    {
      if (index < information.size() && information[index] != '\n')
      {
        continue;
      }

      uint64_t lineTail = index;
      if ((lineTail - lineHead) >= prefix.size() && memcmp(information.data() + lineHead, prefix.data(), prefix.size()) == 0)
      {
        String value = {};
        uint64_t cursor = lineHead + prefix.size();
        while (cursor < lineTail && std::isspace(unsigned(information[cursor])))
        {
          cursor += 1;
        }

        if (cursor < lineTail)
        {
          value.assign(information.data() + cursor, lineTail - cursor);
          unsigned long parsed = std::strtoul(value.c_str(), nullptr, 10);
          if (parsed > std::numeric_limits<uint32_t>::max())
          {
            return false;
          }

          deviceMinor = uint32_t(parsed);
          return true;
        }
      }

      lineHead = index + 1;
    }

    return false;
  }

  static bool mountAssignedGPUDevicesInCurrentNamespace(Container *container, const String& containerRoot, int containerRootFD, String *failureReport = nullptr)
  {
    if (container == nullptr || container->plan.assignedGPUDevices.empty())
    {
      return true;
    }

    bytell_hash_set<String> mountedPaths = {};
    auto mountUniquePath = [&](const String& sourcePath, bool required) -> bool {
      String canonicalPath = {};
      if (resolveCanonicalPath(sourcePath, canonicalPath) == false)
      {
        return required == false;
      }

      if (mountedPaths.contains(canonicalPath))
      {
        return true;
      }

      if (bindMountFileIntoRootFS(canonicalPath, containerRoot, containerRootFD, failureReport) == false)
      {
        return false;
      }

      mountedPaths.insert(canonicalPath);
      return true;
    };

    bool needsNvidiaGlobals = false;
    for (const AssignedGPUDevice& gpu : container->plan.assignedGPUDevices)
    {
      Vector<String> candidates = {};
      collectAssignedGPUDevicePathCandidates(gpu, candidates);

      bool mountedAnyPerGPUDevice = false;
      for (const String& candidate : candidates)
      {
        if (mountUniquePath(candidate, false))
        {
          String canonicalPath = {};
          if (resolveCanonicalPath(candidate, canonicalPath))
          {
            mountedAnyPerGPUDevice = true;
          }
        }
      }

      String vendorLower = {};
      vendorLower.reserve(gpu.vendor.size());
      for (uint64_t index = 0; index < gpu.vendor.size(); ++index)
      {
        vendorLower.append(char(std::tolower(unsigned(gpu.vendor[index]))));
      }

      if (vendorLower == "nvidia"_ctv)
      {
        needsNvidiaGlobals = true;

        Vector<String> busVariants = {};
        appendAssignedGPUPciBusVariants(gpu.busAddress, busVariants);
        bool mountedNvidiaMinor = false;
        for (const String& busVariant : busVariants)
        {
          String informationPath = {};
          informationPath.snprintf<"/proc/driver/nvidia/gpus/{}/information"_ctv>(busVariant);
          uint32_t deviceMinor = 0;
          if (parseNvidiaDeviceMinor(informationPath, deviceMinor))
          {
            String nvidiaPath = {};
            nvidiaPath.snprintf<"/dev/nvidia{itoa}"_ctv>(deviceMinor);
            if (mountUniquePath(nvidiaPath, true) == false)
            {
              return false;
            }

            mountedNvidiaMinor = true;
            break;
          }
        }

        if (mountedNvidiaMinor == false)
        {
          if (failureReport)
          {
            failureReport->snprintf<"failed to resolve nvidia gpu device for bus {}"_ctv>(gpu.busAddress);
          }
          return false;
        }
      }

      if (mountedAnyPerGPUDevice == false && vendorLower != "nvidia"_ctv)
      {
        if (failureReport)
        {
          failureReport->snprintf<"failed to resolve gpu device nodes for bus {}"_ctv>(gpu.busAddress);
        }
        return false;
      }
    }

    if (needsNvidiaGlobals)
    {
      if (mountUniquePath("/dev/nvidiactl"_ctv, true) == false)
      {
        return false;
      }

      (void)mountUniquePath("/dev/nvidia-uvm"_ctv, false);
      (void)mountUniquePath("/dev/nvidia-uvm-tools"_ctv, false);
      (void)mountUniquePath("/dev/nvidia-modeset"_ctv, false);
    }

    return true;
  }

public:

#if PRODIGY_DEBUG
  static bool debugIsAllowlistedCanonicalGPUDevicePath(const String& sourcePath)
  {
    return isAllowlistedCanonicalGPUDevicePath(sourcePath);
  }

  static bool debugMountAssignedGPUDevicesInCurrentNamespace(Container *container, const String& containerRoot, String *failureReport = nullptr)
  {
    String mutableContainerRoot = {};
    mutableContainerRoot.assign(containerRoot);
    int containerRootFD = Filesystem::openDirectoryAt(
        -1,
        mutableContainerRoot,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (containerRootFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to open debug container root {} without following symlinks errno={itoa}({})"_ctv>(containerRoot, errno, String(strerror(errno)));
      }
      return false;
    }

    bool mounted = mountAssignedGPUDevicesInCurrentNamespace(container, containerRoot, containerRootFD, failureReport);
    close(containerRootFD);
    return mounted;
  }

  static bool debugOpenVerifiedContainerRootfs(Container *container, String *failureReport = nullptr)
  {
    int rootfd = -1;
    bool opened = openVerifiedContainerRootfs(container, rootfd, failureReport);
    if (rootfd >= 0)
    {
      close(rootfd);
    }
    return opened;
  }

  static bool debugAssignContainerRootfsOwnership(Container *container, uint32_t userID, uint32_t groupID, String *failureReport = nullptr)
  {
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }

    bool assigned = assignContainerRootfsOwnership(rootfd, uid_t(userID), gid_t(groupID), failureReport);
    close(rootfd);
    return assigned;
  }

  static bool debugPrepareContainerRootFSMountTargets(Container *container, String *failureReport = nullptr)
  {
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }

    bool prepared = prepareContainerRootFSMountTargets(container, rootfd, failureReport);
    close(rootfd);
    return prepared;
  }

  static bool debugPrepareBindMountFileTargetInRootFS(Container *container, const String& sourcePath, String *failureReport = nullptr)
  {
    if (sourcePath.size() == 0 || sourcePath[0] != '/')
    {
      if (failureReport)
      {
        failureReport->assign("bind mount target source path must be absolute"_ctv);
      }
      return false;
    }

    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }

    String relativeTargetPath = {};
    relativeTargetPath.assign(sourcePath.data() + 1, sourcePath.size() - 1);
    bool prepared = createContainerFileAtNoSymlinks(rootfd, relativeTargetPath, S_IRUSR | S_IWUSR, failureReport);
    close(rootfd);
    return prepared;
  }
#endif

  static bool isEligibleContainerStorageFilesystemType(const String& filesystemType)
  {
    return filesystemType.equal("ext4"_ctv) || filesystemType.equal("xfs"_ctv) || filesystemType.equal("btrfs"_ctv) || filesystemType.equal("f2fs"_ctv) || filesystemType.equal("zfs"_ctv) || filesystemType.equal("bcachefs"_ctv);
  }

  static void collectConfiguredContainerStorageMountPaths(Vector<String>& configuredMountPaths)
  {
    configuredMountPaths.clear();

    if (thisNeuron == nullptr)
    {
      return;
    }

    // A VDC machine inherits the VM's system disk in its inventory. The
    // provider's explicit list, including an empty list for direct storage,
    // defines which devices this test machine owns for container storage.
    if (prodigyMachineHardwareDevModeEnabled() && getenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS") != nullptr)
    {
      Vector<MachineDiskHardwareProfile> configuredDisks;
      prodigyAppendDevContainerStorageMountPaths(configuredDisks);
      prodigyCollectUniqueContainerStorageMountPaths(configuredDisks, configuredMountPaths);
      return;
    }

    if (const MachineHardwareProfile *hardware = thisNeuron->latestHardwareProfileIfReady(); hardware != nullptr)
    {
      // Dedicated loop-backed storage must come from the machine's
      // inventoried disk mount points. Scanning arbitrary writable mounts in
      // the current namespace can accidentally pick transient harness mounts
      // and break container materialization.
      prodigyCollectUniqueContainerStorageMountPaths(hardware->disks, configuredMountPaths);
    }
  }

  static bool collectEligibleStorageDevicePlans(const String& containerName, uint32_t targetStorageMB, Vector<ProdigyContainerStorageDevicePlan>& devices)
  {
    devices.clear();

    Vector<String> configuredMountPaths;
    collectConfiguredContainerStorageMountPaths(configuredMountPaths);
    if (configuredMountPaths.size() == 0)
    {
      return true;
    }

    dev_t containersDevice = 0;
    bool haveContainersDevice = statDeviceID(ContainerStoreRoot::containers(), containersDevice);

    Vector<String> eligiblePaths;
    eligiblePaths.reserve(configuredMountPaths.size());

    for (const String& mountPath : configuredMountPaths)
    {
      std::string nativePath(reinterpret_cast<const char *>(mountPath.data()), mountPath.size());
      if (access(nativePath.c_str(), W_OK) != 0)
      {
        continue;
      }

      dev_t mountDevice = 0;
      if (statDeviceID(mountPath, mountDevice) == false)
      {
        continue;
      }

      if (haveContainersDevice && mountDevice == containersDevice)
      {
        continue;
      }

      uint64_t availableBytes = 0;
      // Never drop a full member from the plan: a fully reserved existing
      // backend may need no free blocks. Native allocation decides admission.
      if (statFilesystemAvailability(mountPath, availableBytes) == false)
      {
        continue;
      }

      eligiblePaths.push_back(mountPath);
    }

    prodigyBuildContainerStorageDevicePlan(eligiblePaths, containerName, targetStorageMB, devices);
    return true;
  }

  static void fillStorageLoopDevicesFromPlans(const Vector<ProdigyContainerStorageDevicePlan>& plans, Vector<Container::StorageLoopDevice>& loopDevices)
  {
    loopDevices.clear();
    loopDevices.reserve(plans.size());

    for (const ProdigyContainerStorageDevicePlan& plan : plans)
    {
      Container::StorageLoopDevice device = {};
      device.mountPath = plan.mountPath;
      device.backingFilePath = plan.backingFilePath;
      device.sizeMB = plan.sizeMB;
      loopDevices.push_back(std::move(device));
    }
  }

  static bool anyContainerStorageBackingFileExists(const Vector<Container::StorageLoopDevice>& loopDevices)
  {
    for (const Container::StorageLoopDevice& device : loopDevices)
    {
      if (pathExists(device.backingFilePath))
      {
        return true;
      }
    }

    return false;
  }

  static bool allContainerStorageBackingFilesExist(const Vector<Container::StorageLoopDevice>& loopDevices)
  {
    if (loopDevices.size() == 0)
    {
      return false;
    }

    for (const Container::StorageLoopDevice& device : loopDevices)
    {
      if (pathExists(device.backingFilePath) == false)
      {
        return false;
      }
    }

    return true;
  }

  struct MissingScheduledStateUploadOwnerProof {
    bool cgroupMissing = false;
    bool artifactMissing = false;
    bool abandonedCreateArtifact = false;
    bool storageMissing = false;
  };

  // A state-upload bootstrap can describe a scheduled container whose
  // ordinary spin was queued before this Neuron accepted the upload.  Prove
  // that neither a runtime nor a retained filesystem owner exists before
  // resuming that fresh spin. Any uncertainty remains a cold restart.
  static MissingScheduledStateUploadOwnerProof proveMissingScheduledStateUploadOwner(
      const ContainerPlan& plan, int cgroup, int cgroupLookupErrno)
  {
    MissingScheduledStateUploadOwnerProof proof = {};
    proof.cgroupMissing = cgroup < 0 && cgroupLookupErrno == ENOENT;

    String name = {};
    name.assignItoa(plan.uuid);
    String artifactRoot = {};
    (void)ContainerStoreRoot::containersEntry(name, artifactRoot, "state upload owner proof");
    struct stat identity = {};
    proof.artifactMissing = lstat(artifactRoot.c_str(), &identity) != 0 && errno == ENOENT;
    if (proof.artifactMissing == false && S_ISDIR(identity.st_mode))
    {
      String markerFailure = {};
      proof.abandonedCreateArtifact =
          isAbandonedContainerCreateArtifact(artifactRoot, &markerFailure);
    }

    String storageRoot = {};
    prodigyContainerStorageRootPathForName(name, storageRoot);
    bool storageMissing = lstat(storageRoot.c_str(), &identity) != 0 && errno == ENOENT;

    // Check every configured backing location, including one which is not
    // currently eligible for a new allocation.  An inaccessible retained
    // backend is still an owner; fresh creation must not overwrite it.
    Vector<String> configuredMountPaths = {};
    collectConfiguredContainerStorageMountPaths(configuredMountPaths);
    for (const String& mountPath : configuredMountPaths)
    {
      String backingPath = {};
      prodigyContainerStorageBackingFilePathForMount(mountPath, name, backingPath);
      storageMissing &= lstat(backingPath.c_str(), &identity) != 0 && errno == ENOENT;
    }
    proof.storageMissing = storageMissing;

    return proof;
  }

  static bool canFreshLaunchMissingScheduledStateUpload(
      const ContainerPlan& plan, const MissingScheduledStateUploadOwnerProof& proof)
  {
    return plan.state == ContainerState::scheduled && plan.runtimeReady == false &&
           proof.cgroupMissing && proof.storageMissing &&
           (proof.artifactMissing || proof.abandonedCreateArtifact);
  }

  static bool mountLoopBackedStorage(Container *container, bool existingBackend,
                                     std::vector<StorageLoopPins>& pins, String *failureReport)
  {
    if (container == nullptr || container->storageLoopDevices.size() == 0)
    {
      return false;
    }

    if (createDirectoryTree(container->storageRootPath) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to create storage root {}"_ctv>(container->storageRootPath);
      }
      // No file or mount was claimed. Failed-create teardown must not operate
      // on any of the candidate paths.
      container->storageLoopDevices.clear();
      container->storageRootPath.clear();
      return false;
    }

    pins.resize(container->storageLoopDevices.size());
    // Claim all files exclusively before attaching any. On a partial fresh
    // failure ordinary teardown owns only the prefix created by this attempt.
    for (uint32_t index = 0; index < container->storageLoopDevices.size(); ++index)
    {
      const auto& device = container->storageLoopDevices[index];
      const uint64_t bytes = storageBytesForMB(device.sizeMB);
      if (!ensureSizedBackingFile(device.backingFilePath, bytes, failureReport, existingBackend ? bytes : 0,
                                  !existingBackend, &pins[index].backing))
      {
        if (!existingBackend) container->storageLoopDevices.resize(index);
        return false;
      }
    }

    for (size_t index = 0; index < pins.size(); ++index)
    {
      auto& device = container->storageLoopDevices[index];
      auto& pin = pins[index];
      struct stat file = {}, identity = {};
      struct loop_info64 loop = {};
      uint64_t capacity = 0;
      if (fstat(pin.backing, &file))
        return ProdigyStorageOwnership::fail(failureReport, "could not identify reserved storage backing");
      if (!configureStorageLoop(pin.backing, device.loopDevicePath, pin.loop, failureReport, &device.backingFilePath))
        return false;
      // A prior interrupted growth can leave a larger, fully usable image.
      if (!readStorageLoop(pin.loop, identity, loop, capacity) || !(loop.lo_flags & LO_FLAGS_AUTOCLEAR) ||
          loop.lo_device != file.st_dev || loop.lo_inode != file.st_ino ||
          capacity != uint64_t(file.st_size) || capacity < storageBytesForMB(device.sizeMB))
        return ProdigyStorageOwnership::fail(failureReport, "incorrect storage loop identity or capacity");
      device.loopDevice = identity.st_rdev;
      device.backingDevice = file.st_dev;
      device.backingInode = file.st_ino;
    }

    if (existingBackend == false)
    {
      std::vector<char *> argv;
      argv.push_back((char *)"mkfs.btrfs");
      argv.push_back((char *)"-f");
      argv.push_back((char *)"-K"); // discard would punch holes in the loop reservation
      argv.push_back((char *)"-d");
      argv.push_back((char *)((container->storageLoopDevices.size() > 1) ? "raid0" : "single"));
      argv.push_back((char *)"-m");
      argv.push_back((char *)"single");
      for (Container::StorageLoopDevice& device : container->storageLoopDevices)
      {
        argv.push_back((char *)device.loopDevicePath.c_str());
      }
      argv.push_back(nullptr);

      if (runExternalCommand("mkfs_btrfs_storage", "mkfs.btrfs", argv, nullptr, failureReport) == false)
      {
        return false;
      }
    }

    // A multi-device volume mounts only after the kernel knows each member.
    // Register exactly these loop devices and fail on any refusal.
    {
      ProdigyBundleArtifactFD control;
      control = open("/dev/btrfs-control", O_RDWR | O_CLOEXEC);
      for (Container::StorageLoopDevice& device : container->storageLoopDevices)
      {
        struct btrfs_ioctl_vol_args scan = {};
        if (control < 0 || device.loopDevicePath.size() >= sizeof(scan.name) ||
            (memcpy(scan.name, device.loopDevicePath.data(), device.loopDevicePath.size()),
             ioctl(control, BTRFS_IOC_SCAN_DEV, &scan) != 0))
        {
          if (failureReport)
            failureReport->snprintf<"failed to register storage device {}: {}"_ctv>(device.loopDevicePath, String(strerror(errno)));
          return false;
        }
      }
    }

    if (mount(container->storageLoopDevices[0].loopDevicePath.c_str(), container->storageRootPath.c_str(), "btrfs", MS_NOSUID | MS_NODEV, "nodiscard") != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to mount storage root {}: {}"_ctv>(container->storageRootPath, String(strerror(errno)));
      }
      return false;
    }

    const int mounted = open(container->storageRootPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const bool simple = mounted >= 0 && (existingBackend
        ? ProdigyBtrfs::readQuotaMode(mounted) == ProdigyBtrfs::QuotaMode::simple
        : ProdigyBtrfs::ensureSimpleQuotaMode(mounted));
    if (mounted >= 0) close(mounted);
    if (!simple)
    {
      if (failureReport) failureReport->assign("storage requires active Btrfs simple quotas"_ctv);
      return false;
    }

    if (existingBackend == false)
    {
      std::vector<char *> argv;
      argv.push_back((char *)"btrfs");
      argv.push_back((char *)"subvolume");
      argv.push_back((char *)"create");
      argv.push_back((char *)container->storagePayloadPath.c_str());
      argv.push_back(nullptr);
      if (runExternalCommand("btrfs_storage_subvolume_create", "btrfs", argv, nullptr, failureReport) == false)
      {
        return false;
      }
    }

    return true;
  }

  // The legacy direct layout remains recognizable for ownership recovery
  // tests. Managed service never admits it as a storage grant.
  static bool devTestClusterSelectsDirectStorage()
  {
    if (prodigyMachineHardwareDevModeEnabled() == false) return false;
    const char *mounts = getenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
    return mounts != nullptr && mounts[0] == '\0';
  }

  static bool refuseUnquotedContainerStorage(String *failureReport)
  {
    if (failureReport)
    {
      failureReport->assign("storageMB requires an eligible quota-backed storage device; refusing unquoted container storage"_ctv);
    }
    return false;
  }

  static bool assignContainerStorageOwnership(String& path, uint32_t executionHostID, String *failureReport = nullptr)
  {
    if (chown(path.c_str(), uid_t(executionHostID), gid_t(executionHostID)) == 0) return true;
    const int chownErrno = errno;
    if (failureReport)
    {
      failureReport->snprintf<"failed to assign container storage ownership {} errno={itoa}({})"_ctv>(
          path, uint64_t(chownErrno), String(strerror(chownErrno)));
    }
    return false;
  }

  // /containers is either a mount or a directory on the machine's own Btrfs
  // filesystem. The installer chooses simple quota mode for that filesystem
  // (prodigy --container-storage prepare); Neuron only observes it and never
  // enables or converts a filesystem-wide quota mode itself.
  inline static uint128_t containerQuotaFilesystem = 0;

  static bool openContainerQuotaRoot(ProdigyBundleArtifactFD& root, uint128_t& filesystem)
  {
    root = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat owner = {};
    struct statfs fs = {};
    filesystem = 0;
    return root >= 0 && fstat(root, &owner) == 0 && owner.st_uid == geteuid() &&
           !(owner.st_mode & (S_IWGRP | S_IWOTH)) && fstatfs(root, &fs) == 0 && fs.f_type == BTRFS_SUPER_MAGIC &&
           ProdigyStorageOwnership::filesystemID(root, filesystem) &&
           ProdigyBtrfs::readQuotaMode(root) == ProdigyBtrfs::QuotaMode::simple;
  }

  static bool bootContainerStorage()
  {
    ProdigyBundleArtifactFD root;
    uint128_t filesystem = 0;
    containerQuotaFilesystem = openContainerQuotaRoot(root, filesystem) ? filesystem : 0;
    return containerQuotaFilesystem != 0;
  }

  // The installer's step, run once per install with no configurable path.
  // Simple quotas are enabled only on a filesystem that has no quota mode
  // yet; a traditional or unknown mode is refused, never converted.
  static bool prepareContainerStorageRoot(String& failure)
  {
    auto fail = [&](const char *reason) { failure.assign(reason); return false; };
    ProdigyBundleArtifactFD root;
    root = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat owner = {};
    struct statfs fs = {};
    if (geteuid() || root < 0 || fstat(root, &owner) || owner.st_uid || (owner.st_mode & (S_IWGRP | S_IWOTH)))
      return fail("/containers must be a root-owned directory");
    if (fstatfs(root, &fs) || fs.f_type != BTRFS_SUPER_MAGIC) return fail("/containers must be on Btrfs");
    const ProdigyBtrfs::QuotaMode mode = ProdigyBtrfs::readQuotaMode(root);
    if (mode == ProdigyBtrfs::QuotaMode::traditional)
      return fail("/containers uses traditional qgroups; refusing to convert them to simple quotas");
    if (!ProdigyBtrfs::ensureSimpleQuotaMode(root)) return fail("/containers simple quota mode is unavailable");
    for (const char *child : {"store", "storage"})
      if (mkdirat(root, child, 0711) && errno != EEXIST) return fail("could not create the container store");
    return true;
  }

  // Inventory sample, off the control and request paths: the reported
  // /containers capacity is quota-backed only while this filesystem still
  // runs simple quotas and is the one Neuron observed at boot.
  static bool containerQuotaRootSample(uint64_t rawMB, uint64_t deviceID)
  {
    ProdigyBundleArtifactFD root;
    uint128_t filesystem = 0;
    struct stat owner = {};
    return rawMB && containerQuotaFilesystem && openContainerQuotaRoot(root, filesystem) &&
           filesystem == containerQuotaFilesystem && !fstat(root, &owner) && owner.st_dev == deviceID;
  }

  // An image root is a writable subvolume directly under /containers with
  // its exact filesystemMB simple quota.
  static bool enforceArtifactQuota(String& artifact, uint32_t filesystemMB, bool apply, String *failureReport)
  {
    const int fd = open(artifact.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int root = fd < 0 ? -1 : openat(fd, "rootfs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    uint128_t filesystem = 0;
    struct stat owner = {}, child = {};
    const bool ready = root >= 0 && containerQuotaFilesystem && filesystemMB &&
        ProdigyStorageOwnership::filesystemID(fd, filesystem) && filesystem == containerQuotaFilesystem &&
        fstat(fd, &owner) == 0 && fstat(root, &child) == 0 && owner.st_dev == child.st_dev &&
        ProdigyBtrfs::enforceSimpleLimit(fd, storageBytesForMB(filesystemMB), apply);
    if (root >= 0) close(root);
    if (fd >= 0) close(fd);
    if (!ready && failureReport)
      failureReport->assign("rootfs requires a writable Btrfs subvolume with its exact filesystemMB simple quota"_ctv);
    return ready;
  }

  static bool enforcePayloadQuota(String& root, String& payload, uint32_t targetStorageMB, bool apply, String *failureReport)
  {
    const int parent = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int fd = open(payload.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    uint128_t parentFS = 0, payloadFS = 0;
    struct stat expected = {}, actual = {};
    const bool ready = parent >= 0 && fd >= 0 &&
        ProdigyStorageOwnership::filesystemID(parent, parentFS) &&
        ProdigyStorageOwnership::filesystemID(fd, payloadFS) && parentFS == payloadFS &&
        fstatat(parent, "data", &expected, AT_SYMLINK_NOFOLLOW) == 0 &&
        fstat(fd, &actual) == 0 && expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino &&
        ProdigyBtrfs::enforceSimpleLimit(fd, storageBytesForMB(targetStorageMB), apply);
    if (fd >= 0) close(fd);
    if (parent >= 0) close(parent);
    if (!ready && failureReport)
      failureReport->assign("failed to enforce container storage quota: expected /data subvolume and exact simple quota"_ctv);
    return ready;
  }

  static bool applyLoopBackedStorageQuota(Container *container, uint32_t targetStorageMB, String *failureReport = nullptr)
  {
    if (!container || !container->storageUsesLoopFilesystem || !targetStorageMB)
      return refuseUnquotedContainerStorage(failureReport);
    return enforcePayloadQuota(container->storageRootPath, container->storagePayloadPath,
                               targetStorageMB, true, failureReport);
  }

  static bool prepareContainerArtifactParentAt(int containersFD, String *failureReport = nullptr)
  {
    // The child enters its user namespace before opening and mounting its
    // artifact root. The mapped UID needs traversal through the shared
    // /containers parent, but must not be able to list other container homes.
    // The production Neuron runs as root, so this also rejects a non-root
    // owner there; tests deliberately use their effective owner.
    struct stat metadata = {};
    const bool ready = fstat(containersFD, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
                       metadata.st_uid == geteuid() && fchmod(containersFD, 0711) == 0;
    if (ready == false && failureReport)
    {
      failureReport->assign("container artifact parent is not owned or cannot be made traversable"_ctv);
    }
    else if (ready && failureReport)
    {
      failureReport->clear();
    }
    return ready;
  }

  static bool prepareContainerArtifactParent(String *failureReport = nullptr)
  {
    if (geteuid() != 0)
    {
      if (failureReport)
      {
        failureReport->assign("container artifact parent repair requires root owner"_ctv);
      }
      return false;
    }
    int containersFD = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (containersFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open container artifact parent without symlinks"_ctv);
      }
      return false;
    }
    const bool ready = prepareContainerArtifactParentAt(containersFD, failureReport);
    close(containersFD);
    return ready;
  }

  static bool prepareContainerStorageParentAt(int containersFD, String *failureReport = nullptr)
  {
    // The child enters its user namespace before mounting /storage. Its mapped
    // UID needs traversal through this shared parent, but must not list another
    // container's storage. Each container directory remains private and owned
    // by its own execution UID.
    if (prepareContainerArtifactParentAt(containersFD, failureReport) == false)
    {
      return false;
    }
    if (mkdirat(containersFD, "storage", 0711) != 0 && errno != EEXIST)
    {
      if (failureReport)
      {
        failureReport->assign("failed to create container storage parent"_ctv);
      }
      return false;
    }
    int storageFD = openat(containersFD, "storage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (storageFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open container storage parent without symlinks"_ctv);
      }
      return false;
    }
    struct stat metadata = {};
    bool ready = fstat(storageFD, &metadata) == 0 && metadata.st_uid == geteuid() &&
                 fchmod(storageFD, 0711) == 0;
    close(storageFD);
    if (ready == false && failureReport)
    {
      failureReport->assign("container storage parent is not owned or cannot be made traversable"_ctv);
    }
    else if (ready && failureReport)
    {
      failureReport->clear();
    }
    return ready;
  }

  static void directStorageProvenancePath(const Container *container, String& path)
  {
    path.snprintf<"{}/{itoa}"_ctv>(ContainerStoreRoot::containersPath(".storage-provenance"), container->plan.uuid);
  }

  static bool directStorageProvenancePayload(const Container *container, String& payload, bool legacy = false)
  {
    if (container == nullptr || container->plan.uuid == 0 || container->plan.config.deploymentID() == 0 ||
        container->plan.config.storageMB == 0) return false;
    if (legacy)
    {
      payload.snprintf<"v1 {itoa} {itoa} {itoa}\n"_ctv>(container->plan.uuid,
          container->plan.config.deploymentID(), uint64_t(container->plan.config.storageMB));
      return true;
    }

    String name, root;
    name.assignItoa(container->plan.uuid);
    if (container->name != name) return false;
    prodigyContainerStorageRootPathForName(name, root);
    const int rootFD = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFD < 0) return false;
    struct stat identity = {};
    struct statfs filesystemType = {};
    uint128_t filesystem = 0;
    uint64_t subvolume = 0;
    bool ready = fstat(rootFD, &identity) == 0 && fstatfs(rootFD, &filesystemType) == 0;
    if (ready && filesystemType.f_type == BTRFS_SUPER_MAGIC)
    {
      ready = ProdigyStorageOwnership::filesystemID(rootFD, filesystem) &&
          (subvolume = ProdigyStorageOwnership::subvolumeID(rootFD)) != 0;
    }
    else if (ready)
    {
      // Development roots may use a different filesystem.
      std::memcpy(&filesystem, &filesystemType.f_fsid, sizeof(filesystemType.f_fsid));
    }
    close(rootFD);
    if (!ready) return false;
    // Device numbers can change across boots. The filesystem, subvolume,
    // and inode identify the directory Neuron originally exposed.
    payload.snprintf<"v2 {itoa} {itoh} {itoa} {itoa}\n"_ctv>(
        container->plan.uuid, filesystem, subvolume, uint64_t(identity.st_ino));
    return true;
  }

  static bool directStorageRecordMatches(int fd, uid_t owner, const String& expected)
  {
    struct stat metadata = {};
    if (fd < 0 || fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != owner || metadata.st_nlink != 1 || (metadata.st_mode & 077) != 0 ||
        metadata.st_size != off_t(expected.size())) return false;
    char buffer[128];
    size_t offset = 0;
    while (offset < expected.size()) {
      const size_t length = std::min(sizeof(buffer), size_t(expected.size()) - offset);
      const ssize_t n = read(fd, buffer, length);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0 || std::memcmp(buffer, expected.data() + offset, size_t(n)) != 0) return false;
      offset += size_t(n);
    }
    return true;
  }

  static bool hasDirectStorageProvenance(const Container *container, bool legacy = false)
  {
    String path = {}, expected = {}, expectedName = {}, expectedRoot = {};
    if (!directStorageProvenancePayload(container, expected, legacy)) return false;
    expectedName.assignItoa(container->plan.uuid);
    if (container->name != expectedName) return false;
    prodigyContainerStorageRootPathForName(expectedName, expectedRoot);
    struct stat rootMetadata = {}, containersMetadata = {}, parentMetadata = {};
    String parentPath = ContainerStoreRoot::containersPath(".storage-provenance");
    const char *parent = parentPath.c_str();
    directStorageProvenancePath(container, path);
    if (lstat(ContainerStoreRoot::containersPath().c_str(), &containersMetadata) != 0 || !S_ISDIR(containersMetadata.st_mode) ||
        lstat(expectedRoot.c_str(), &rootMetadata) != 0 || !S_ISDIR(rootMetadata.st_mode) ||
        lstat(parent, &parentMetadata) != 0 || !S_ISDIR(parentMetadata.st_mode) ||
        parentMetadata.st_uid != containersMetadata.st_uid || (parentMetadata.st_mode & 077) != 0) return false;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    const bool valid = directStorageRecordMatches(fd, containersMetadata.st_uid, expected);
    if (fd >= 0) close(fd);
    return valid;
  }

  static bool writeDirectStorageProvenance(const Container *container, String *failureReport = nullptr,
                                           bool replace = false)
  {
    String payload = {}, name = {};
    if (!directStorageProvenancePayload(container, payload))
    {
      if (failureReport) failureReport->assign("direct storage provenance payload is invalid"_ctv);
      return false;
    }
    name.assignItoa(container->plan.uuid);
    auto failErrno = [&](const char *stage, int error) {
      if (failureReport) failureReport->snprintf<"direct storage provenance {} errno={itoa}({})"_ctv>(
          String(stage), uint64_t(error), String(strerror(error)));
      return false;
    };
    int containersFD = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (containersFD < 0) return failErrno("open container root failed", errno);
    struct stat containersMetadata = {};
    if (fstat(containersFD, &containersMetadata) != 0 || !S_ISDIR(containersMetadata.st_mode))
    { const int error = errno; close(containersFD); return failErrno("stat container root failed", error); }
    if (mkdirat(containersFD, ".storage-provenance", 0700) == 0)
    {
      if (fsync(containersFD) != 0)
      { const int error = errno; close(containersFD); return failErrno("sync new parent failed", error); }
    }
    else if (errno != EEXIST)
    {
      const int error = errno; close(containersFD); return failErrno("create parent failed", error);
    }
    int parentFD = openat(containersFD, ".storage-provenance", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(containersFD);
    if (parentFD < 0) return failErrno("open parent failed", errno);
    struct stat parent = {};
    if (fstat(parentFD, &parent) != 0)
    { const int error = errno; close(parentFD); return failErrno("stat parent failed", error); }
    if (!S_ISDIR(parent.st_mode) || parent.st_uid != containersMetadata.st_uid || (parent.st_mode & 022) != 0)
    {
      if (failureReport) failureReport->snprintf<"direct storage provenance parent owner differs from container root owner={itoa} parent={itoa}"_ctv>(
          uint64_t(containersMetadata.st_uid), uint64_t(parent.st_uid));
      close(parentFD); return false;
    }
    if (fchmod(parentFD, 0700) != 0)
    { const int error = errno; close(parentFD); return failErrno("chmod parent failed", error); }
    String temporary = {};
    temporary.snprintf<".storage-provenance.{itoh}.tmp"_ctv>(Random::generateNumberWithNBits<128, uint128_t>());
    int fd = openat(parentFD, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { const int error = errno; close(parentFD); return failErrno("create temporary record failed", error); }
    int writeError = 0;
    bool ready = fchown(fd, containersMetadata.st_uid, containersMetadata.st_gid) == 0;
    if (!ready) writeError = errno;
    if (ready && fchmod(fd, 0600) != 0) { ready = false; writeError = errno; }
    if (ready && write(fd, payload.data(), payload.size()) != ssize_t(payload.size()))
    { ready = false; writeError = errno ? errno : EIO; }
    if (ready && fsync(fd) != 0) { ready = false; writeError = errno; }
    if (close(fd) != 0 && ready) { ready = false; }
    if (!ready)
    {
      const int error = writeError ? writeError : errno;
      (void)unlinkat(parentFD, temporary.c_str(), 0); close(parentFD);
      return failErrno("write temporary record failed", error);
    }
    if (renameat2(parentFD, temporary.c_str(), parentFD, name.c_str(), replace ? 0 : RENAME_NOREPLACE) != 0)
    {
      const int error = errno;
      (void)unlinkat(parentFD, temporary.c_str(), 0);
      if (error == EEXIST)
      {
        const int existing = openat(parentFD, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        const bool identical = directStorageRecordMatches(existing, containersMetadata.st_uid, payload);
        if (existing >= 0) close(existing);
        if (identical && fsync(parentFD) == 0) { close(parentFD); return true; }
      }
      close(parentFD); return failErrno("publish record failed", error);
    }
    if (fsync(parentFD) != 0) { const int error = errno; close(parentFD); return failErrno("sync parent failed", error); }
    close(parentFD);
    return true;
  }

  static void removeDirectStorageProvenance(const Container *container)
  {
    String path = {};
    if (container != nullptr) { directStorageProvenancePath(container, path); (void)unlink(path.c_str()); }
  }

  static bool directStorageProvenanceExists(const Container *container)
  {
    if (container == nullptr) return false;
    String path = {};
    directStorageProvenancePath(container, path);
    struct stat metadata = {};
    return lstat(path.c_str(), &metadata) == 0 || errno != ENOENT;
  }

  static bool hasRetainedDirectStorageLayout(const String& root)
  {
    int fd = Filesystem::openDirectoryAt(
        -1, root, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    if (fd < 0) return false;
    Vector<String> entries = {};
    const bool listed = ProdigyReceive::listDirectoryEntriesAt(fd, entries);
    close(fd);
    if (!listed || entries.empty()) return false;
    for (const String& entry : entries)
      if (entry.equal("data"_ctv)) return false;
    return true;
  }

  static bool observedProcessUsesDirectStorage(const Container& container, const struct stat& rootIdentity)
  {
    if (container.pid <= 0) return false;
    struct stat parent = {}, livePayload = {};
    if (stat(ContainerStoreRoot::containersPath("storage").c_str(), &parent) != 0 || parent.st_dev != rootIdentity.st_dev) return false;
    String livePath;
    livePath.snprintf<"/proc/{itoa}/root/storage"_ctv>(uint64_t(container.pid));
    return stat(livePath.c_str(), &livePayload) == 0 && S_ISDIR(livePayload.st_mode) &&
        livePayload.st_dev == rootIdentity.st_dev && livePayload.st_ino == rootIdentity.st_ino;
  }

  static bool storageMountWithoutDiscard(String& root)
  {
    // Retained mounts may predate nodiscard. A single asynchronous discard
    // could invalidate an otherwise successful extent check.
    FILE *mounts = setmntent("/proc/thread-self/mounts", "r");
    if (!mounts) return false;
    struct mntent entry = {};
    char buffer[8192];
    unsigned matches = 0;
    bool safe = true;
    while (getmntent_r(mounts, &entry, buffer, sizeof(buffer)))
    {
      if (strcmp(entry.mnt_dir, root.c_str()) != 0) continue;
      ++matches;
      safe = !strcmp(entry.mnt_type, "btrfs") && !hasmntopt(&entry, "ro") && !hasmntopt(&entry, "discard") &&
             !strstr(entry.mnt_opts, "discard=");
    }
    endmntent(mounts);
    return matches == 1 && safe;
  }

  static bool readStorageLoop(int fd, struct stat& identity, struct loop_info64& loop, uint64_t& capacity)
  {
    return fd >= 0 && fstat(fd, &identity) == 0 && S_ISBLK(identity.st_mode) &&
           ioctl(fd, LOOP_GET_STATUS64, &loop) == 0 && loop.lo_offset == 0 && loop.lo_sizelimit == 0 &&
           !(loop.lo_flags & LO_FLAGS_READ_ONLY) && ioctl(fd, BLKGETSIZE64, &capacity) == 0;
  }

  static bool readStorageLoop(const char *path, struct stat& identity, struct loop_info64& loop, uint64_t& capacity)
  {
    ProdigyBundleArtifactFD fd;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    return readStorageLoop(fd, identity, loop, capacity);
  }

  // Also used when adopting a live process. Rebuild loop paths only from the
  // mounted Btrfs members and their actual backing inodes, never path guesses.
  static bool verifyMountedStorage(String& root, Vector<Container::StorageLoopDevice>& devices,
                                   String *failureReport, const Vector<uint64_t> *grownSizes = nullptr,
                                   bool retiring = false)
  {
    auto fail = [&](const char *reason) {
      if (failureReport) failureReport->assign(reason);
      return false;
    };
    if (!storageMountWithoutDiscard(root)) return fail("container storage requires a single Btrfs mount without discard");

    ProdigyBundleArtifactFD rootFD;
    rootFD = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFD < 0) return fail("could not open mounted container storage");
    std::vector<struct btrfs_ioctl_dev_info_args> members(devices.size());
    const char *error = prodigyContainerBtrfsMembersAt(rootFD, members);
    if (error) return fail(error);
    struct LegacyLoop {
      ProdigyBundleArtifactFD fd;
      struct loop_info64 status;
      uint64_t capacity;
    };
    std::vector<LegacyLoop> legacy;
    std::vector<bool> matched(devices.size());
    for (const auto& member : members)
    {
      const char *path = reinterpret_cast<const char *>(member.path);
      struct loop_info64 loop = {};
      struct stat identity = {};
      uint64_t capacity = 0;
      ProdigyBundleArtifactFD loopFD;
      loopFD = open(path, (retiring ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW);
      if (!readStorageLoop(loopFD, identity, loop, capacity) || capacity < member.total_bytes)
        return fail("could not identify the complete mounted storage loop");

      size_t index = 0;
      for (; index < devices.size(); ++index)
      {
        struct stat backing = {};
        if (!matched[index] && lstat(devices[index].backingFilePath.c_str(), &backing) == 0 &&
            backing.st_dev == loop.lo_device && backing.st_ino == loop.lo_inode)
          break;
      }
      if (index == devices.size()) return fail("mounted storage loop has no matching backing file");
      auto& device = devices[index];
      const uint64_t bytes = storageBytesForMB(grownSizes ? (*grownSizes)[index] : device.sizeMB);
      struct stat known = {};
      if (member.total_bytes < bytes || (!device.loopDevicePath.empty() &&
          (stat(device.loopDevicePath.c_str(), &known) != 0 || known.st_rdev != identity.st_rdev)))
        return fail("mounted storage loop identity or capacity differs from the grant");
      const int fd = open(device.backingFilePath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
      if (fd < 0) return fail("could not inspect mounted storage backing");
      struct stat backing = {};
      const bool bound = fstat(fd, &backing) == 0 && backing.st_dev == loop.lo_device && backing.st_ino == loop.lo_inode;
      const bool verified = bound && verifyStorageBacking(fd, bytes, failureReport);
      close(fd);
      if (!bound) return fail("mounted storage backing changed during inspection");
      if (!verified) return false;
      // Only live adoption discovers an unknown device path. Record its
      // identity without changing the existing mapping during hydration.
      if (device.loopDevicePath.empty() && !retiring)
      {
        device.loopDevicePath.assign(path);
        device.loopDevice = identity.st_rdev;
        device.backingDevice = backing.st_dev;
        device.backingInode = backing.st_ino;
        device.legacyLoop = !(loop.lo_flags & LO_FLAGS_AUTOCLEAR);
      }
      if (device.loopDevice != identity.st_rdev || device.backingDevice != backing.st_dev ||
          device.backingInode != backing.st_ino)
        return fail("mounted storage device or backing identity changed");
      if (!(loop.lo_flags & LO_FLAGS_AUTOCLEAR))
      {
        if (!device.legacyLoop) return fail("storage loop lost automatic release");
        if (retiring) legacy.push_back({std::move(loopFD), loop, capacity});
      }
      matched[index] = true;
    }

    // Upgrade only a fully verified legacy set at intentional teardown.
    // Pin the exact descriptors until every member has been checked.
    for (auto& member : legacy)
    {
      member.status.lo_flags |= LO_FLAGS_AUTOCLEAR;
      struct loop_info64 after = {};
      struct stat identity = {};
      uint64_t capacity = 0;
      if (ioctl(member.fd, LOOP_SET_STATUS64, &member.status) ||
          !readStorageLoop(member.fd, identity, after, capacity) || !(after.lo_flags & LO_FLAGS_AUTOCLEAR) ||
          after.lo_device != member.status.lo_device || after.lo_inode != member.status.lo_inode ||
          capacity != member.capacity)
        return fail("failed to arm automatic release for adopted storage");
    }
    return true;
  }

  // A process-present state upload re-adopts the existing container rather
  // than creating its storage again.  Record only an already canonical,
  // complete backend so a later crash-backoff handoff has the same ownership
  // evidence as a locally created Container. It may only backfill root-owned
  // provenance; it never changes the payload, mount, quota, or root name.
  // Adoption proves a running member's storage on the artifact worker. The
  // container holds its storage turn from the start, with its backend empty,
  // so every later storage step queues behind this one and a handoff before
  // it finishes refuses unproven storage, exactly as after a failed proof.
  static void hydrateObservedContainerStorageBackendAsync(Container *container)
  {
    if (container == nullptr || container->plan.config.storageMB == 0) co_return;
    StorageTurn turn(container);
    if (!tryAcquireStorageTurn(turn) && !co_await acquireStorageTurn(turn)) co_return;
    // The worker proves a private copy carrying only the name and plan it
    // reads; the result is published to the container on Ring.
    auto copy = std::make_shared<Container>();
    copy->name = container->name;
    copy->plan = container->plan;
    const uint128_t uuid = container->plan.uuid;
    String failure;
    const bool hydrated = co_await runStorageStepOnWorker(
        [copy](String *stepFailure) { return hydrateObservedContainerStorageBackend(copy.get(), stepFailure); }, &failure);
    if (!turn.alive()) co_return;
    if (!hydrated)
    {
      // Keep the observed process under its normal lifecycle owner. The
      // backend fields remain empty, so a later crash-backoff replacement
      // safely refuses an unproven storage handoff.
      std::fprintf(stderr, "restoreContainer retained storage backend unavailable uuid=%llu reason=%s\n",
                   (unsigned long long)uuid, failure.c_str());
      co_return;
    }
    container->storageRootPath = std::move(copy->storageRootPath);
    container->storagePayloadPath = std::move(copy->storagePayloadPath);
    container->storageUsesLoopFilesystem = copy->storageUsesLoopFilesystem;
    container->storageLoopDevices = std::move(copy->storageLoopDevices);
  }

  static bool hydrateObservedContainerStorageBackend(Container *container, String *failureReport = nullptr)
  {
    auto fail = [&](const char *message) {
      if (failureReport) failureReport->assign(message);
      return false;
    };
    if (container == nullptr) return fail("observed container storage owner is unavailable");
    if (container->plan.config.storageMB == 0) return true;

    String expectedName = {};
    expectedName.assignItoa(container->plan.uuid);
    if (container->name.size() == 0 || container->name.equals(expectedName) == false)
      return fail("observed container storage name is not canonical");

    String root = {};
    prodigyContainerStorageRootPathForName(container->name, root);
    Vector<ProdigyContainerStorageDevicePlan> devicePlans = {};
    if (collectEligibleStorageDevicePlans(container->name, container->plan.config.storageMB, devicePlans) == false)
      return fail("observed container storage devices cannot be resolved");

    struct stat rootIdentity = {};
    const auto rootPath = prodigyFilesystemPathFromString(root);
    if (lstat(rootPath.c_str(), &rootIdentity) != 0 || S_ISDIR(rootIdentity.st_mode) == false)
      return fail("observed container storage root is unavailable");

    const bool marked = hasDirectStorageProvenance(container);
    const bool recorded = marked || directStorageProvenanceExists(container);
    const bool legacy = recorded && !marked && hasDirectStorageProvenance(container, true);
    if (recorded && !marked && !legacy) return fail("observed direct storage provenance does not match");
    const bool liveDirect = !marked && observedProcessUsesDirectStorage(*container, rootIdentity);
    if (marked || liveDirect || (devicePlans.empty() && hasRetainedDirectStorageLayout(root)))
    {
      if (!marked && !writeDirectStorageProvenance(container, failureReport, legacy)) return false;
      container->storageRootPath = root;
      container->storagePayloadPath = root;
      container->storageUsesLoopFilesystem = false;
      container->storageLoopDevices.clear();
      return true;
    }
    if (devicePlans.empty() || legacy) return fail("observed container storage backend is ambiguous");

    Vector<Container::StorageLoopDevice> loopDevices = {};
    fillStorageLoopDevicesFromPlans(devicePlans, loopDevices);
    String payload = {};
    prodigyContainerStoragePayloadPathForName(container->name, payload);
    struct stat payloadIdentity = {};
    const auto payloadPath = prodigyFilesystemPathFromString(payload);
    if (lstat(payloadPath.c_str(), &payloadIdentity) != 0 || S_ISDIR(payloadIdentity.st_mode) == false)
      return fail("observed container loop storage payload is unavailable");
    Vector<String> configuredMountPaths = {};
    collectConfiguredContainerStorageMountPaths(configuredMountPaths);
    for (const Container::StorageLoopDevice& device : loopDevices)
    {
      bool configured = false;
      for (const String& mountPath : configuredMountPaths)
      {
        String backing = {};
        prodigyContainerStorageBackingFilePathForMount(mountPath, container->name, backing);
        configured |= device.backingFilePath.equals(backing);
      }
      struct stat backingIdentity = {};
      const auto backingPath = prodigyFilesystemPathFromString(device.backingFilePath);
      if (device.backingFilePath.empty() || device.sizeMB == 0 || configured == false ||
          lstat(backingPath.c_str(), &backingIdentity) != 0 || S_ISREG(backingIdentity.st_mode) == false)
        return fail("observed container loop storage backing is unavailable");
    }
    // A legacy process remains under normal lifecycle supervision on failure.
    // Leave it unenforceable for upgrade admission instead of claiming backing.
    if (!verifyMountedStorage(root, loopDevices, failureReport) ||
        !enforcePayloadQuota(root, payload, container->plan.config.storageMB, false, failureReport))
      return false;
    container->storageRootPath = std::move(root);
    container->storagePayloadPath = std::move(payload);
    container->storageUsesLoopFilesystem = true;
    container->storageLoopDevices = std::move(loopDevices);
    return true;
  }

  static bool storageTargetIsQuiescent(const Container *container, String *failureReport = nullptr)
  {
    const bool observedExit = container && !container->waitidPending &&
        container->infop.si_pid == container->pid &&
        (container->infop.si_code == CLD_EXITED || container->infop.si_code == CLD_KILLED ||
         container->infop.si_code == CLD_DUMPED);
    if (!container || (container->pid > 0 && !observedExit))
    {
      if (failureReport) failureReport->assign("storage ownership target has a live or unobserved process"_ctv);
      return false;
    }
    return observedCrashBackoffPredecessorCgroupIsEmpty(container, failureReport);
  }

  static bool prepareLoopStorageOwnership(Container *container, String *failureReport = nullptr)
  {
    if (!container || !container->storageUsesLoopFilesystem || !container->plan.isStateful ||
        container->plan.config.runAsID != 0) return true;
    String expectedName, expectedRoot, expectedPayload;
    expectedName.assignItoa(container->plan.uuid);
    prodigyContainerStorageRootPathForName(expectedName, expectedRoot);
    prodigyContainerStoragePayloadPathForName(expectedName, expectedPayload);
    uint32_t userID = 0, executionID = 0;
    if (container->name != expectedName || container->storageRootPath != expectedRoot ||
        container->storagePayloadPath != expectedPayload || container->storageLoopDevices.empty() ||
        !allContainerStorageBackingFilesExist(container->storageLoopDevices) ||
        !prodigyDeriveContainerHostIDs(container->plan, userID, executionID) ||
        executionID != container->executionHostID || !storageTargetIsQuiescent(container, failureReport))
    {
      if (failureReport && failureReport->empty()) failureReport->assign("storage ownership target backend is not canonical"_ctv);
      return false;
    }
    int storage = open(container->storageRootPath.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const bool imported = storage >= 0 && ProdigyStorageOwnership::transfer(
        storage, container->storageRootPath, container->plan.uuid,
        container->plan.config.deploymentID(), container->executionHostID,
        container->plan.config.containerBlobSHA256, container->plan.config.containerBlobBytes,
        [](const String& source, const String& target, String *error) {
          return snapshotContainerArtifactSubvolume(source, target, error);
        }, failureReport);
    if (storage >= 0) close(storage);
    return imported;
  }

  // A replacement suspends across shutdown and artifact preparation. Pin the
  // actual inodes through both waits, including the rename to the new UUID.
  struct RetainedStorage {
    std::vector<int> files;
    RetainedStorage() = default;
    RetainedStorage(const RetainedStorage&) = delete;
    RetainedStorage& operator=(const RetainedStorage&) = delete;
    ~RetainedStorage() { for (int fd : files) close(fd); }
  };

  static bool verifyRetainedStorage(Vector<Container::StorageLoopDevice>& devices, const RetainedStorage& retained,
                                    String *failureReport)
  {
    bool complete = !devices.empty() && retained.files.size() == devices.size();
    for (size_t index = 0; complete && index < devices.size(); ++index)
    {
      struct stat pinned = {}, current = {};
      complete = fstat(retained.files[index], &pinned) == 0 && S_ISREG(pinned.st_mode) && pinned.st_nlink == 1 &&
                 lstat(devices[index].backingFilePath.c_str(), &current) == 0 &&
                 pinned.st_dev == current.st_dev && pinned.st_ino == current.st_ino;
    }
    if (!complete && failureReport) failureReport->assign("retained storage backing missing or replaced"_ctv);
    return complete;
  }

  static bool pinRetainedStorage(Vector<Container::StorageLoopDevice>& devices, RetainedStorage& retained,
                                 String *failureReport)
  {
    for (auto& device : devices)
    {
      const int fd = open(device.backingFilePath.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
      if (fd < 0) break;
      retained.files.push_back(fd);
    }
    return verifyRetainedStorage(devices, retained, failureReport);
  }

  static bool prepareGrantedContainerStorage(Container *container, String *failureReport = nullptr,
                                             bool requireExistingBackend = false, const RetainedStorage *retained = nullptr)
  {
    if (!container || !container->plan.config.storageMB) return true;
    if (devTestClusterSelectsDirectStorage())
    {
      container->deleteStorageOnCleanUp = false;
      return refuseUnquotedContainerStorage(failureReport);
    }
    return prepareContainerStorage(container, failureReport, requireExistingBackend, retained) &&
           (container->storageUsesLoopFilesystem || refuseUnquotedContainerStorage(failureReport));
  }

  static bool prepareContainerStorage(Container *container, String *failureReport = nullptr,
                                      bool requireExistingBackend = false, const RetainedStorage *retained = nullptr)
  {
    if (container == nullptr || container->plan.config.storageMB == 0)
    {
      return true;
    }

    if (requireExistingBackend) container->deleteStorageOnCleanUp = false;
    String canonicalStorageRoot = {};
    prodigyContainerStorageRootPathForName(container->name, canonicalStorageRoot);
    container->storageRootPath = canonicalStorageRoot;
    container->storagePayloadPath.assign(container->storageRootPath);
    container->storageUsesLoopFilesystem = false;
    container->storageLoopDevices.clear();

    int containersFD = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (containersFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open container storage owner"_ctv);
      }
      return false;
    }
    bool parentReady = prepareContainerStorageParentAt(containersFD, failureReport);
    close(containersFD);
    if (parentReady == false)
    {
      return false;
    }

    Vector<ProdigyContainerStorageDevicePlan> devicePlans;
    if (collectEligibleStorageDevicePlans(container->name, container->plan.config.storageMB, devicePlans) == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to collect storage devices"_ctv);
      }
      return false;
    }

    const bool marked = hasDirectStorageProvenance(container);
    const bool recorded = marked || directStorageProvenanceExists(container);
    const bool legacy = recorded && !marked && hasDirectStorageProvenance(container, true);
    if (retained && (recorded || devicePlans.empty()))
    {
      if (failureReport) failureReport->assign("retained loop storage layout unavailable"_ctv);
      return false;
    }
    if (recorded && !marked && (!legacy || !requireExistingBackend))
    {
      container->deleteStorageOnCleanUp = false;
      if (failureReport) failureReport->assign("retained direct storage provenance does not match"_ctv);
      return false;
    }

    bool adoptLegacy = false;
    if (requireExistingBackend && !marked && hasRetainedDirectStorageLayout(container->storageRootPath))
    {
      Vector<Container::StorageLoopDevice> expectedLoopDevices;
      fillStorageLoopDevicesFromPlans(devicePlans, expectedLoopDevices);
      adoptLegacy = !anyContainerStorageBackingFileExists(expectedLoopDevices);
    }
    if (legacy && !adoptLegacy)
    {
      container->deleteStorageOnCleanUp = false;
      if (failureReport) failureReport->assign("retained storage backend is ambiguous"_ctv);
      return false;
    }

    if (marked || adoptLegacy || devicePlans.empty())
    {
      if (marked || adoptLegacy) container->deleteStorageOnCleanUp = false;
      if (!marked && !adoptLegacy)
      {
        if (requireExistingBackend)
        {
          struct stat metadata = {};
          const bool available = lstat(container->storageRootPath.c_str(), &metadata) == 0 && S_ISDIR(metadata.st_mode);
          if (failureReport)
          {
            if (available) failureReport->assign("retained storage backend is ambiguous"_ctv);
            else failureReport->assign("retained direct storage is unavailable"_ctv);
          }
          return false;
        }
      }
      // Direct storage has no quota. Refuse it, retaining any existing data,
      // unless this is a dev/test machine that explicitly has no devices.
      if (devTestClusterSelectsDirectStorage() == false)
      {
        container->deleteStorageOnCleanUp = false;
        return refuseUnquotedContainerStorage(failureReport);
      }
      if (!marked && !adoptLegacy)
      {
        if (Filesystem::createDirectoryAt(-1, container->storageRootPath) != 0)
        {
          container->deleteStorageOnCleanUp = false;
          if (failureReport) failureReport->assign("new direct storage root already exists or cannot be created"_ctv);
          return false;
        }
      }
      if (assignContainerStorageOwnership(container->storageRootPath, container->executionHostID, failureReport) == false)
      {
        return false;
      }
      return marked || writeDirectStorageProvenance(container, failureReport, legacy);
    }

    fillStorageLoopDevicesFromPlans(devicePlans, container->storageLoopDevices);
    prodigyContainerStoragePayloadPathForName(container->name, container->storagePayloadPath);
    container->storageUsesLoopFilesystem = true;

    bool anyBackingExists = anyContainerStorageBackingFileExists(container->storageLoopDevices);
    bool allBackingExists = allContainerStorageBackingFilesExist(container->storageLoopDevices);
    // Preparation may stop at any ownership/publication boundary. Retain an
    // existing backend through failed-create cleanup until a process launches.
    if (anyBackingExists) container->deleteStorageOnCleanUp = false;
    if (anyBackingExists != allBackingExists)
    {
      if (failureReport)
      {
        failureReport->assign("partial storage backing set exists"_ctv);
      }
      return false;
    }

    if (requireExistingBackend && allBackingExists == false)
    {
      if (failureReport)
      {
        failureReport->assign("retained loop storage backing is unavailable"_ctv);
      }
      return false;
    }

    if (retained && !verifyRetainedStorage(container->storageLoopDevices, *retained, failureReport)) return false;
    bool existingBackend = allBackingExists;
    // Keep every verified inode and configured device open through format,
    // scan, mount and final member verification. Btrfs then owns the pins.
    std::vector<StorageLoopPins> pins;
    if (mountLoopBackedStorage(container, existingBackend, pins, failureReport) == false)
    {
      return false;
    }

    if (retained && !verifyRetainedStorage(container->storageLoopDevices, *retained, failureReport)) return false;
    return finishLoopBackedStorage(container, existingBackend, failureReport);
  }

  // Runs after the loop filesystem is mounted. Ownership and quota are both
  // launch preconditions: neither failure may leave a usable payload behind.
  static bool finishLoopBackedStorage(Container *container, bool existingBackend, String *failureReport = nullptr)
  {
    // Import private descendants as well as the root after a UID rotation.
    if (existingBackend && !prepareLoopStorageOwnership(container, failureReport)) return false;

    if (assignContainerStorageOwnership(container->storagePayloadPath, container->executionHostID, failureReport) == false)
    {
      return false;
    }

    // Ownership publication replaces /data with a new subvolume ID. Resolve
    // the quota against that published owner before an application can start.
    return applyLoopBackedStorageQuota(container, container->plan.config.storageMB, failureReport) &&
           verifyMountedStorage(container->storageRootPath, container->storageLoopDevices, failureReport);
  }

  // A warm restart reuses the mounted backend, so it must prove the quota
  // again rather than trusting the previous launch.
  static bool verifyWarmRestartStorage(Container *container, String *failureReport = nullptr)
  {
    if (container == nullptr || container->plan.config.storageMB == 0) return true;
    if (container->storageUsesLoopFilesystem == false)
    {
      return refuseUnquotedContainerStorage(failureReport);
    }
    if (container->plan.isStateful && container->plan.config.runAsID == 0 &&
        prepareLoopStorageOwnership(container, failureReport) == false)
    {
      return false;
    }
    return applyLoopBackedStorageQuota(container, container->plan.config.storageMB, failureReport) &&
           verifyMountedStorage(container->storageRootPath, container->storageLoopDevices, failureReport);
  }

  // The warm proof re-reads the grant's extent map and waits on the member's
  // dirty data, so it runs on the artifact worker. The caller holds the
  // container's storage turn; Ring does not change the fields it reads.
  static ProdigyHostTask<bool> verifyWarmRestartStorageOnWorker(Container *container, String *failureReport)
  {
    if (container == nullptr || container->plan.config.storageMB == 0) co_return true;
    co_return co_await runStorageStepOnWorker(
        [container](String *stepFailure) { return verifyWarmRestartStorage(container, stepFailure); }, failureReport);
  }

  // Reserve a successor's physical storage before the current process loses
  // service. Do not publish a larger grant or raise its quota until activation.
  static bool reserveReplacementStorage(Container *owner, const ContainerPlan& successor, String *failureReport)
  {
    String artifact;
    if (ContainerStoreRoot::containersEntry(owner->name, artifact, "replacement storage reservation") == false)
    {
      if (failureReport) failureReport->assign("container name is not a valid store entry"_ctv);
      return false;
    }
    if (!enforceArtifactQuota(artifact, owner->plan.filesystemMB(), false, failureReport)) return false;
    const uint32_t target = successor.config.storageMB;
    if (!target && !owner->plan.config.storageMB) return true;
    if (!target || !owner->storageUsesLoopFilesystem)
    {
      failureReport->assign("replacement cannot change storage backend or discard the current grant"_ctv);
      return false;
    }
    if (owner->plan.uuid != successor.uuid)
    {
      // The successor will rediscover the renamed files in plan order.
      String name;
      name.assignItoa(successor.uuid);
      String root;
      prodigyContainerStorageRootPathForName(name, root);
      struct stat rootIdentity = {};
      if (lstat(root.c_str(), &rootIdentity) == 0 || errno != ENOENT)
      {
        failureReport->assign("replacement storage root already exists or is uncertain"_ctv);
        return false;
      }
      Vector<ProdigyContainerStorageDevicePlan> devices;
      if (!collectEligibleStorageDevicePlans(name, target, devices) || devices.size() != owner->storageLoopDevices.size())
      {
        failureReport->assign("replacement would change the mounted storage layout"_ctv);
        return false;
      }
      for (size_t index = 0; index < devices.size(); ++index)
      {
        struct stat destination = {};
        if (!owner->storageLoopDevices[index].mountPath.equals(devices[index].mountPath) ||
            lstat(devices[index].backingFilePath.c_str(), &destination) == 0 || errno != ENOENT)
        {
          failureReport->assign("replacement requires the existing device layout and empty destinations"_ctv);
          return false;
        }
      }
    }
    if (!verifyMountedStorage(owner->storageRootPath, owner->storageLoopDevices, failureReport) ||
        !enforcePayloadQuota(owner->storageRootPath, owner->storagePayloadPath, owner->plan.config.storageMB, false, failureReport))
      return false;
    return target <= owner->plan.config.storageMB || resizeContainerStorage(owner, target, failureReport, true);
  }

  // The reservation may fallocate and fsync the grown grant, so it runs on
  // the artifact worker against a copy of the owner's storage identity: Ring
  // keeps the live Container, which a kill may retire meanwhile.
  static ProdigyHostTask<bool> reserveReplacementStorageAsync(Container *owner, ContainerPlan successor, String *failure)
  {
    std::unique_ptr<Container> probe = std::make_unique<Container>();
    probe->name = owner->name;
    probe->plan = owner->plan;
    probe->storageUsesLoopFilesystem = owner->storageUsesLoopFilesystem;
    probe->storageLoopDevices = owner->storageLoopDevices;
    probe->storageRootPath = owner->storageRootPath;
    probe->storagePayloadPath = owner->storagePayloadPath;
    Container *copy = probe.get();
    const ContainerPlan *target = &successor;
    co_return co_await runStorageStepOnWorker(
        [copy, target](String *stepFailure) { return reserveReplacementStorage(copy, *target, stepFailure); }, failure);
  }

  static bool resizeContainerStorage(Container *container, uint32_t targetStorageMB, String *failureReport = nullptr,
                                     bool reserveOnly = false)
  {
    if (container == nullptr || targetStorageMB == 0)
    {
      if (failureReport)
      {
        failureReport->assign("target storage must be positive"_ctv);
      }
      return false;
    }

    uint32_t currentStorageMB = container->plan.config.storageMB;
    if (currentStorageMB == 0 && targetStorageMB > 0)
    {
      if (failureReport)
      {
        failureReport->assign("runtime storage create from zero is unsupported"_ctv);
      }
      return false;
    }

    if (container->storageUsesLoopFilesystem == false)
    {
      return refuseUnquotedContainerStorage(failureReport);
    }

    // A grant below the loop minimum grows inside its backing first; only
    // a larger backing grows the devices. The quota always takes the grant.
    Vector<uint64_t> newSizes;
    if (prodigyContainerStorageBackingMB(targetStorageMB) > prodigyContainerStorageBackingMB(currentStorageMB))
    {
      if (prodigySplitContainerStorageBacking(targetStorageMB, uint32_t(container->storageLoopDevices.size()), newSizes) == false)
      {
        if (failureReport)
        {
          failureReport->assign("failed to split target storage across loop devices"_ctv);
        }
        return false;
      }

      const int rootFD = open(container->storageRootPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (rootFD < 0)
      {
        if (failureReport) failureReport->assign("failed to open the mounted container filesystem"_ctv);
        return false;
      }
      const bool grown = growContainerStorageDevices(rootFD, container->storageLoopDevices, newSizes, failureReport);
      close(rootFD);
      if (!grown || !verifyMountedStorage(container->storageRootPath, container->storageLoopDevices,
                                          failureReport, &newSizes))
        return false;
    }

    if (targetStorageMB < currentStorageMB &&
        !verifyMountedStorage(container->storageRootPath, container->storageLoopDevices, failureReport))
      return false;
    if (reserveOnly) return true;
    if (targetStorageMB != currentStorageMB &&
        applyLoopBackedStorageQuota(container, targetStorageMB, failureReport) == false)
      return false;

    for (uint32_t index = 0; index < newSizes.size(); ++index)
      container->storageLoopDevices[index].sizeMB = std::max(container->storageLoopDevices[index].sizeMB, newSizes[index]);

    return true;
  }

  static bool growContainerStorageDevices(int rootFD, Vector<Container::StorageLoopDevice>& devices,
                                          const Vector<uint64_t>& newSizes, String *failureReport)
  {
    auto fail = [&](const char *detail) {
      if (failureReport) failureReport->assign(reinterpret_cast<const uint8_t *>(detail), strlen(detail));
      return false;
    };
    // Reserve every prefix before exposing any larger loop capacity. On
    // failure, never truncate an image: extra allocated blocks remain usable
    // on retry and the prior grant can still reopen its complete prefix.
    for (uint32_t index = 0; index < devices.size(); ++index)
    {
      const auto& device = devices[index];
      if (!ensureSizedBackingFile(device.backingFilePath, storageBytesForMB(newSizes[index]),
                                  failureReport, storageBytesForMB(device.sizeMB)))
        return false;
    }
    std::vector<ProdigyBtrfsGrowthTarget> targets;
    targets.reserve(devices.size());
    for (uint32_t index = 0; index < devices.size(); ++index)
    {
      auto& device = devices[index];
      if (newSizes[index] > device.sizeMB && !refreshLoopDeviceCapacity(device.loopDevicePath, failureReport))
        return false;
      targets.push_back({device.loopDevicePath.c_str(), storageBytesForMB(newSizes[index])});
    }
    const char *failure = prodigyGrowContainerBtrfsAt(rootFD, targets);
    return failure == nullptr || fail(failure);
  }

  // A private copy of what storage steps read, for a step on the artifact
  // worker while Ring keeps owning the container itself.
  static std::shared_ptr<Container> storageSnapshot(const Container *container)
  {
    auto snapshot = std::make_shared<Container>();
    snapshot->name = container->name;
    snapshot->plan = container->plan;
    snapshot->userID = container->userID;
    snapshot->executionHostID = container->executionHostID;
    snapshot->storageRootPath = container->storageRootPath;
    snapshot->storagePayloadPath = container->storagePayloadPath;
    snapshot->storageUsesLoopFilesystem = container->storageUsesLoopFilesystem;
    snapshot->storageLoopDevices = container->storageLoopDevices;
    snapshot->deleteStorageOnCleanUp = container->deleteStorageOnCleanUp;
    // The quiescence proof reads the process identity and the cgroup it
    // left. The descriptor stays owned by the container.
    snapshot->pid = container->pid;
    snapshot->waitidPending = container->waitidPending;
    snapshot->infop = container->infop;
    snapshot->cgroup = container->cgroup;
    return snapshot;
  }

  // Destruction keeps the object until its storage turn is idle, so a step
  // that holds the turn, and a teardown queued behind it, still find it.
  static void deleteContainerWhenStorageIdle(Container *container)
  {
    if (container == nullptr) return;
    if (container->storageTurnHeld)
    {
      container->deleteWhenStorageIdle = true;
      return;
    }
    delete container;
  }

  // Unmounting, deleting the grant's subvolume or backing files and erasing
  // its tree grow with the member's data, so they run on the artifact worker
  // after every earlier storage step of this container, on a snapshot taken
  // when the turn is granted. Whoever reuses the storage next (a successor's
  // handoff) waits for this container's turn to be idle first. Without a
  // worker (Neuron teardown, unit fixtures) the teardown runs inline.
  static void teardownContainerStorage(Container *container)
  {
    if (container == nullptr || container->plan.config.storageMB == 0) co_return;
    const bool deleteStorage = container->deleteStorageOnCleanUp;
    StorageTurn turn(container);
    if (!tryAcquireStorageTurn(turn) && !co_await acquireStorageTurn(turn)) co_return;
    auto snapshot = storageSnapshot(container);
    snapshot->deleteStorageOnCleanUp = deleteStorage;
    if (container->storageUsesLoopFilesystem) container->storageLoopDevices.clear();
    String failure;
    if (thisNeuron == nullptr || thisNeuron->containerArtifactIO() == nullptr)
    {
      teardownContainerStorageNow(snapshot.get());
      co_return;
    }
    auto ran = std::make_shared<std::atomic<bool>>(false);
    if (!co_await runStorageStepOnWorker(
            [snapshot, ran](String *) {
              ran->store(true);
              teardownContainerStorageNow(snapshot.get());
              return true;
            }, &failure) && !ran->load())
    {
      // The worker refused or stopped before running it: finish here
      // rather than leave the grant mounted.
      teardownContainerStorageNow(snapshot.get());
    }
  }

  static void teardownContainerStorageNow(Container *container)
  {
    if (container == nullptr || container->plan.config.storageMB == 0)
    {
      return;
    }

    if (container->storageUsesLoopFilesystem)
    {
      auto& devices = container->storageLoopDevices;
      String failure;
      if (std::any_of(devices.begin(), devices.end(), [](const auto& device) { return device.legacyLoop; }) &&
          !verifyMountedStorage(container->storageRootPath, devices, &failure, nullptr, true))
      {
        basics_log("retaining unverified legacy storage uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid, failure.c_str());
        return;
      }
      if (container->storageRootPath.size() > 0 &&
          ContainerStoreRoot::removable(container->storageRootPath, "storage unmount"))
      {
        (void)umount2(container->storageRootPath.c_str(), MNT_DETACH);
      }

      // The final mount reference releases the devices. A saved loop path
      // can already name another owner's mapping by this point.
      for (Container::StorageLoopDevice& device : devices)
      {
        if (container->deleteStorageOnCleanUp)
        {
          (void)Filesystem::eraseFile(device.backingFilePath);
        }
      }

      if (container->deleteStorageOnCleanUp && container->storageRootPath.size() > 0)
      {
        (void)eraseDirectoryTree(container->storageRootPath);
      }

      container->storageLoopDevices.clear();
      return;
    }

    if (container->deleteStorageOnCleanUp && container->storageRootPath.size() > 0 &&
        ContainerStoreRoot::removable(container->storageRootPath, "storage subvolume removal"))
    {
      std::vector<char *> argv;
      argv.push_back((char *)"btrfs");
      argv.push_back((char *)"subvolume");
      argv.push_back((char *)"delete");
      argv.push_back((char *)container->storageRootPath.c_str());
      argv.push_back(nullptr);
      String ignored;
      if (runExternalCommand("btrfs_storage_subvolume_delete", "btrfs", argv, &ignored, nullptr) == false)
      {
        (void)eraseDirectoryTree(container->storageRootPath);
      }
      struct stat rootMetadata = {};
      if (lstat(container->storageRootPath.c_str(), &rootMetadata) != 0 && errno == ENOENT)
      {
        removeDirectStorageProvenance(container);
      }
    }
  }

  static bool renameStorageArtifactPaths(
      const std::vector<std::pair<std::filesystem::path, std::filesystem::path>>& paths,
      String *failureReport = nullptr)
  {
    auto fail = [&](const char *message) {
      if (failureReport) failureReport->assign(message);
      return false;
    };
    if (paths.empty()) return fail("predecessor external storage is missing");
    // Resolve the whole set first. Never replace a successor's existing data,
    // even when that destination happens to be an empty directory.
    for (const auto& [source, target] : paths)
    {
      struct stat metadata = {};
      if (source == target || lstat(source.c_str(), &metadata) != 0 ||
          (!S_ISDIR(metadata.st_mode) && !S_ISREG(metadata.st_mode)))
        return fail("storage move source is missing or unsupported");
      if (lstat(target.c_str(), &metadata) == 0 || errno != ENOENT)
        return fail("storage move destination already exists or is uncertain");
    }
    auto syncParent = [](const std::filesystem::path& path) {
      int fd = open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      bool synced = fd >= 0 && fsync(fd) == 0;
      if (fd >= 0) close(fd);
      return synced;
    };
    size_t moved = 0;
    bool complete = true;
    for (const auto& [source, target] : paths)
    {
      if (renameat2(AT_FDCWD, source.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE) != 0)
      {
        complete = false;
        break;
      }
      ++moved;
      if (!syncParent(source) || !syncParent(target))
      {
        complete = false;
        break;
      }
    }
    if (complete) return true;
    bool restored = true;
    while (moved > 0)
    {
      const auto& [source, target] = paths[--moved];
      if (renameat2(AT_FDCWD, target.c_str(), AT_FDCWD, source.c_str(), RENAME_NOREPLACE) != 0 ||
          !syncParent(source) || !syncParent(target)) restored = false;
    }
    return fail(restored ? "storage move failed; original paths restored" :
                          "storage move and rollback failed; retained paths require recovery");
  }

  static bool renameContainerStorageArtifacts(uint128_t oldUUID, uint128_t newUUID, String *failureReport = nullptr)
  {
    String oldName;
    String newName;
    oldName.assignItoa(oldUUID);
    newName.assignItoa(newUUID);

    String oldRootPath;
    String newRootPath;
    prodigyContainerStorageRootPathForName(oldName, oldRootPath);
    prodigyContainerStorageRootPathForName(newName, newRootPath);
    std::vector<std::pair<std::filesystem::path, std::filesystem::path>> paths;
    if (pathExists(oldRootPath))
      paths.emplace_back(prodigyFilesystemPathFromString(oldRootPath), prodigyFilesystemPathFromString(newRootPath));

    Vector<String> configuredMountPaths;
    collectConfiguredContainerStorageMountPaths(configuredMountPaths);
    for (const String& mountPath : configuredMountPaths)
    {
      String oldBackingPath;
      String newBackingPath;
      prodigyContainerStorageBackingFilePathForMount(mountPath, oldName, oldBackingPath);
      prodigyContainerStorageBackingFilePathForMount(mountPath, newName, newBackingPath);
      if (pathExists(oldBackingPath))
      {
        paths.emplace_back(prodigyFilesystemPathFromString(oldBackingPath), prodigyFilesystemPathFromString(newBackingPath));
      }
    }
    return renameStorageArtifactPaths(paths, failureReport);
  }

  static bool seed_root_cgroupv2_subtree_controllers(String *failureReport = nullptr)
  {
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers begin\n");
#endif
    int rootFD = Filesystem::openDirectoryAt(-1, "/sys/fs/cgroup"_ctv);
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers rootFD=%d\n", rootFD);
#endif

    if (rootFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open root cgroup"_ctv);
      }
      return false;
    }

    auto requireCgroupSetting = [&](int directoryFD, StringType auto&& name, StringType auto&& value) -> bool {
      if (prodigyCgroupWriteComplete(
              Filesystem::openWriteAtClose(directoryFD, name, value),
              value.size()))
      {
        return true;
      }
      if (failureReport)
      {
        failureReport->snprintf<"required root cgroup setting {}={} failed"_ctv>(
            String(name), String(value));
      }
      return false;
    };

    // leave the OS 8GB and take the rest

    // on dev box...
    // init.scope using 4.1MB
    // system.slice using 647MB (300MB of that is dropbox and 254MB is ssh)
    // proc-sys-fs-binfmt_misc.mount using 4KB
    // sys-kernel-tracing.mount using 716KB
    // kernel using 115MB
    // page tables 3MB (for 32GB memory)

    // '+cpuset +cpu +io +memory +pids +misc' (hugetlb no longer used)
    if (requireCgroupSetting(
            rootFD,
            "cgroup.subtree_control"_ctv,
            "+cpuset +cpu +memory +pids"_ctv) == false)
    {
      close(rootFD);
      return false;
    }
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers wrote root subtree_control\n");
#endif

    int containersFD = Filesystem::createOpenDirectoryAt(-1, "/sys/fs/cgroup/containers.slice"_ctv);
    if (containersFD < 0)
    {
      int createErrno = errno;
      containersFD = Filesystem::openDirectoryAt(-1, "/sys/fs/cgroup/containers.slice"_ctv);
      if (containersFD < 0)
      {
        int openErrno = errno;
        if (mkdirat(AT_FDCWD, "/sys/fs/cgroup/containers.slice", S_IRWXU) != 0 && errno != EEXIST)
        {
          basics_log("seed_root_cgroupv2_subtree_controllers mkdir fallback failed errno=%d(%s)\n", errno, strerror(errno));
        }

        containersFD = open("/sys/fs/cgroup/containers.slice", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (containersFD < 0)
        {
          basics_log("seed_root_cgroupv2_subtree_controllers failed to open containers.slice createErrno=%d(%s) openErrno=%d(%s) fallbackErrno=%d(%s)\n",
                     createErrno, strerror(createErrno), openErrno, strerror(openErrno), errno, strerror(errno));
        }
      }
    }
    if (containersFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open containers cgroup"_ctv);
      }
      close(rootFD);
      return false;
    }
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers containersFD=%d\n", containersFD);
#endif

    if (requireCgroupSetting(
            containersFD,
            "cgroup.subtree_control"_ctv,
            "+cpuset +cpu +memory +pids"_ctv) == false ||
        requireCgroupSetting(
            containersFD,
            "cgroup.max.depth"_ctv,
            "2"_ctv) == false)
    {
      close(containersFD);
      close(rootFD);
      return false;
    }
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers wrote containers controls\n");
#endif

    String cpusEffective;
    Filesystem::openReadAtClose(rootFD, "cpuset.cpus.effective"_ctv, cpusEffective);
    if (cpusEffective.size() == 0)
    {
      if (failureReport)
      {
        failureReport->assign("root effective CPU set is unavailable"_ctv);
      }
      close(containersFD);
      close(rootFD);
      return false;
    }
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers cpuset.cpus.effective=%s\n", cpusEffective.c_str());
#endif

    // Parse Linux's canonical comma-separated singleton and range form without
    // inventing CPUs between sparse ranges.
    String partitionState = {}, exclusiveEffective = {}, onlineCPUs = {};
    Filesystem::openReadAtClose(containersFD, "cpuset.cpus.partition"_ctv, partitionState);
    Filesystem::openReadAtClose(containersFD, "cpuset.cpus.exclusive.effective"_ctv, exclusiveEffective);
    Filesystem::openReadAtClose(-1, "/sys/devices/system/cpu/online"_ctv, onlineCPUs);
    ProdigyLinuxCPUList effectiveCPUs = {};
    if (!prodigyContainerCPUDiscovery(cpusEffective, partitionState, exclusiveEffective, onlineCPUs, effectiveCPUs))
    {
      if (failureReport)
      {
        failureReport->assign("root CPU set or owned container partition is invalid"_ctv);
      }
      close(containersFD);
      close(rootFD);
      return false;
    }

    const uint16_t reservedCores =
        prodigyContainerReservedCoreCount(effectiveCPUs.count);
    ProdigyLinuxCPUList availableCPUs = {};
    uint16_t reserved = 0;
    for (uint16_t cpu = 0; cpu < effectiveCPUs.maxPlusOne; ++cpu)
    {
      if (effectiveCPUs.contains[cpu] == 0)
      {
        continue;
      }
      // Reserve the first nReservedCores for the OS by leaving them unavailable.
      if (reserved < reservedCores)
      {
        reserved += 1;
        continue;
      }
      availableCPUs.contains[cpu] = 1;
      availableCPUs.count += 1;
      availableCPUs.maxPlusOne = uint16_t(cpu + 1);
    }

    // Remove OS-reserved cores from the containers slice, then make it a root
    // partition: host tasks stay off its cores and the scheduler balances
    // shared containers across them. An "isolated" partition would leave them
    // unbalanced and invalidate every isolated container's own partition; see
    // prodigyArrangeContainerCPUPartitions.
    String cpusRange;
    std::string partitionFailure, childPartitionFailures;
    if (prodigyFormatLinuxCPUList(availableCPUs, cpusRange) == false ||
        requireCgroupSetting(containersFD, "cpuset.cpus"_ctv, cpusRange) == false ||
        (prodigyTestClusterOvercommitsCPUs() == false &&
         prodigyArrangeContainerCPUPartitions(containersFD, partitionFailure, childPartitionFailures) == false))
    {
      if (failureReport && failureReport->size() == 0)
      {
        if (partitionFailure.empty()) failureReport->assign("no CPUs remain after reserving host cores"_ctv);
        else failureReport->assign(String(partitionFailure.c_str()));
      }
      close(containersFD);
      close(rootFD);
      return false;
    }
    if (childPartitionFailures.empty() == false)
    {
      // A retained isolated container whose partition the kernel will not
      // validate shares its cores. Keep the Neuron up so the Brain can see
      // and replace it, and say so.
      std::fprintf(stderr, "seed_root_cgroupv2_subtree_controllers container cpuset partitions invalid: %s\n",
                   childPartitionFailures.c_str());
    }

    thisNeuron->lcoreCount = effectiveCPUs.maxPlusOne;
    containerCPUSet = availableCPUs;
    // Initialize all cores as unavailable, then expose only the effective,
    // non-reserved CPUs as available to the container scheduler.
    for (uint16_t cpu = 0; cpu < 256; ++cpu)
    {
      thisNeuron->lcores[cpu] =
          containerCPUSet.contains[cpu] ? 0 : 0xFFFF;
    }
#if PRODIGY_DEBUG
    basics_log("seed_root_cgroupv2_subtree_controllers complete range=%s lcoreCount=%u\n", cpusRange.c_str(), unsigned(thisNeuron->lcoreCount));
#endif

    close(containersFD);
    close(rootFD);
    return true;
  }

  static bool ensureRootCgroupReady(String *failureReport = nullptr)
  {
    if (rootCgroupSeeded)
    {
      return true;
    }
    if (thisNeuron == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("root cgroup initialization requires a Neuron"_ctv);
      }
      errno = EPERM;
      return false;
    }
    if (thisNeuron->ownsMachineRootCgroup() == false)
    {
      if (failureReport)
      {
        failureReport->assign("root cgroup initialization requires the Prodigy daemon's Neuron"_ctv);
      }
      errno = EPERM;
      return false;
    }
    if (seed_root_cgroupv2_subtree_controllers(failureReport) == false)
    {
      return false;
    }
    rootCgroupSeeded = true;
    return true;
  }

  static int mount2(StringType auto&& source, StringType auto&& target, uint64_t flags, int pid = -1)
  {
    int fd_userns = -1;

    if (pid > -1)
    {
      String path;
      path.snprintf<"/proc/{itoa}/ns/user"_ctv>(pid);
      fd_userns = Filesystem::openFileAt(-1, path, O_RDONLY);
    }

    if (fd_userns < 0 && (flags & MOUNT_ATTR_IDMAP))
    {
      fd_userns = Filesystem::openFileAt(-1, "/proc/self/ns/user"_ctv, O_RDONLY);
    }

    int fd_tree = syscall(SYS_open_tree, -1, source.c_str(), OPEN_TREE_CLONE | AT_RECURSIVE);
    if (fd_tree < 0)
    {
      if (fd_userns > -1)
      {
        close(fd_userns);
      }
      return -1;
    }

    struct mount_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = flags;

    if (fd_userns > -1)
    {
      attr.userns_fd = fd_userns;
    }

    int setattrResult = syscall(SYS_mount_setattr, fd_tree, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr, sizeof(struct mount_attr));
    if (fd_userns > -1)
    {
      close(fd_userns);
    }

    if (setattrResult != 0)
    {
      close(fd_tree);
      return -1;
    }

    int moveResult = syscall(SYS_move_mount, fd_tree, "", -1, target.c_str(), MOVE_MOUNT_F_EMPTY_PATH);

    close(fd_tree);

    return moveResult;
  }

  // https://github.com/torvalds/linux/blob/master/Documentation/admin-guide/cgroup-v2.rst
  static bool removeContainerCgroupTree(const Container *container)
  {
    String path;
    prodigyContainerCgroupSlicePath(container->name, path);
    const uint32_t isolatedChildren = std::min(container->plan.config.isolatedChildCgroups,
                                               prodigyContainerRuntimeLimits.maxIsolatedChildCgroups);
    return ContainerCgroupTreeRemoval::removeTree(path, isolatedChildren);
  }

  enum class TCPListenerProbe : uint8_t { none, accepting, notAccepting };

  // Each TCP (not QUIC) wormhole's container port, at the address Switchboard
  // delivers it to: the wormhole's IPv4 delivery address, or the container's
  // own IPv6 address.
  static bool containerTCPListenerTarget(const Container *container, const Wormhole& wormhole, sockaddr_storage& target, socklen_t& length)
  {
    target = {};
    length = 0;
    if (wormhole.layer4 != IPPROTO_TCP || wormhole.isQuic || wormhole.containerPort == 0) return false;
    const IPAddress& delivery = wormholeSwitchboardAddress(wormhole);
    if (!delivery.isNull() && !delivery.is6)
    {
      sockaddr_in *v4 = reinterpret_cast<sockaddr_in *>(&target);
      v4->sin_family = AF_INET;
      v4->sin_port = htons(wormhole.containerPort);
      v4->sin_addr.s_addr = delivery.v4;
      length = sizeof(sockaddr_in);
      return true;
    }
    for (const IPPrefix& prefix : container->plan.addresses)
    {
      if (!prefix.network.is6 || prefix.cidr != 128) continue;
      sockaddr_in6 *v6 = reinterpret_cast<sockaddr_in6 *>(&target);
      v6->sin6_family = AF_INET6;
      v6->sin6_port = htons(wormhole.containerPort);
      std::memcpy(&v6->sin6_addr, prefix.network.v6, sizeof(v6->sin6_addr));
      length = sizeof(sockaddr_in6);
      return true;
    }
    return false;
  }

  // Only a container with its own network namespace can be probed from it.
  static bool containerDeclaresTCPListener(const Container *container)
  {
    return container != nullptr && !container->plan.useHostNetworkNamespace &&
           std::any_of(container->plan.wormholes.begin(), container->plan.wormholes.end(), [](const Wormhole& wormhole) {
             return wormhole.layer4 == IPPROTO_TCP && !wormhole.isQuic && wormhole.containerPort != 0;
           });
  }

  // Connect to every declared TCP container port from inside the container's
  // network namespace, so neither Switchboard nor host routes take part. A
  // loopback connect completes or is refused at once; 20 ms bounds a stalled
  // one. notAccepting names the first port that did not accept.
  static TCPListenerProbe probeContainerTCPListeners(const Container *container, uint16_t& failedPort)
  {
    failedPort = 0;
    if (container == nullptr || container->pid <= 0) return TCPListenerProbe::notAccepting;
    String path;
    path.snprintf<"/proc/{itoa}/ns/net"_ctv>(container->pid);
    const int peer = Filesystem::openFileAt(-1, path, O_RDONLY | O_CLOEXEC);
    const int host = Filesystem::openFileAt(-1, "/proc/self/ns/net"_ctv, O_RDONLY | O_CLOEXEC);
    if (peer < 0 || host < 0)
    {
      if (peer >= 0) ::close(peer);
      if (host >= 0) ::close(host);
      return TCPListenerProbe::notAccepting;
    }
    TCPListenerProbe result = TCPListenerProbe::none;
    for (const Wormhole& wormhole : container->plan.wormholes)
    {
      if (wormhole.layer4 != IPPROTO_TCP || wormhole.isQuic || wormhole.containerPort == 0) continue;
      sockaddr_storage target = {};
      socklen_t length = 0;
      bool accepted = false;
      if (containerTCPListenerTarget(container, wormhole, target, length) && ::setns(peer, CLONE_NEWNET) == 0)
      {
        const int probe = ::socket(target.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        // Continuing in the container's namespace would run every later Ring
        // operation there.
        if (::setns(host, CLONE_NEWNET) != 0) std::abort();
        if (probe >= 0)
        {
          int rc = ::connect(probe, reinterpret_cast<const sockaddr *>(&target), length);
          if (rc != 0 && errno == EINPROGRESS)
          {
            pollfd ready = {.fd = probe, .events = POLLOUT, .revents = 0};
            if (::poll(&ready, 1, 20) == 1)
            {
              int error = 0;
              socklen_t errorLength = sizeof(error);
              rc = (::getsockopt(probe, SOL_SOCKET, SO_ERROR, &error, &errorLength) == 0 && error == 0) ? 0 : -1;
            }
          }
          accepted = rc == 0;
          ::close(probe);
        }
      }
      if (!accepted)
      {
        failedPort = wormhole.containerPort;
        result = TCPListenerProbe::notAccepting;
        break;
      }
      result = TCPListenerProbe::accepting;
    }
    ::close(peer);
    ::close(host);
    return result;
  }

  // Descendants can outlive the main process. An empty tree is removed
  // immediately. A populated tree is killed and retried on the Ring.
  static bool reapContainerCgroupTree(const Container *container)
  {
    if (container->name.size() == 0)
    {
      (void)removeContainerCgroupTree(container);
      return true;
    }
    String path;
    prodigyContainerCgroupSlicePath(container->name, path);
    const auto removed = [&] {
      std::fprintf(stderr, "neuron container cgroup tree removed uuid=%llu deploymentID=%llu\n",
                   (unsigned long long)container->plan.uuid, (unsigned long long)container->plan.config.deploymentID());
      return true;
    };
    const bool existed = access(path.c_str(), F_OK) == 0;
    if (removeContainerCgroupTree(container)) return existed ? removed() : true;
    const int slice = Filesystem::openDirectoryAt(-1, path);
    if (slice < 0) return errno == ENOENT;
    (void)Filesystem::openWriteAtClose(slice, "cgroup.kill"_ctv, "1"_ctv);
    Filesystem::close(slice);
    if (removeContainerCgroupTree(container)) return removed();
    // The killed processes leave the tree as the kernel finishes them. The
    // Ring does not wait for that: a timer retries the removal (the tree's
    // directories only, so it needs nothing from the container record).
    const uint32_t isolatedChildren = std::min(container->plan.config.isolatedChildCgroups,
                                               prodigyContainerRuntimeLimits.maxIsolatedChildCgroups);
    ContainerCgroupTreeRemoval::start(path, isolatedChildren, container->plan.uuid);
    return false;
  }

  static int create_cgroupv2(Container *container, String *failureReport = nullptr)
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    if (prodigyApplicationIsolatedChildCgroupsValid(container->plan.config) == false)
    {
      if (failureReport)
      {
        failureReport->assign("invalid isolated-child cgroup bounds"_ctv);
      }
      return -1;
    }
    String path;
    prodigyContainerCgroupSlicePath(container->name, path);
    if (removeContainerCgroupTree(container) == false)
    {
      if (failureReport)
      {
        failureReport->assign("existing container cgroup is not empty"_ctv);
      }
      return -1;
    }

    int middirfd = Filesystem::createOpenDirectoryAt(-1, path);
    if (middirfd < 0)
    {
      int createErrno = errno;
      if (mkdir(path.c_str(), S_IRWXU) != 0 && errno != EEXIST)
      {
        basics_log("create_cgroupv2 mkdir fallback failed path=%s errno=%d(%s)\n", path.c_str(), errno, strerror(errno));
      }

      middirfd = open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
      if (middirfd < 0)
      {
        basics_log("create_cgroupv2 failed to open %s createErrno=%d(%s) fallbackErrno=%d(%s)\n",
                   path.c_str(), createErrno, strerror(createErrno), errno, strerror(errno));
        return -1;
      }
    }

    const uint32_t isolatedChildren = container->plan.config.isolatedChildCgroups;
    auto requireCgroupSetting = [&](StringType auto&& name, StringType auto&& value) -> bool {
      const int written = Filesystem::openWriteAtClose(middirfd, name, value);
      if (prodigyCgroupWriteComplete(written, value.size()))
      {
        return true;
      }
      if (failureReport)
      {
        failureReport->snprintf<"required container cgroup setting {}={} failed"_ctv>(
            String(name), String(value));
      }
      return false;
    };
    const bool backgroundChild = container->plan.config.backgroundChildMemoryPercent != 0;
    String cgroupBound;
    cgroupBound.assignItoa(1 + isolatedChildren + (backgroundChild ? 1 : 0));
    if (requireCgroupSetting("cgroup.max.descendants"_ctv, cgroupBound) == false ||
        requireCgroupSetting("cgroup.max.depth"_ctv, "1"_ctv) == false)
    {
      Filesystem::close(middirfd);
      return -1;
    }

    // A shared-CPU slice leaves cpuset.cpus empty and inherits the
    // containers.slice cores no isolated partition holds. Listing the whole
    // container set here would make the kernel invalidate any isolated
    // container's partition the next time it revalidates it ("Cpu list in
    // cpuset.cpus not exclusive").
    if (container->plan.usesSharedCPUs() == false)
    {
      path.snprintf<"{itoa}-{itoa}"_ctv>(container->lcores[0], container->lcores[container->plan.logicalCores() - 1]);
      if (requireCgroupSetting("cpuset.cpus"_ctv, path) == false)
      {
        Filesystem::close(middirfd);
        return -1;
      }
    }

    if (container->plan.usesSharedCPUs())
    {
      // The ceiling (cpu.max) and the floor (cpu.weight) come from the one
      // owner in container.cpu.quota.h, written and read back together.
      String cpuMax;
      const char *grantFailure = prodigySharedCPUQuotaText(container->plan.config, cpuMax)
          ? prodigyApplySharedCPUQuotaAt(middirfd, applicationRequestedCPUMillis(container->plan.config))
          : "shared CPU request is empty";
      if (grantFailure != nullptr)
      {
        if (failureReport)
        {
          failureReport->snprintf<"required container cgroup setting cpu.max={} failed: {}"_ctv>(
              cpuMax, String(grantFailure));
        }
        Filesystem::close(middirfd);
        return -1;
      }
    }

    // it seems that CPU pinning is unnecessary when we isolate like this, because essentially processes will never be scrambled
    // we could pin, just to be sure, but that would force us to provide CPU core numbers into the main function of each application
    // and then change those pins when we need to defrag processes x cores.
    //
    // but any application that creates threads, would create them all upfront, so we wouldn't even need to save the cores.. just create
    // and pin in main then forget the numbers... then if and when we get defraged our pins get changed invisibily underneath us by the OS
    // if every container thread was pinned one-to-one onto isolated cores, we
    // could consider exposing an isolated cpuset partition here.
    // {
    //    // When set to "isolated", the CPUs in that partition root will be in an isolated state without any load balancing from the scheduler. Tasks placed in such a partition with multiple CPUs should be carefully distributed and bound to each of the individual CPUs for optimal performance.
    //    Filesystem::openWriteAtClose(middirfd, "cpuset.cpus.partition"_ctv, "isolated"_ctv);
    // }
    // else
    // {

    // }

    if (container->plan.usesIsolatedCPUs() && prodigyTestClusterOvercommitsCPUs() == false)
    {
      // The kernel accepts the write even when it cannot honour it; only the
      // read-back says whether the cores are really exclusive.
      std::string partition;
      if (const char *partitionFailure = prodigyRequireDedicatedCoresAt(middirfd, container->lcores[0], uint16_t(container->plan.logicalCores()), partition))
      {
        if (failureReport)
        {
          failureReport->snprintf<"required container cgroup setting cpuset.cpus.partition=root failed: {} ({})"_ctv>(
              String(partitionFailure), String(partition.c_str()));
        }
        Filesystem::close(middirfd);
        return -1;
      }
    }

    String pidsMax;
    pidsMax.assignItoa(prodigyContainerRuntimeLimits.maxPids);
    if (requireCgroupSetting("pids.max"_ctv, pidsMax) == false)
    {
      Filesystem::close(middirfd);
      return -1;
    }

    path.snprintf<"{itoa}M"_ctv>(container->plan.memoryMB());
    if (requireCgroupSetting("memory.low"_ctv, path) == false ||
        requireCgroupSetting("memory.high"_ctv, path) == false ||
        requireCgroupSetting("memory.max"_ctv, path) == false ||
        requireCgroupSetting("memory.swap.max"_ctv, "0"_ctv) == false)
    {
      Filesystem::close(middirfd);
      return -1;
    }

    // Hugepages disabled; no hugetlb configuration

    int leafdirfd = Filesystem::createOpenDirectoryAt(middirfd, "leaf"_ctv);
    if (leafdirfd < 0)
    {
      int createErrno = errno;
      if (mkdirat(middirfd, "leaf", S_IRWXU) != 0 && errno != EEXIST)
      {
        basics_log("create_cgroupv2 mkdir leaf fallback failed path=%s/leaf errno=%d(%s)\n", path.c_str(), errno, strerror(errno));
      }
      leafdirfd = Filesystem::openDirectoryAt(middirfd, "leaf"_ctv);
      if (leafdirfd < 0)
      {
        basics_log("create_cgroupv2 failed to open leaf for %s createErrno=%d(%s) fallbackErrno=%d(%s)\n",
                   path.c_str(), createErrno, strerror(createErrno), errno, strerror(errno));
        Filesystem::close(middirfd);
        return -1;
      }
    }

    if (prodigyCgroupWriteComplete(
            Filesystem::openWriteAtClose(
                leafdirfd, "cgroup.freeze"_ctv, "0"_ctv),
            1) == false)
    {
      if (failureReport)
      {
        failureReport->assign(
            "required container cgroup setting cgroup.freeze=0 failed"_ctv);
      }
      Filesystem::close(leafdirfd);
      Filesystem::close(middirfd);
      return -1;
    }

    if (isolatedChildren > 0 || backgroundChild)
    {
      const String controllers = "+cpu +memory +pids"_ctv;
      if (fchownat(middirfd,
                   "cgroup.procs",
                   container->executionHostID,
                   container->executionHostID,
                   0) != 0 ||
          Filesystem::openWriteAtClose(
              middirfd, "cgroup.subtree_control"_ctv, controllers) != int(controllers.size()))
      {
        Filesystem::close(leafdirfd);
        Filesystem::close(middirfd);
        return -1;
      }
    }

    if (isolatedChildren > 0)
    {
      container->isolatedChildCgroups.reserve(isolatedChildren);
      String memoryHigh;
      memoryHigh.snprintf<"{itoa}M"_ctv>(
          (uint64_t(container->plan.config.isolatedChildMemoryMB) * 3) / 4);
      String memoryMax;
      memoryMax.snprintf<"{itoa}M"_ctv>(
          container->plan.config.isolatedChildMemoryMB);
      for (uint32_t index = 0; index < isolatedChildren; index += 1)
      {
        String childName;
        childName.snprintf<"isolated.{itoa}"_ctv>(index);
        const int child = Filesystem::createOpenDirectoryAt(middirfd, childName);
        if (child < 0 ||
            Filesystem::openWriteAtClose(child, "pids.max"_ctv, "1"_ctv) != 1 ||
            Filesystem::openWriteAtClose(child, "memory.high"_ctv, memoryHigh) != int(memoryHigh.size()) ||
            Filesystem::openWriteAtClose(child, "memory.max"_ctv, memoryMax) != int(memoryMax.size()) ||
            Filesystem::openWriteAtClose(child, "memory.swap.max"_ctv, "0"_ctv) != 1 ||
            Filesystem::openWriteAtClose(child, "cpu.max"_ctv, "100000 100000"_ctv) != 13 ||
            // openat on the inherited O_PATH descriptor still needs search
            // permission. Keep the directory and all limits root-owned.
            fchownat(child, ".", uid_t(-1), container->executionHostID, 0) != 0 ||
            fchmodat(child, ".", 0710, 0) != 0 ||
            // The pool resets its descriptor-local peak for each job.
            fchownat(child,
                     "memory.peak",
                     container->executionHostID,
                     container->executionHostID,
                     0) != 0 ||
            fchownat(child,
                     "cgroup.procs",
                     container->executionHostID,
                     container->executionHostID,
                     0) != 0)
        {
          if (child >= 0)
          {
            Filesystem::close(child);
          }
          for (int fd : container->isolatedChildCgroups)
          {
            Filesystem::close(fd);
          }
          container->isolatedChildCgroups.clear();
          Filesystem::close(leafdirfd);
          Filesystem::close(middirfd);
          return -1;
        }
        container->isolatedChildCgroups.push_back(child);
      }
    }

    // An OOM kill in the background child spares the main process.
    if (backgroundChild)
    {
      const int child = prodigyCreateBackgroundChildCgroupAt(
          middirfd,
          prodigyBackgroundChildMemoryMB(container->plan.config.memoryMB,
                                         container->plan.config.backgroundChildMemoryPercent),
          container->executionHostID);
      if (child < 0)
      {
        if (failureReport)
        {
          failureReport->assign("required background child cgroup setting failed"_ctv);
        }
        for (int fd : container->isolatedChildCgroups)
        {
          Filesystem::close(fd);
        }
        container->isolatedChildCgroups.clear();
        Filesystem::close(leafdirfd);
        Filesystem::close(middirfd);
        return -1;
      }
      container->backgroundChildCgroup = child;
    }

    // maybe the scheduler should read the cgroup's memory.stat to report on resource usage by containers.. instead of the applications doing it

    Filesystem::close(middirfd);

    return leafdirfd;
  }

  static bool findAvailableCoreSpan(Container *container)
  {
    // pack them tightly oriented about lower core indexes
    uint16_t span = 0;
    for (uint16_t index = nReservedCores; index < thisNeuron->lcoreCount; index++)
    {
      if (thisNeuron->lcores[index] == 0) // available
      {
        container->lcores[span] = index;

        if (++span == container->plan.logicalCores())
        {
          return true;
        }
      }
      else
      {
        span = 0;
      }
    }

    return false;
  }

  // The master scheduler should target machines with enough cores; the local
  // neuron still fails closed if its cgroup CPU view or bookkeeping disagrees.
  static ProdigyHostTask<bool> allocateCores(Container *container)
  {
    uint32_t requestedCores = container->plan.logicalCores();
    if (requestedCores == 0 || requestedCores > 256 || thisNeuron->lcoreCount <= nReservedCores || requestedCores > thisNeuron->lcoreCount - nReservedCores)
    {
      std::fprintf(stderr,
                   "allocateCores rejected request=%u lcoreCount=%u reserved=%u reason=invalid-request-or-range\n",
                   unsigned(requestedCores),
                   unsigned(thisNeuron->lcoreCount),
                   unsigned(nReservedCores));
      std::fflush(stderr);
      co_return false;
    }

    if (findAvailableCoreSpan(container))
    {
      bookIsolatedCoreSpan(container);
    }
    else if (co_await defragIsolatedCores(container) == false)
    {
      std::fprintf(stderr,
                   "allocateCores rejected request=%u lcoreCount=%u reserved=%u reason=no-contiguous-span lcores[0..7]=%u,%u,%u,%u,%u,%u,%u,%u\n",
                   unsigned(requestedCores),
                   unsigned(thisNeuron->lcoreCount),
                   unsigned(nReservedCores),
                   unsigned(thisNeuron->lcores[0]),
                   unsigned(thisNeuron->lcores[1]),
                   unsigned(thisNeuron->lcores[2]),
                   unsigned(thisNeuron->lcores[3]),
                   unsigned(thisNeuron->lcores[4]),
                   unsigned(thisNeuron->lcores[5]),
                   unsigned(thisNeuron->lcores[6]),
                   unsigned(thisNeuron->lcores[7]));
      std::fflush(stderr);
      co_return false;
    }

    co_return true;
  }

  // Books the span findAvailableCoreSpan() just chose. It runs in the same
  // Ring turn as that choice, so no other requester can choose those cores.
  static void bookIsolatedCoreSpan(Container *container)
  {
    const uint32_t requestedCores = container->plan.logicalCores();
    for (uint16_t index = 0; index < requestedCores; index++)
    {
      thisNeuron->lcores[container->lcores[index]] = requestedCores;
    }
    container->isolatedCoresHeld = true;
  }

  // One defrag at a time; later requesters wait for it, then look again.
  static inline bool isolatedCoreDefragRunning = false;
  static inline std::deque<std::pair<std::shared_ptr<bool>, std::function<void(bool)>>> isolatedCoreDefragWaiters;

  // Compacts the isolated-core table until the requester's span fits and
  // books it; false when no owner can move further. Each move freezes the owner's slice and
  // waits up to a second for the kernel, so it runs on the artifact worker
  // and Ring only books the table. The mover holds the owner's storage turn,
  // so a resize grant waits for it; an owner whose turn is busy keeps its
  // place. A destroy during the move releases the cores when it finishes.
  static ProdigyHostTask<bool> defragIsolatedCores(Container *requester)
  {
    while (isolatedCoreDefragRunning)
    {
      auto waiting = std::make_shared<bool>(true);
      struct Abandon {
        std::shared_ptr<bool> waiting;
        ~Abandon() { *waiting = false; }
      } abandon {waiting};
      const bool woke = co_await ProdigyHostCompletion<bool>([waiting](auto wake) {
        isolatedCoreDefragWaiters.emplace_back(waiting, std::move(wake));
      });
      if (!woke) co_return false;
      if (findAvailableCoreSpan(requester))
      {
        bookIsolatedCoreSpan(requester);
        co_return true;
      }
    }
    isolatedCoreDefragRunning = true;
    struct Finish {
      ~Finish()
      {
        isolatedCoreDefragRunning = false;
        auto waiters = std::move(isolatedCoreDefragWaiters);
        for (auto& [waiting, wake] : waiters)
          if (*waiting) wake(true);
      }
    } finish;

    std::vector<const Container *> fixed;
    auto isFixed = [&](const Container *owner) { return std::find(fixed.begin(), fixed.end(), owner) != fixed.end(); };
    const bool requirePartition = prodigyTestClusterOvercommitsCPUs() == false;
    while (findAvailableCoreSpan(requester) == false)
    {
      const ProdigyIsolatedCoreDefragStep step = prodigyNextIsolatedCoreDefragStep(
          thisNeuron->lcores, uint16_t(thisNeuron->lcoreCount), nReservedCores, thisNeuron->containers, requester, isFixed);
      Container *owner = step.owner;
      if (owner == nullptr) co_return false;
      // A resize or storage step holding the owner's turn finishes first;
      // the table may change meanwhile, so the step is chosen again.
      StorageTurn turn(owner);
      if (!tryAcquireStorageTurn(turn))
      {
        if (co_await acquireStorageTurn(turn)) turn.release();
        continue;
      }
      // Move the owner's cores left into the gap, keeping each of its pinned
      // threads on the corresponding core. Bookkeeping follows only a move
      // the kernel accepted.
      prodigyBeginIsolatedCoreMove(thisNeuron->lcores, step);
      owner->isolatedCoresMoving = true;
      String path;
      prodigyContainerCgroupSlicePath(owner->name, path);
      String name = owner->name;
      String failure;
      const uint16_t index = step.from, holeIndex = step.to, ownerCores = step.count;
      const bool moved = co_await runStorageStepOnWorker(
          [path, index, holeIndex, ownerCores, requirePartition](String *stepFailure) {
            const int slicefd = Filesystem::openDirectoryAt(-1, path);
            std::string reason = "cannot open the container's cgroup";
            const bool ok = slicefd >= 0 &&
                prodigyMoveDedicatedCoresAt(slicefd, index, holeIndex, ownerCores, requirePartition, reason);
            if (slicefd >= 0) close(slicefd);
            stepFailure->assign(reinterpret_cast<const uint8_t *>(reason.data()), reason.size());
            return ok;
          },
          &failure);
      if (turn.lifetime.expired())
      {
        // Gone without a release: nothing else holds either range.
        for (uint16_t core = holeIndex; core < index + ownerCores; core++) thisNeuron->lcores[core] = 0;
        continue;
      }
      owner->isolatedCoresMoving = false;
      prodigyFinishIsolatedCoreMove(thisNeuron->lcores, step, moved);
      if (owner->isolatedCoresReleaseAfterMove)
      {
        owner->isolatedCoresReleaseAfterMove = false;
        releaseIsolatedCores(owner);
      }
      if (moved && failure.size() > 0)
      {
        std::fprintf(stderr, "allocateCores defrag moved container %s: %s\n", name.c_str(), failure.c_str());
        std::fflush(stderr);
      }
      if (moved == false)
      {
        // The owner stays where it was; packing resumes past it.
        std::fprintf(stderr, "allocateCores defrag left container %s on cores %u-%u: %s\n",
                     name.c_str(), unsigned(index), unsigned(index + ownerCores - 1), failure.c_str());
        std::fflush(stderr);
        fixed.push_back(owner);
      }
    }
    // Book before Finish wakes the queued requesters: a woken requester
    // resumes inline and would otherwise choose cores in this span.
    bookIsolatedCoreSpan(requester);
    co_return true;
  }

  // Returns the span the container holds to the Neuron's core table. A
  // container that holds none (a cold restart before allocation, or one
  // already released) leaves the table alone: its lcores may be stale or
  // zero and name another container's cores.
  static void releaseIsolatedCores(Container *container)
  {
    if (container == nullptr || container->isolatedCoresHeld == false) return;
    if (container->isolatedCoresMoving)
    {
      container->isolatedCoresReleaseAfterMove = true;
      return;
    }
    container->isolatedCoresHeld = false;
    if (thisNeuron == nullptr || container->plan.usesIsolatedCPUs() == false) return;
    for (uint16_t index = 0; index < container->plan.logicalCores() && index < 256; index++)
    {
      uint16_t lcore = container->lcores[index];
      if (lcore < thisNeuron->lcoreCount && lcore < 256)
      {
        thisNeuron->lcores[lcore] = 0;
      }
    }
  }

  static bool openContainerSliceFD(const Container *container, int& sliceFD, String *pathOut = nullptr)
  {
    String path;
    prodigyContainerCgroupSlicePath(container->name, path);

    sliceFD = Filesystem::openDirectoryAt(-1, path);
    if (sliceFD < 0)
    {
      return false;
    }

    if (pathOut)
    {
      pathOut->assign(path);
    }

    return true;
  }

  static bool applyContainerCPUCoreTarget(Container *container, uint16_t currentCores, uint16_t targetCores,
                                          String *failureReport = nullptr)
  {
    if (targetCores == 0 || targetCores > 256)
    {
      if (failureReport)
      {
        failureReport->snprintf<"invalid target core count {itoa}"_ctv>(targetCores);
      }
      return false;
    }

    if (currentCores == targetCores)
    {
      return true;
    }

    if (container->isolatedCoresMoving)
    {
      if (failureReport) failureReport->assign("the container's cores are moving"_ctv);
      return false;
    }

    if (currentCores == 0 || currentCores > 256)
    {
      if (failureReport)
      {
        failureReport->snprintf<"invalid current core count {itoa}"_ctv>(currentCores);
      }
      return false;
    }

    if (applicationUsesSharedCPUs(container->plan.config))
    {
      // A shared container is not pinned, so a core step only moves its
      // slice's cpu.max quota and cpu.weight; it keeps running on the
      // container cores no dedicated container holds. The quota comes from
      // the same core-to-millicore rule the brain charged against the
      // machine's shared pool.
      int sliceFD = -1;
      if (openContainerSliceFD(container, sliceFD) == false)
      {
        if (failureReport)
        {
          failureReport->assign("failed to open container cgroup slice"_ctv);
        }
        return false;
      }

      ApplicationConfig target = container->plan.config;
      applicationApplyCPUCoreTarget(target, targetCores);
      const char *quotaFailure = prodigyApplySharedCPUQuotaAt(sliceFD, applicationRequestedCPUMillis(target));
      close(sliceFD);
      if (quotaFailure != nullptr && failureReport) failureReport->assign(quotaFailure);
      return quotaFailure == nullptr;
    }

    uint16_t lowCore = container->lcores[0];

    if (targetCores > currentCores)
    {
      for (uint16_t index = currentCores; index < targetCores; index++)
      {
        uint16_t core = uint16_t(lowCore + index);
        if (core >= thisNeuron->lcoreCount)
        {
          if (failureReport)
          {
            failureReport->snprintf<"target core {itoa} exceeds machine core range"_ctv>(core);
          }
          return false;
        }

        if (thisNeuron->lcores[core] != 0)
        {
          if (failureReport)
          {
            failureReport->snprintf<"target core {itoa} unavailable"_ctv>(core);
          }
          return false;
        }
      }
    }

    int sliceFD = -1;
    if (openContainerSliceFD(container, sliceFD) == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open container cgroup slice"_ctv);
      }
      return false;
    }

    String cpuset;
    cpuset.snprintf<"{itoa}-{itoa}"_ctv>(lowCore, uint16_t(lowCore + targetCores - 1));
    const bool written = Filesystem::openWriteAtClose(sliceFD, "cpuset.cpus"_ctv, cpuset) == int(cpuset.size());
    if (written == false)
    {
      close(sliceFD);
      if (failureReport) failureReport->assign("failed to set container CPU affinity"_ctv);
      return false;
    }

    // The kernel takes the new cores out of the shared containers' CPUs at
    // this write. It accepts a range it cannot honour (for example one that
    // would leave a shared container with no CPU) and reports the partition
    // invalid instead; then put the previous range back so the container
    // keeps the grant it had, and refuse the step.
    if (prodigyTestClusterOvercommitsCPUs() == false)
    {
      std::string partition;
      if (prodigyRequireDedicatedCoresAt(sliceFD, lowCore, targetCores, partition) != nullptr)
      {
        String previous;
        previous.snprintf<"{itoa}-{itoa}"_ctv>(lowCore, uint16_t(lowCore + currentCores - 1));
        Filesystem::openWriteAtClose(sliceFD, "cpuset.cpus"_ctv, previous);
        std::string restored;
        const char *restoreFailure = prodigyRequireDedicatedCoresAt(sliceFD, lowCore, currentCores, restored);
        close(sliceFD);
        if (restoreFailure != nullptr)
        {
          std::fprintf(stderr, "prodigy neuron container %s cpuset partition invalid after restoring %s: %s\n",
                       container->name.c_str(), previous.c_str(), restored.c_str());
        }
        if (failureReport)
        {
          failureReport->snprintf<"container CPU partition {} is invalid: {}"_ctv>(cpuset, String(partition.c_str()));
        }
        return false;
      }
    }
    close(sliceFD);

    if (targetCores > currentCores)
    {
      for (uint16_t index = currentCores; index < targetCores; index++)
      {
        container->lcores[index] = uint16_t(lowCore + index);
      }
    }

    for (uint16_t index = 0; index < targetCores; index++)
    {
      thisNeuron->lcores[container->lcores[index]] = targetCores;
    }

    for (uint16_t index = targetCores; index < currentCores; index++)
    {
      thisNeuron->lcores[container->lcores[index]] = 0;
    }

    return true;
  }

  // The background child's limit is a share of the container's, so it moves
  // with every container memory change; backgroundPercent names the share the
  // caller is moving to (UINT32_MAX keeps the plan's).
  static bool applyContainerMemoryTarget(Container *container, uint32_t targetMemoryMB, String *failureReport = nullptr,
                                         uint32_t backgroundPercent = UINT32_MAX)
  {
    if (targetMemoryMB == 0)
    {
      if (failureReport)
      {
        failureReport->assign("target memory must be positive"_ctv);
      }
      return false;
    }

    int sliceFD = -1;
    if (openContainerSliceFD(container, sliceFD) == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to open container cgroup slice"_ctv);
      }
      return false;
    }

    if (backgroundPercent == UINT32_MAX) backgroundPercent = container->plan.config.backgroundChildMemoryPercent;
    const char *failure = prodigyApplyContainerMemoryWithBackgroundChildAt(
        sliceFD, container->backgroundChildCgroup, targetMemoryMB, backgroundPercent, container->plan.memoryMB());
    close(sliceFD);
    if (failure != nullptr && failureReport)
      failureReport->assign(reinterpret_cast<const uint8_t *>(failure), strlen(failure));
    return failure == nullptr;
  }

  static bool applyContainerResourceTargets(Container *container, uint16_t targetCores, uint32_t targetMemoryMB, uint32_t targetStorageMB, String *failureReport = nullptr)
  {
    if (targetStorageMB == 0)
    {
      if (failureReport)
      {
        failureReport->assign("target storage must be positive"_ctv);
      }
      return false;
    }

    const uint16_t oldCores = uint16_t(container->plan.config.nLogicalCores);
    if (applyContainerCPUCoreTarget(container, oldCores, targetCores, failureReport) == false)
    {
      return false;
    }

    // Storage growth is retriable. Finish it before changing the memory cap
    // so a failed storage change cannot force a running cgroup back down.
    if (resizeContainerStorage(container, targetStorageMB, failureReport) == false)
    {
      String rollbackFailure;
      (void)applyContainerCPUCoreTarget(container, targetCores, oldCores, &rollbackFailure);
      return false;
    }

    if (applyContainerMemoryTarget(container, targetMemoryMB, failureReport) == false)
    {
      String rollbackFailure;
      (void)applyContainerCPUCoreTarget(container, targetCores, oldCores, &rollbackFailure);
      return false;
    }

    applicationApplyCPUCoreTarget(container->plan.config, targetCores);
    container->plan.config.memoryMB = targetMemoryMB;
    container->plan.config.storageMB = targetStorageMB;
    return true;
  }

  static bool retainsRootfsLocalStorageForHandoff(const Container *container, const String& containersRoot = ContainerStoreRoot::containers())
  {
    if (container == nullptr || container->plan.config.storageMB == 0 || container->deleteStorageOnCleanUp ||
        (container->artifactRootPath.size() == 0 && ContainerStoreRoot::validEntryName(container->name) == false))
    {
      return false;
    }
    const auto artifact = container->artifactRootPath.size() > 0
                              ? prodigyFilesystemPathFromString(container->artifactRootPath)
                              : prodigyFilesystemPathFromString(containersRoot) / prodigyFilesystemPathFromString(container->name);
    // Re-adopted running containers may not yet have reconstructed path fields.
    std::filesystem::path root = container->rootfsPath.size() > 0
                                     ? prodigyFilesystemPathFromString(container->rootfsPath)
                                     : artifact / "rootfs";
    std::error_code error;
    auto status = std::filesystem::symlink_status(root / "storage", error);
    if (error == std::errc::no_such_file_or_directory ||
        (error.value() == 0 && std::filesystem::exists(status) == false))
    {
      return false;
    }
    // An uncertain or non-directory owner cannot be discarded as empty.
    if (error || std::filesystem::is_directory(status) == false)
    {
      return true;
    }
    bool empty = std::filesystem::is_empty(root / "storage", error);
    return error || empty == false;
  }

  static bool replacementPredecessorReady(const Container *predecessor, const ContainerPlan& successor,
                                          String *failureReport = nullptr)
  {
    if (predecessor == nullptr || predecessor->pid <= 0 || !predecessor->waitidPending ||
        predecessor->killedOnPurpose || predecessor->resumeAfterShutdown != nullptr ||
        predecessor->plan.uuid == successor.uuid ||
        predecessor->plan.config.applicationID != successor.config.applicationID ||
        predecessor->plan.config.type == ApplicationType::task)
    {
      if (failureReport) failureReport->assign("replacement requires the identified live predecessor with an unclaimed exit wait"_ctv);
      return false;
    }
    return true;
  }

  // Materialized recovery may name a predecessor after waitid observed its
  // crash, while its ordinary restart timer still owns backoff.  This is not
  // a live replacement: the normal stop coroutine retains its wait instead.
  static bool crashBackoffReplacementPredecessorReady(const Container *predecessor, const ContainerPlan& successor,
                                                      String *failureReport = nullptr)
  {
    if (predecessor == nullptr || predecessor->pid <= 0 || predecessor->waitidPending ||
        predecessor->infop.si_pid != predecessor->pid || predecessor->infop.si_pid <= 0 ||
        predecessor->cgroup < 0 || predecessor->restartTimer == nullptr || predecessor->killedOnPurpose ||
        predecessor->pendingDestroy || predecessor->resumeAfterShutdown != nullptr ||
        predecessor->plan.uuid == successor.uuid ||
        predecessor->plan.config.applicationID != successor.config.applicationID ||
        predecessor->plan.config.type == ApplicationType::task)
    {
      if (failureReport) failureReport->assign("replacement requires the identified observed crash-backoff predecessor"_ctv);
      return false;
    }
    return true;
  }

  static bool observedCrashBackoffPredecessorCgroupIsEmpty(const Container *predecessor,
                                                           String *failureReport = nullptr)
  {
    if (predecessor == nullptr || predecessor->cgroup < 0)
    {
      if (failureReport) failureReport->assign("observed crash-backoff predecessor has no cgroup owner"_ctv);
      return false;
    }
    String events;
    Filesystem::openReadAtClose(predecessor->cgroup, "cgroup.events"_ctv, events);
    if (std::string_view(reinterpret_cast<const char *>(events.data()), events.size()).find("populated 0\n") == std::string_view::npos)
    {
      if (failureReport) failureReport->assign("observed crash-backoff predecessor cgroup is not empty"_ctv);
      return false;
    }
    return true;
  }

  // A replacement continuation finishes its wait while co_consume is still
  // inspecting this stack. Retire it after the outermost consumer returns,
  // using the same ownership rule as the deployment drain continuation.
  class ReplacementWaitStack final : public CoroutineStack
  {
    uint32_t consumers = 0;
    bool finished = false;
#ifdef PRODIGY_TEST_REPLACEMENT_WAIT_LIFETIME
    bool *retirementObserved = nullptr;
#endif

  public:

#ifdef PRODIGY_TEST_REPLACEMENT_WAIT_LIFETIME
    explicit ReplacementWaitStack(bool *retired = nullptr, bool * = nullptr)
      : retirementObserved(retired)
    {
    }

    ~ReplacementWaitStack()
    {
      if (retirementObserved) *retirementObserved = true;
    }
#endif

    void co_consume(void) override
    {
      ++consumers;
      CoroutineStack::co_consume();
      --consumers;
      if (finished && consumers == 0)
      {
        delete this;
      }
    }

    void finish(void)
    {
      finished = true;
      if (consumers == 0)
      {
        delete this;
      }
    }
  };

  // A predecessor's storage passes on only when no process remains anywhere
  // in its slice: besides the main process's leaf, an isolated or background
  // child could still hold the payload. The leaf fd's parent is the slice.
  // Returns false when the state cannot be read.
  static bool readPredecessorSlicePopulated(const Container *predecessor, bool& populated)
  {
    const int slice = openat(predecessor->cgroup, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (slice < 0) return false;
    const bool read = prodigyCgroupPopulatedAt(slice, populated);
    close(slice);
    return read;
  }

  // The predecessor's main process has exited; whatever it left in the slice
  // (a child in an isolated or the background cgroup) dies before a handoff.
  static void killPredecessorSliceSurvivors(const Container *predecessor)
  {
    const int slice = openat(predecessor->cgroup, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (slice < 0) return;
    (void)prodigyKillCgroupTreeAt(slice);
    close(slice);
  }

  // The leader can have exited while a descendant is still releasing its
  // cgroup membership.  Keep the final empty-cgroup guard authoritative, but
  // give that membership a short Ring-driven drain window before rejecting a
  // storage handoff.
  static void waitForPredecessorCgroupDrain(Container *predecessor,
                                            CoroutineStack *coro,
                                            bool& drained,
                                            String *failureReport = nullptr,
                                            uint64_t maximumWaitUs = 1'000'000,
                                            uint64_t pollWaitUs = 20'000,
                                            ProdigyHostDelayOperation::Submission delaySubmission = ProdigyHostDelayOperation::submission())
  {
    drained = false;
    if (predecessor == nullptr || predecessor->cgroup < 0 || coro == nullptr ||
        maximumWaitUs == 0 || pollWaitUs == 0)
    {
      if (failureReport) failureReport->assign("legacy storage handoff requires a cgroup drain owner"_ctv);
      co_return;
    }

    uint64_t waitedUs = 0;
    for (;;)
    {
      bool populated = true;
      if (readPredecessorSlicePopulated(predecessor, populated) == false)
      {
        if (failureReport) failureReport->assign("legacy storage handoff could not read predecessor cgroup state"_ctv);
        co_return;
      }
      if (populated == false)
      {
        drained = true;
        co_return;
      }
      // A process forked during one pass dies in the next.
      killPredecessorSliceSurvivors(predecessor);
      if (waitedUs >= maximumWaitUs)
      {
        if (failureReport) failureReport->assign("legacy storage handoff predecessor cgroup did not drain before deadline"_ctv);
        co_return;
      }

      const uint64_t delayUs = std::min(pollWaitUs, maximumWaitUs - waitedUs);
      ProdigyHostDelayOperation delay(delaySubmission, *coro);
      if (delay.scheduleUs(delayUs) == false)
      {
        if (failureReport) failureReport->assign("legacy storage handoff could not schedule cgroup drain wait"_ctv);
        co_return;
      }
      if (delay.mustSuspend())
      {
        co_await coro->suspend();
      }
      if (delay.takeCompletion() == false)
      {
        if (failureReport) failureReport->assign("legacy storage handoff cgroup drain wait was canceled"_ctv);
        co_return;
      }
      waitedUs += delayUs;
    }
  }

  // Mark before cancelling: a timeout or close CQE already queued must see
  // that the replacement owns retirement and must not restart the old process.
  static bool claimCrashBackoffReplacementPredecessor(Container *predecessor, const ContainerPlan& successor,
                                                       String *failureReport = nullptr)
  {
    if (crashBackoffReplacementPredecessorReady(predecessor, successor, failureReport) == false ||
        observedCrashBackoffPredecessorCgroupIsEmpty(predecessor, failureReport) == false)
    {
      return false;
    }
    TimeoutPacket *restartTimer = predecessor->restartTimer;
    predecessor->killedOnPurpose = true;
    predecessor->restartAfterClose = false;
    predecessor->restartTimer = nullptr;
    Ring::queueCancelTimeout(restartTimer);
    return true;
  }

  // A dead predecessor has no /proc root to compare.  Select only the backend
  // recorded on the retained Container; path inference is not ownership proof.
  static bool selectObservedCrashBackoffStorage(
      const Container *predecessor,
      const ContainerPlan& successor,
      String& directPayload,
      struct stat& directIdentity,
      bool& renameLoopArtifacts,
      String *failureReport = nullptr)
  {
    auto fail = [&](const char *message) {
      if (failureReport) failureReport->assign(message);
      return false;
    };
    directPayload.clear();
    directIdentity = {};
    renameLoopArtifacts = false;
    if (predecessor == nullptr || predecessor->plan.config.storageMB == 0) return predecessor != nullptr;
    if (predecessor->storagePayloadPath.size() == 0 || predecessor->storageRootPath.size() == 0)
      return fail("observed crash-backoff predecessor has no recorded storage backend");

    String expectedRoot;
    prodigyContainerStorageRootPathForName(predecessor->name, expectedRoot);
    if (predecessor->storageRootPath.equals(expectedRoot) == false)
      return fail("observed crash-backoff predecessor storage root is not canonical");

    if (predecessor->storageUsesLoopFilesystem)
    {
      String expectedPayload;
      prodigyContainerStoragePayloadPathForName(predecessor->name, expectedPayload);
      if (predecessor->storagePayloadPath.equals(expectedPayload) == false || predecessor->storageLoopDevices.empty())
        return fail("observed crash-backoff loop storage is incomplete or non-canonical");
      struct stat root = {}, payload = {};
      const auto storageRoot = prodigyFilesystemPathFromString(predecessor->storageRootPath);
      const auto storagePayload = prodigyFilesystemPathFromString(predecessor->storagePayloadPath);
      if (lstat(storageRoot.c_str(), &root) != 0 || !S_ISDIR(root.st_mode) ||
          lstat(storagePayload.c_str(), &payload) != 0 || !S_ISDIR(payload.st_mode))
        return fail("observed crash-backoff loop storage is unavailable");
      Vector<String> configuredMountPaths;
      collectConfiguredContainerStorageMountPaths(configuredMountPaths);
      for (const Container::StorageLoopDevice& device : predecessor->storageLoopDevices)
      {
        bool configured = false;
        for (const String& mountPath : configuredMountPaths)
        {
          String expectedBacking;
          prodigyContainerStorageBackingFilePathForMount(mountPath, predecessor->name, expectedBacking);
          configured |= device.backingFilePath.equals(expectedBacking);
        }
        struct stat backing = {};
        const auto backingPath = prodigyFilesystemPathFromString(device.backingFilePath);
        if (device.backingFilePath.size() == 0 || device.sizeMB == 0 || !configured ||
            lstat(backingPath.c_str(), &backing) != 0 || !S_ISREG(backing.st_mode))
          return fail("observed crash-backoff loop storage backing identity is unavailable");
      }
      renameLoopArtifacts = true;
      return true;
    }

    const auto directPath = prodigyFilesystemPathFromString(predecessor->storagePayloadPath);
    if (predecessor->storagePayloadPath.equals(expectedRoot) == false ||
        lstat(directPath.c_str(), &directIdentity) != 0 || !S_ISDIR(directIdentity.st_mode))
      return fail("observed crash-backoff direct storage payload is unavailable or non-canonical");
    String successorName;
    successorName.assignItoa(successor.uuid);
    Vector<ProdigyContainerStorageDevicePlan> devices;
    if (successor.config.storageMB == 0 ||
        collectEligibleStorageDevicePlans(successorName, successor.config.storageMB, devices) == false || !devices.empty())
      return fail("observed crash-backoff direct storage requires the existing no-device backend");
    directPayload.assign(predecessor->storagePayloadPath);
    return true;
  }

  // Shared by legacy rootfs-local and direct no-device storage. Called only
  // after the lifecycle wait has observed the predecessor exit.
  // A reflink is mandatory: HSE files can be multi-terabyte sparse files while
  // consuming only kilobytes. Never silently fall back to a dense copy.
  static bool stageQuiescedLegacyStorage(
      Container *predecessor,
      const ContainerPlan& successor,
      const String& sourcePath,
      const struct stat& sourceIdentity,
      String& stagedPayload,
      String *failureReport = nullptr,
      const String& handoffRoot = ContainerStoreRoot::containersPath(".storage-handoffs"))
  {
    auto fail = [&](const char *message) {
      if (failureReport) failureReport->assign(message);
      return false;
    };
    if (predecessor == nullptr || predecessor->waitidPending ||
        predecessor->infop.si_pid != predecessor->pid ||
        predecessor->infop.si_pid <= 0 || predecessor->killedOnPurpose == false ||
        predecessor->cgroup < 0)
    {
      return fail("legacy storage handoff requires an observed lifecycle exit");
    }
    bool populated = true;
    if (readPredecessorSlicePopulated(predecessor, populated) == false || populated)
    {
      return fail("legacy storage handoff requires an empty predecessor cgroup");
    }
    return stageQuiescedStorageCopy(predecessor->plan.uuid, predecessor->pid,
        predecessor->infop.si_code, predecessor->infop.si_status, successor,
        sourcePath, sourceIdentity, stagedPayload, failureReport, handoffRoot);
  }

  // The same handoff with the copy on the artifact worker: its reflink,
  // metadata walk and fsyncs grow with the predecessor's tree. The exit and
  // cgroup proofs stay on Ring; the worker sees only values.
  static ProdigyHostTask<bool> stageQuiescedLegacyStorageOnWorker(
      Container *predecessor, const ContainerPlan& successor, const String& sourcePath,
      const struct stat& sourceIdentity, String& stagedPayload, String *failureReport)
  {
    if (predecessor == nullptr || predecessor->waitidPending ||
        predecessor->infop.si_pid != predecessor->pid ||
        predecessor->infop.si_pid <= 0 || predecessor->killedOnPurpose == false ||
        predecessor->cgroup < 0)
    {
      if (failureReport) failureReport->assign("legacy storage handoff requires an observed lifecycle exit"_ctv);
      co_return false;
    }
    bool populated = true;
    if (readPredecessorSlicePopulated(predecessor, populated) == false || populated)
    {
      if (failureReport) failureReport->assign("legacy storage handoff requires an empty predecessor cgroup"_ctv);
      co_return false;
    }
    struct Copy {
      uint128_t uuid;
      pid_t pid;
      int code;
      int status;
      ContainerPlan successor;
      String source;
      struct stat identity;
      String staged;
    };
    auto copy = std::make_shared<Copy>(Copy {predecessor->plan.uuid, predecessor->pid,
        predecessor->infop.si_code, predecessor->infop.si_status, successor, sourcePath, sourceIdentity, {}});
    const bool staged = co_await runStorageStepOnWorker(
        [copy](String *stepFailure) {
          return stageQuiescedStorageCopy(copy->uuid, copy->pid, copy->code, copy->status, copy->successor,
                                          copy->source, copy->identity, copy->staged, stepFailure);
        }, failureReport);
    if (staged) stagedPayload = std::move(copy->staged);
    co_return staged;
  }

  // Both a freshly observed exit and a sealed retained handoff use this one
  // reflink/ownership/durability owner. Callers must prove quiescence first.
  static bool stageQuiescedStorageCopy(
      uint128_t sourceUUID, pid_t sourcePID, int terminationCode, int terminationStatus,
      const ContainerPlan& successor, const String& sourcePath,
      const struct stat& sourceIdentity, String& stagedPayload,
      String *failureReport = nullptr,
      const String& handoffRoot = ContainerStoreRoot::containersPath(".storage-handoffs"))
  {
    auto fail = [&](const char *message) {
      if (failureReport) failureReport->assign(message);
      return false;
    };
    struct stat current = {};
    String source = sourcePath;
    if (lstat(source.c_str(), &current) != 0 || S_ISDIR(current.st_mode) == false ||
        current.st_dev != sourceIdentity.st_dev || current.st_ino != sourceIdentity.st_ino ||
        current.st_uid != sourceIdentity.st_uid || current.st_gid != sourceIdentity.st_gid)
    {
      return fail("legacy storage source identity changed after lifecycle exit");
    }
    uint32_t userID = 0, executionID = 0;
    if (prodigyDeriveContainerHostIDs(successor, userID, executionID) == false)
    {
      return fail("legacy storage successor identity is invalid");
    }
    String owner;
    owner.snprintf<"{}/{itoa}-{itoa}"_ctv>(handoffRoot, sourceUUID, successor.uuid);
    String payload;
    payload.snprintf<"{}/payload"_ctv>(owner);
    if (ensureDirectoryTree(prodigyFilesystemPathFromString(handoffRoot), failureReport) == false ||
        mkdir(owner.c_str(), 0700) != 0)
    {
      return fail("legacy storage handoff owner already exists or cannot be created");
    }

    // Reject ambiguous entries before invoking the existing host command owner.
    // Only the dead predecessor's single-identity regular-file tree is imported.
    const auto sourceRoot = prodigyFilesystemPathFromString(source);
    std::vector<std::filesystem::path> entries = {sourceRoot};
    std::error_code error;
    for (std::filesystem::recursive_directory_iterator it(sourceRoot, error), end; it != end && !error; it.increment(error))
    {
      if (it.depth() > 32 || entries.size() >= 100'000)
        return fail("legacy storage tree exceeds the bounded handoff contract");
      entries.push_back(it->path());
    }
    if (error) return fail("legacy storage source tree could not be enumerated");
    for (const auto& entry : entries)
    {
      struct stat metadata = {};
      if (lstat(entry.c_str(), &metadata) != 0 ||
          (!S_ISREG(metadata.st_mode) && !S_ISDIR(metadata.st_mode)) ||
          (metadata.st_mode & 07000) != 0 ||
          metadata.st_uid != sourceIdentity.st_uid || metadata.st_gid != sourceIdentity.st_gid ||
          metadata.st_dev != sourceIdentity.st_dev)
        return fail("legacy storage contains an unsupported owner, mount or entry");
    }
    std::vector<char *> argv = {
        (char *)"timeout", (char *)"--signal=TERM", (char *)"--kill-after=5s", (char *)"120s",
        (char *)"cp", (char *)"--archive", (char *)"--reflink=always", (char *)"--no-target-directory",
        (char *)"--", (char *)source.c_str(), (char *)payload.c_str(), nullptr};
    if (runExternalCommand("legacy_storage_reflink", "timeout", argv, nullptr, failureReport) == false)
      return false;

    uint64_t files = 0, logicalBytes = 0;
    // Children are checked and synced before their containing directories.
    for (auto it = entries.rbegin(); it != entries.rend(); ++it)
    {
      auto relative = it->lexically_relative(sourceRoot);
      auto destination = prodigyFilesystemPathFromString(payload) / relative;
      struct stat original = {}, copied = {};
      if (lstat(it->c_str(), &original) != 0 || lstat(destination.c_str(), &copied) != 0 ||
          (original.st_mode & 07777) != (copied.st_mode & 07777) ||
          (original.st_mode & S_IFMT) != (copied.st_mode & S_IFMT) ||
          (S_ISREG(original.st_mode) && original.st_size != copied.st_size))
        return fail("legacy storage clone metadata does not match its source");
      int descriptor = open(destination.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW |
                                                (S_ISDIR(copied.st_mode) ? O_DIRECTORY : 0));
      if (descriptor < 0) return fail("legacy storage clone could not be opened for verification");
      bool ready = fchown(descriptor, executionID, executionID) == 0 &&
                   fchmod(descriptor, original.st_mode & 0777) == 0 && fsync(descriptor) == 0;
      close(descriptor);
      if (!ready) return fail("legacy storage clone ownership or durability failed");
      if (S_ISREG(original.st_mode)) { ++files; logicalBytes += uint64_t(original.st_size); }
    }
    String receipt;
    receipt.snprintf<"sourceUUID={itoa}\nsuccessorUUID={itoa}\nsourcePID={itoa}\nsourceDevice={itoa}\nsourceInode={itoa}\nsourceUID={itoa}\nsourceGID={itoa}\ntargetUID={itoa}\nfiles={itoa}\nlogicalBytes={itoa}\nterminationCode={itoa}\nterminationStatus={itoa}\nmethod=reflink-always\nsourceRetained=true\nlogicalReadback=pending\n"_ctv>(
        sourceUUID, successor.uuid, uint64_t(sourcePID),
        uint64_t(sourceIdentity.st_dev), uint64_t(sourceIdentity.st_ino),
        uint64_t(sourceIdentity.st_uid), uint64_t(sourceIdentity.st_gid), uint64_t(executionID), files, logicalBytes,
        uint64_t(terminationCode), uint64_t(terminationStatus));
    if (writeFailureArtifactTextFile(prodigyFilesystemPathFromString(owner) / "capture.txt", receipt, failureReport) == false)
      return false;
    bool durable = true;
    for (String directory : {owner, handoffRoot})
    {
      int ownerFD = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      durable = ownerFD >= 0 && fsync(ownerFD) == 0 && durable;
      if (ownerFD >= 0) close(ownerFD);
    }
    if (!durable) return fail("legacy storage capture directory sync failed");
    stagedPayload.assign(payload);
    return true;
  }

  static bool cleanupFailedCreateArtifactRoot(Container *container, String *failureReport = nullptr)
  {
    if (container == nullptr || container->artifactRootPath.size() == 0)
    {
      return true;
    }

    // A replacement's storage may still be inside its original rootfs (older
    // runtimes could silently miss /storage). Keep the whole original owner,
    // not just the separately prepared backend, until handoff is verified.
    if (retainsRootfsLocalStorageForHandoff(container))
    {
      return true;
    }

    String artifactRootPath = {};
    artifactRootPath.assign(container->artifactRootPath);
    container->artifactRootPath.clear();
    container->rootfsPath.clear();
    (void)failureReport;
    retireContainerArtifactTree(artifactRootPath);
    return true;
  }

  static void queueQuarantinedContainerNetworkRetry(void)
  {
    if (thisNeuron == nullptr || thisNeuron->containerNetworkCleanupTickQueued)
    {
      return;
    }
    uint64_t retryDelayMs = ProdigyContainerDeviceMapCoordinator::slowRecoveryDelayMs;
    bool retained = false;
    for (const auto& [uuid, container] : thisNeuron->quarantinedContainerNetworks)
    {
      if (container)
      {
        retained = true;
        retryDelayMs = std::min(retryDelayMs,
                                ProdigyContainerDeviceMapCoordinator::recoveryDelayMs(container->networkCleanupAttempts));
      }
    }
    if (retained == false)
    {
      return;
    }

    thisNeuron->containerNetworkCleanupTick.clear();
    thisNeuron->containerNetworkCleanupTick.flags = uint64_t(NeuronTimeoutFlags::networkCleanup);
    thisNeuron->containerNetworkCleanupTick.originator = thisNeuron;
    thisNeuron->containerNetworkCleanupTick.setTimeoutMs(retryDelayMs);
    Ring::queueTimeout(&thisNeuron->containerNetworkCleanupTick);
    thisNeuron->containerNetworkCleanupTickQueued = true;
  }

  static void retainQuarantinedContainerNetwork(Container *container)
  {
    if (container == nullptr || thisNeuron == nullptr || container->networkQuarantineRetained)
    {
      return;
    }
    auto existing = thisNeuron->quarantinedContainerNetworks.find(container->plan.uuid);
    if (existing != thisNeuron->quarantinedContainerNetworks.end() && existing->second != container)
    {
      basics_log("container network quarantine identity collision uuid=%llu\n",
                 (unsigned long long)container->plan.uuid);
      std::abort();
    }
    thisNeuron->quarantinedContainerNetworks.insert_or_assign(container->plan.uuid, container);
    container->networkQuarantineRetained = true;
    queueQuarantinedContainerNetworkRetry();
  }

  static void cleanupContainerAfterFailedCreate(Container *container, bool preserveExistingArtifactRoot = false,
                                                bool releaseAllocatedCores = true)
  {
    if (container == nullptr)
    {
      return;
    }

    if (container->resourceDeltaTimer)
    {
      Ring::queueCancelTimeout(container->resourceDeltaTimer);
      container->resourceDeltaTimer = nullptr;
    }
    if (container->restartTimer)
    {
      Ring::queueCancelTimeout(container->restartTimer);
      container->restartTimer = nullptr;
    }
    container->resourceDeltaMode = Container::ResourceDeltaMode::none;

    if (releaseAllocatedCores) releaseIsolatedCores(container);

    if (container->netdevs.areActive() || container->deviceMapReserved)
    {
      (void)container->cleanupNetwork();
    }

    if (thisNeuron != nullptr)
    {
      auto it = thisNeuron->containers.find(container->plan.uuid);
      if (it != thisNeuron->containers.end() && it->second == container)
      {
        thisNeuron->popContainer(container);
      }
    }
    // The container is deleted below; it must not leave a registered slot.
    releaseUnpublishedContainerSocket(container);

    if (container->pidfd > 0)
    {
      close(container->pidfd);
      container->pidfd = -1;
    }
    if (container->cgroup >= 0)
    {
      close(container->cgroup);
      container->cgroup = -1;
    }
    for (int fd : container->isolatedChildCgroups)
    {
      if (fd >= 0)
      {
        close(fd);
      }
    }
    container->isolatedChildCgroups.clear();
    if (container->backgroundChildCgroup >= 0)
    {
      close(container->backgroundChildCgroup);
      container->backgroundChildCgroup = -1;
    }
    // destroy cgroup tree
    (void)removeContainerCgroupTree(container);
    cleanupContainerNeuronListener(container);

    // Best-effort external teardown (btrfs/cgroup shell calls) used to be skipped here.
    // Loop-backed storage leaves mounted filesystems and loop devices behind if we do nothing,
    // so this path now tears down only the explicit storage backend state we created.
    teardownContainerStorage(container);

    String failedArtifactRootPath = {};
    failedArtifactRootPath.assign(container->artifactRootPath);
    String artifactCleanupFailure = {};
    if (preserveExistingArtifactRoot == false &&
        cleanupFailedCreateArtifactRoot(container, &artifactCleanupFailure) == false)
    {
      basics_log("cleanupContainerAfterFailedCreate artifact cleanup failed uuid=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 failedArtifactRootPath.c_str(),
                 artifactCleanupFailure.c_str());
    }

    ContainerRegistry::pop(container);
    if (container->networkCleanupPending)
    {
      retainQuarantinedContainerNetwork(container);
    }
    else
    {
      deleteContainerWhenStorageIdle(container);
    }
  }

  // Only the unpublished object's filesystem and launch metadata belong to
  // this worker stage. Neuron maps, core leases, cgroups and cleanup stay on Ring.
  // Admission for one more image grant on /containers. Every image root
  // directly under it stays charged at its full quota until it is destroyed,
  // including a staged in-place root beside its live predecessor. Free space
  // must back every unused grant plus the new one.
  static bool artifactReceiveCapacity(int pool, uint64_t next, String *error, uint64_t candidate = 0)
  {
    auto fail = [&](const char *message) { return ProdigyStorageOwnership::fail(error, message); };
    struct stat owner = {};
    if (fstat(pool, &owner) || !next) return fail("receive requires a quota-backed /containers");
    const uint64_t parentID = ProdigyStorageOwnership::subvolumeID(pool);
    uint64_t committed = 0, unused = 0, written = 0;
    Vector<String> entries;
    // listDirectoryEntriesAt duplicates the file description. Each sweep
    // must begin at the start, including the pre-publication recheck.
    ProdigyBundleArtifactFD scan;
    scan = openat(pool, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (!parentID || !ProdigyReceive::listDirectoryEntriesAt(scan, entries, error)) return false;
    for (auto& entry : entries)
    {
      struct stat image = {};
      if (fstatat(pool, entry.c_str(), &image, AT_SYMLINK_NOFOLLOW) || !S_ISDIR(image.st_mode) ||
          image.st_ino != BTRFS_FIRST_FREE_OBJECTID) continue;
      ProdigyBundleArtifactFD root;
      root = openat(pool, entry.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      struct btrfs_ioctl_get_subvol_info_args volume = {};
      if (root < 0 || ioctl(root, BTRFS_IOC_GET_SUBVOL_INFO, &volume) < 0)
        return fail("receive cannot identify an image under /containers");
      // A mount or a subvolume elsewhere is not an image grant here.
      if (volume.parent_id != parentID || volume.dirid != owner.st_ino || volume.treeid == candidate) continue;
      struct btrfs_qgroup_limit_item limit = {};
      struct btrfs_qgroup_info_item info = {};
      const uint64_t used = ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, volume.treeid, info) ? 0 : le64toh(info.rfer);
      // An image published before simple quotas has no grant; charge what it holds.
      const bool limited = !ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_LIMIT_KEY, volume.treeid, limit) &&
                           (le64toh(limit.flags) & BTRFS_QGROUP_LIMIT_MAX_RFER) && le64toh(limit.max_rfer);
      const uint64_t grant = limited ? std::max(le64toh(limit.max_rfer), used) : used;
      if (grant > UINT64_MAX - committed) return fail("invalid image grant");
      committed += grant;
      unused += grant - used;
    }
    if (candidate)
    {
      struct btrfs_qgroup_info_item info = {};
      if (ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, candidate, info))
        return fail("candidate image accounting unavailable");
      written = le64toh(info.rfer);
    }
    struct statvfs fs = {};
    if (fstatvfs(pool, &fs) || !fs.f_frsize || fs.f_blocks > UINT64_MAX / fs.f_frsize || fs.f_bavail > fs.f_blocks ||
        !prodigyArtifactReceiveFits(uint64_t(fs.f_blocks) * fs.f_frsize, uint64_t(fs.f_bavail) * fs.f_frsize,
                                    committed, unused, next, written))
      return fail("insufficient /containers space for the image grant");
    return true;
  }

  static constexpr int64_t imageReceiveIdleTimeoutMs = 120'000;
  static constexpr int64_t imageReceiveTimeoutMs = 30 * 60'000;
  static constexpr int64_t externalCommandTimeoutMs = 120'000;
  // How long the Ring waits for a cloned container child's first startup
  // handshake byte (it is written after a few syscalls, normally in well under
  // a millisecond).
  static constexpr int64_t containerStartupHandshakeTimeoutMs = 10'000;
  // Each file a failed container leaves (its logs included) is retained up to
  // its last 4 MiB.
  static constexpr uint64_t failedContainerArtifactMaximumBytes = 4ull * 1024 * 1024;

  // Reap a child within the deadline, killing it once the deadline passes.
  static bool waitBoundedChild(pid_t pid, int& status, int64_t deadlineMs)
  {
    status = 0;
    if (pid <= 0) return false;
    bool killed = false;
    while (true)
    {
      const pid_t waited = waitpid(pid, &status, WNOHANG);
      if (waited == pid) return !killed && WIFEXITED(status) && WEXITSTATUS(status) == 0;
      if (waited < 0 && errno != EINTR) return false;
      if (!killed && Time::now<TimeResolution::ms>() >= deadlineMs)
      {
        (void)prodigySignalProcess(pid, SIGKILL);
        killed = true;
      }
      usleep(killed ? 1'000 : 10'000);
    }
  }

  // zstd -d | Neuron | btrfs receive. The relay counts every decompressed
  // byte and stops both children once the stream exceeds the grant, so an
  // image can never write more than its filesystemMB before it is limited.
  // Both children keep the store descriptor, and with it the receive lock.
  static bool receiveCappedImageStream(int payload, const String& workspace, uint64_t cap, int store, String *failure,
                                       int64_t idleMs = imageReceiveIdleTimeoutMs, int64_t overallMs = imageReceiveTimeoutMs)
  {
    auto fail = [&](const char *message) { return ProdigyStorageOwnership::fail(failure, message); };
    int decompressed[2] = {-1, -1}, received[2] = {-1, -1};
    if (pipe2(decompressed, O_CLOEXEC)) return fail("could not create the image decompression pipe");
    if (pipe2(received, O_CLOEXEC))
    {
      close(decompressed[0]);
      close(decompressed[1]);
      return fail("could not create the image receive pipe");
    }
    String target;
    target.assign(workspace);
    auto spawn = [&](pid_t& pid, const char *program, char *const argv[], int input, int output) {
      posix_spawn_file_actions_t actions;
      posix_spawn_file_actions_init(&actions);
      int rc = posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO);
      if (!rc && output >= 0) rc = posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO);
      if (!rc) rc = posix_spawn_file_actions_adddup2(&actions, store, store);
      if (!rc) rc = posix_spawnp(&pid, program, &actions, nullptr, argv, environ);
      posix_spawn_file_actions_destroy(&actions);
      if (rc) pid = -1;
      return rc == 0;
    };
    pid_t receiver = -1, decompressor = -1;
    char *const receiveArgs[] = {(char *)"btrfs", (char *)"receive", (char *)target.c_str(), nullptr};
    char *const zstdArgs[] = {(char *)"zstd", (char *)"-d", (char *)"-c", (char *)"-q", nullptr};
    const bool spawned = spawn(receiver, "btrfs", receiveArgs, received[0], -1) &&
                         spawn(decompressor, "zstd", zstdArgs, payload, decompressed[1]);
    close(received[0]);
    close(decompressed[1]);

    // A receiver that exits early must surface as EPIPE, never SIGPIPE.
    sigset_t pipeSignal, previousMask;
    sigemptyset(&pipeSignal);
    sigaddset(&pipeSignal, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipeSignal, &previousMask);
    const int64_t started = Time::now<TimeResolution::ms>();
    int64_t progressed = started;
    uint64_t total = 0;
    const char *problem = spawned ? nullptr : "could not start the image receive pipeline";
    std::vector<uint8_t> buffer(1 << 20);
    size_t pending = 0, offset = 0;
    bool eof = false;
    while (!problem && !(eof && pending == offset))
    {
      const int64_t now = Time::now<TimeResolution::ms>();
      if (now - started > overallMs || now - progressed > idleMs)
      {
        problem = "image receive exceeded its time bound";
        break;
      }
      struct pollfd fds[1] = {};
      fds[0] = pending == offset ? pollfd{decompressed[0], POLLIN, 0} : pollfd{received[1], POLLOUT, 0};
      const int ready = poll(fds, 1, 1'000);
      if (ready < 0 && errno != EINTR) problem = "image receive poll failed";
      if (ready <= 0) continue;
      if (pending == offset)
      {
        const ssize_t count = read(decompressed[0], buffer.data(), buffer.size());
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count < 0) problem = "image decompression read failed";
        else if (count == 0) eof = true;
        else if (uint64_t(count) > cap - std::min(cap, total)) problem = "image stream exceeds its filesystemMB grant";
        else
        {
          total += uint64_t(count);
          pending = size_t(count);
          offset = 0;
          progressed = now;
        }
        continue;
      }
      const ssize_t count = write(received[1], buffer.data() + offset, pending - offset);
      if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
      if (count <= 0) problem = "btrfs receive stopped reading the image stream";
      else
      {
        offset += size_t(count);
        progressed = now;
        if (offset == pending) pending = offset = 0;
      }
    }
    close(received[1]);
    close(decompressed[0]);
    struct timespec immediate = {};
    while (sigtimedwait(&pipeSignal, nullptr, &immediate) == SIGPIPE) {}
    pthread_sigmask(SIG_SETMASK, &previousMask, nullptr);
    if (problem)
    {
      if (decompressor > 0) (void)prodigySignalProcess(decompressor, SIGKILL);
      if (receiver > 0) (void)prodigySignalProcess(receiver, SIGKILL);
    }
    int zstdStatus = 0, receiveStatus = 0;
    const int64_t deadline = Time::now<TimeResolution::ms>() + externalCommandTimeoutMs;
    const bool zstdOK = decompressor > 0 && waitBoundedChild(decompressor, zstdStatus, deadline);
    const bool receiveOK = receiver > 0 && waitBoundedChild(receiver, receiveStatus, deadline);
    if (problem) return fail(problem);
    if (!zstdOK || !receiveOK)
    {
      if (failure)
        failure->snprintf<"container image extraction failed: zstd_status={itoa} btrfs_receive_status={itoa}"_ctv>(
            uint64_t(uint32_t(zstdStatus)), uint64_t(uint32_t(receiveStatus)));
      return false;
    }
    return true;
  }

  static bool materializeContainerArtifact(Container *container, const String& compressedContainerPath, String *failure)
  {
    ProdigyBundleArtifactFD pool, store, extraction;
    uint128_t filesystem = 0;
    if (!openContainerQuotaRoot(pool, filesystem) || filesystem != containerQuotaFilesystem)
      return ProdigyStorageOwnership::fail(failure, "image receive requires /containers on Btrfs with simple quotas");
    store = openat(pool, "store", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    // Within the Neuron, the store lock is taken only on the one FIFO
    // artifact worker (here, destroyJournalLessInPlaceStage and
    // retireContainerInPlaceArtifact), so those never contend and a busy
    // lock means another process. A caller off that worker is the bug.
    if (store < 0) return ProdigyStorageOwnership::fail(failure, "receive workspace open failed");
    ProdigyReceive::ExclusiveLock storeLock(store);
    if (!storeLock) return ProdigyStorageOwnership::fail(failure, "receive workspace lock failed");
    String key;
    key.assignItoa(container->plan.config.deploymentID());
    String lockPath = containerExtractionLockPath(key);
    extraction = open(lockPath.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644);
    ProdigyReceive::ExclusiveLock extractionLock(extraction);
    if (!extractionLock)
      return ProdigyStorageOwnership::fail(failure, "image extraction already in progress");
    if (!ProdigyReceive::recover(store, failure)) return false;
    if (!artifactReceiveCapacity(pool, storageBytesForMB(container->plan.filesystemMB()), failure)) return false;
    ProdigyReceive::Intent intent;
    if (!ProdigyReceive::begin(store, intent, failure)) return false;
    // The same directory the store descriptor names: the quota root's store
    // below the containers root, not the app store root.
    String workspace = ContainerStoreRoot::containersPath("store");
    workspace.append('/');
    workspace.append(String(intent.name().c_str()));
    workspace.append("/workspace"_ctv);
    const bool completed = materializeInReceiveDirectory(container, compressedContainerPath, workspace, pool, store, failure);
    // A failed receive leaves its subvolume in the workspace; retire both.
    String retireFailure;
    if (!ProdigyReceive::finish(store, intent, &retireFailure))
    {
      if (completed && failure) failure->assign(retireFailure);
      return false;
    }
    return completed;
  }

  static bool materializeInReceiveDirectory(Container *container, const String& compressedContainerPath,
                                            String& receiveScratchPath, int pool, int store, String *failure)
  {
    const ContainerPlan& plan = container->plan;
    struct MaterializationPathCleanup {
      Container *container = nullptr;
      bool completed = false;

      ~MaterializationPathCleanup()
      {
        if (completed == false && container != nullptr)
        {
          container->artifactRootPath.clear();
          container->rootfsPath.clear();
        }
      }
    } materializationPathCleanup {container};
    const uint64_t grant = storageBytesForMB(plan.filesystemMB());

    // 1) verify and skip Prodigy blob contract header
    // 2) zstd -d -c <payload-fd> | byte cap | 3) btrfs receive <workspace>
    {
      int compressedPayloadFD = -1;
      String contractFailure = {};
      if (prodigyOpenContainerBlobPayloadAfterContractHeader(compressedContainerPath, compressedPayloadFD, &contractFailure) == false)
      {
        if (failure)
        {
          failure->assign(contractFailure);
        }
        basics_log("createContainer rejected container blob contract: %s\n", contractFailure.c_str());
        return false;
      }
      const bool received = receiveCappedImageStream(compressedPayloadFD, receiveScratchPath, grant, store, failure);
      close(compressedPayloadFD);
      if (!received)
      {
        basics_log("createContainer image extraction failed deploymentID=%llu reason=%s\n",
                   (unsigned long long)plan.config.deploymentID(), failure ? failure->c_str() : "");
        return false;
      }
    }

    String receivedSubvolumeName = {};
    String receivedSubvolumePath = {};
    String receiveScratchSelectionFailure = {};
    if (selectReceivedContainerArtifactFromScratch(
            receiveScratchPath,
            receivedSubvolumeName,
            receivedSubvolumePath,
            &receiveScratchSelectionFailure) == false)
    {
      if (failure)
      {
        failure->assign(receiveScratchSelectionFailure);
      }
      basics_log("createContainer receive scratch selection failed deploymentID=%llu scratch=%s reason=%s\n",
                 (unsigned long long)plan.config.deploymentID(),
                 receiveScratchPath.c_str(),
                 receiveScratchSelectionFailure.c_str());
      return false;
    }

    // The received image is the container's own writable root. Its simple
    // quota already charges every extent receive wrote; limit it to the grant
    // before anything else, including Neuron's own launch preparation, writes.
    ProdigyBundleArtifactFD image;
    image = open(receivedSubvolumePath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    uint64_t flags = 0;
    uint128_t imageFilesystem = 0;
    const uint64_t imageID = image < 0 ? 0 : ProdigyStorageOwnership::subvolumeID(image);
    struct btrfs_qgroup_info_item usage = {};
    if (imageID < BTRFS_FIRST_FREE_OBJECTID || !ProdigyStorageOwnership::filesystemID(image, imageFilesystem) ||
        imageFilesystem != containerQuotaFilesystem || ioctl(image, BTRFS_IOC_SUBVOL_GETFLAGS, &flags) ||
        !(flags & BTRFS_SUBVOL_RDONLY) || ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, imageID, usage) ||
        le64toh(usage.rfer) > grant)
      return ProdigyStorageOwnership::fail(failure, "received image is not a sealed subvolume within its filesystemMB grant");
    flags &= ~uint64_t(BTRFS_SUBVOL_RDONLY);
    if (ioctl(image, BTRFS_IOC_SUBVOL_SETFLAGS, &flags) || !ProdigyBtrfs::enforceSimpleLimit(image, grant, true))
      return ProdigyStorageOwnership::fail(failure, "could not make the received image writable within its filesystemMB quota");

    String artifactShapeFailure = {};
    if (validateContainerArtifactShape(receivedSubvolumePath, &artifactShapeFailure) == false)
    {
      if (failure)
      {
        failure->assign(artifactShapeFailure);
      }
      basics_log("createContainer artifact shape validation failed deploymentID=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)plan.config.deploymentID(),
                 receivedSubvolumePath.c_str(),
                 artifactShapeFailure.c_str());
      return false;
    }

    String artifactLimitFailure = {};
    if (validateContainerArtifactResourceLimits(
            receivedSubvolumePath,
            grant,
            maxContainerArtifactEntries,
            maxContainerArtifactRegularFileBytes,
            &artifactLimitFailure) == false)
    {
      if (failure)
      {
        failure->assign(artifactLimitFailure);
      }
      basics_log("createContainer artifact resource limits failed deploymentID=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)plan.config.deploymentID(),
                 receivedSubvolumePath.c_str(),
                 artifactLimitFailure.c_str());
      return false;
    }

    String pendingMarkerFailure = {};
    if (writeContainerCreatePendingMarker(receivedSubvolumePath, getpid(), &pendingMarkerFailure) == false)
    {
      if (failure)
      {
        failure->assign(pendingMarkerFailure);
      }
      basics_log("createContainer failed to create pending-create marker deploymentID=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)plan.config.deploymentID(),
                 receivedSubvolumePath.c_str(),
                 pendingMarkerFailure.c_str());
      return false;
    }

    container->artifactRootPath.assign(receivedSubvolumePath);
    container->rootfsPath.assign(receivedSubvolumePath);
    container->rootfsPath.append("/rootfs"_ctv);

    String launchMetadataFailure = {};
    if (loadContainerLaunchMetadata(container, &launchMetadataFailure) == false)
    {
      if (failure)
      {
        failure->assign(launchMetadataFailure);
      }
      basics_log("createContainer launch metadata load failed uuid=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 container->artifactRootPath.c_str(),
                 launchMetadataFailure.c_str());
      return false;
    }

    int rootfd = -1;
    String rootfsFailure = {};
    if (openVerifiedContainerRootfs(container, rootfd, &rootfsFailure) == false)
    {
      if (failure)
      {
        failure->assign(rootfsFailure.size() > 0 ? rootfsFailure : "container rootfs validation failed"_ctv);
      }
      basics_log("createContainer rootfs missing uuid=%llu rootfs=%s errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 container->rootfsPath.c_str(),
                 errno,
                 strerror(errno));
      if (rootfsFailure.size() > 0)
      {
        basics_log("createContainer rootfs validation failure uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   rootfsFailure.c_str());
      }
      return false;
    }

    if (assignContainerRootfsOwnership(rootfd, uid_t(container->userID), gid_t(container->userID), &rootfsFailure) == false)
    {
      if (failure)
      {
        failure->assign(rootfsFailure);
      }
      basics_log("createContainer rootfs chown failed uuid=%llu path=%s userID=%u reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 container->rootfsPath.c_str(),
                 unsigned(container->userID),
                 rootfsFailure.c_str());
      close(rootfd);
      return false;
    }

    if (validateContainerLaunchTargetsInRootfs(container, rootfd, &rootfsFailure) == false)
    {
      if (failure)
      {
        failure->assign(rootfsFailure);
      }
      basics_log("createContainer launch target validation failed uuid=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 receivedSubvolumePath.c_str(),
                 rootfsFailure.c_str());
      close(rootfd);
      return false;
    }

    if (prepareContainerRootFSMountTargets(container, rootfd, &rootfsFailure) == false)
    {
      if (failure)
      {
        failure->assign(rootfsFailure);
      }
      basics_log("createContainer mount target preparation failed uuid=%llu artifactRoot=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 receivedSubvolumePath.c_str(),
                 rootfsFailure.c_str());
      close(rootfd);
      return false;
    }

    close(rootfd);

    String finalArtifactRootPath = {};
    if (ContainerStoreRoot::containersEntry(container->name, finalArtifactRootPath, "artifact install") == false)
    {
      if (failure) failure->assign("container name is not a valid store entry"_ctv);
      return false;
    }
    bool artifactMoveUsedSnapshotFallback = false;
    String artifactMoveFailure = {};
    if (syncfs(image) || !artifactReceiveCapacity(pool, grant, failure, imageID)) return false;
    if (moveContainerArtifactSubvolumeIntoPlace(
            receivedSubvolumePath,
            finalArtifactRootPath,
            artifactMoveUsedSnapshotFallback,
            &artifactMoveFailure,
            true) == false)
    {
      if (failure)
      {
        failure->assign(artifactMoveFailure);
      }
      basics_log("createContainer subvolume move failed from %s to %s reason=%s\n",
                 receivedSubvolumePath.c_str(),
                 finalArtifactRootPath.c_str(),
                 artifactMoveFailure.c_str());
      return false;
    }

#if PRODIGY_DEBUG
    if (artifactMoveUsedSnapshotFallback)
    {
      basics_log("createContainer subvolume move used snapshot fallback from %s to %s\n",
                 receivedSubvolumePath.c_str(),
                 finalArtifactRootPath.c_str());
    }
#endif

    ProdigyBundleArtifactFD published;
    published = open(finalArtifactRootPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (published < 0 || syncfs(published) || ProdigyStorageOwnership::subvolumeID(published) != imageID ||
        !enforceArtifactQuota(finalArtifactRootPath, plan.filesystemMB(), false, failure))
      return ProdigyStorageOwnership::fail(failure, "could not verify published image identity or quota");

    container->artifactRootPath.assign(finalArtifactRootPath);
    container->rootfsPath.assign(finalArtifactRootPath);
    container->rootfsPath.append("/rootfs"_ctv);
    materializationPathCleanup.completed = true;

    return true;
  }

  // A container's turn to run storage steps. Held by at most one operation;
  // the next waiter receives it on release, in arrival order. The guard
  // releases even when its coroutine frame is destroyed mid-step, and a
  // waiter whose frame is gone is skipped, so a turn can never stick.
  class StorageTurn final
  {
  public:

    explicit StorageTurn(Container *owner)
        : container(owner), lifetime(owner ? owner->storageLifetime : nullptr)
    {}
    StorageTurn(const StorageTurn&) = delete;
    StorageTurn& operator=(const StorageTurn&) = delete;
    ~StorageTurn() { release(); }

    // True while the container this turn belongs to still exists.
    bool alive(void) const { return held && !lifetime.expired(); }

    void release(void)
    {
      if (!held) return;
      held = false;
      if (lifetime.expired()) return;
      while (!container->storageTurnWaiters.empty())
      {
        auto [waiting, wake] = std::move(container->storageTurnWaiters.front());
        container->storageTurnWaiters.pop_front();
        if (*waiting)
        {
          // The turn passes directly; storageTurnHeld stays set.
          wake(true);
          return;
        }
      }
      container->storageTurnHeld = false;
      if (container->deleteWhenStorageIdle) delete container;
    }

  private:

    friend class ContainerManager;
    Container *container = nullptr;
    std::weak_ptr<uint8_t> lifetime;
    bool held = false;
  };

  // Takes the turn now if it is free; used where the caller must hold it
  // before anything else can queue, as adoption does.
  static bool tryAcquireStorageTurn(StorageTurn& turn)
  {
    if (turn.lifetime.expired() || turn.container->storageTurnHeld) return false;
    // Direct handoffs keep the turn held, so no telemetry scan can start
    // until the whole sequence has finished.
    ++turn.container->storageTurnGeneration;
    turn.container->storageTurnHeld = true;
    turn.held = true;
    return true;
  }

  // Waits for the container's storage turn. False if the container is
  // destroyed first; the caller then must not touch it.
  static ProdigyHostTask<bool> acquireStorageTurn(StorageTurn& turn)
  {
    if (tryAcquireStorageTurn(turn)) co_return true;
    if (turn.lifetime.expired()) co_return false;
    auto waiting = std::make_shared<bool>(true);
    struct Abandon {
      std::shared_ptr<bool> waiting;
      ~Abandon() { *waiting = false; }
    } abandon {waiting};
    Container *container = turn.container;
    const bool granted = co_await ProdigyHostCompletion<bool>([container, waiting](auto wake) {
      container->storageTurnWaiters.emplace_back(waiting, std::move(wake));
    });
    *waiting = false;
    if (!granted || turn.lifetime.expired()) co_return false;
    turn.held = true;
    co_return true;
  }

  // One filesystem step (fallocate/fsync of a grant, a subvolume delete, a
  // directory scan) on the artifact worker; Ring resumes with its result and
  // errno. External commands inside it are bounded by runExternalCommand.
  static ProdigyHostTask<bool> runStorageStepOnWorker(std::function<bool(String *)> step, String *failure)
  {
    NeuronBase *neuron = thisNeuron;
    ProdigyArtifactIO *io = neuron ? neuron->containerArtifactIO() : nullptr;
    if (!io || !prodigyEnsureSigchldDefaultWaitable())
    {
      if (failure) failure->assign("container artifact worker unavailable"_ctv);
      co_return false;
    }
    // The step is a zero-byte submission; only the job limit can refuse it.
    while (io->admission(0) == ProdigyArtifactIO::Admission::jobCapacity)
    {
      const bool available = co_await ProdigyHostCompletion<bool>(
          [io](auto resume) { io->whenJobSlotAvailable(std::move(resume)); });
      if (!available)
      {
        if (failure) failure->assign("container artifact worker stopped"_ctv);
        co_return false;
      }
    }
    struct Result {
      bool done = false;
      int error = 0;
      String failure;
    };
    auto result = std::make_shared<Result>();
    const bool submitted = co_await ProdigyHostCompletion<bool>(
        [io, step = std::move(step), result](auto complete) {
          if (!io->submitFinal(0,
              [step, result] {
                result->done = step(&result->failure);
                result->error = errno;
              },
              [complete] { complete(true); },
              [result, complete](std::exception_ptr) {
                result->failure.assign("container storage step failed"_ctv);
                complete(true);
              }))
          {
            result->failure.assign("container artifact worker admission rejected"_ctv);
            complete(false);
          }
        });
    if (failure) *failure = std::move(result->failure);
    errno = result->error;
    co_return submitted && result->done;
  }

  // Destroy and failed-create paths do not wait for the subvolume delete.
  // The tree's name is a UUID no later launch reuses, so the worker owns its
  // removal. Only when the worker is unavailable does Ring delete inline,
  // bounded by externalCommandTimeoutMs.
  static void retireContainerArtifactTree(String path)
  {
    NeuronBase *neuron = thisNeuron;
    ProdigyArtifactIO *io = neuron ? neuron->containerArtifactIO() : nullptr;
    auto failed = [path](std::exception_ptr) mutable {
      basics_log("container artifact tree retirement failed path=%s\n", path.c_str());
    };
    if (io && io->admission(0) == ProdigyArtifactIO::Admission::jobCapacity)
    {
      // Wait for a slot; a stopped worker resumes with false.
      io->whenJobSlotAvailable([path](bool available) mutable {
        if (available) retireContainerArtifactTree(path);
        else
        {
          String failure;
          if (!deleteContainerArtifactTree(path, &failure))
            basics_log("container artifact tree retirement failed path=%s reason=%s\n", path.c_str(), failure.c_str());
        }
      });
      return;
    }
    if (io && prodigyEnsureSigchldDefaultWaitable() &&
        io->submitFinal(0,
            [path]() mutable {
              String failure;
              if (!deleteContainerArtifactTree(path, &failure))
                basics_log("container artifact tree retirement failed path=%s reason=%s\n", path.c_str(), failure.c_str());
            },
            [] {}, failed)) return;
    String failure;
    if (!deleteContainerArtifactTree(path, &failure))
      basics_log("container artifact tree retirement failed path=%s reason=%s\n", path.c_str(), failure.c_str());
  }

  static ProdigyHostTask<bool> deleteContainerArtifactTreeAsync(String path)
  {
    String ignored;
    co_return co_await runStorageStepOnWorker(
        [path](String *failure) { return deleteContainerArtifactTree(path, failure); }, &ignored);
  }

  static ProdigyHostTask<bool> materializeContainerArtifactAsync(
      Container *container, String compressedContainerPath,
      uint64_t admissionGeneration, String *failure)
  {
    NeuronBase *launchNeuron = thisNeuron;
    const uint128_t launchUUID = container ? container->plan.uuid : 0;
    co_return co_await materializeContainerArtifactWhileCurrentAsync(
        container, std::move(compressedContainerPath),
        [launchNeuron, launchUUID, admissionGeneration]() -> bool {
          return launchNeuron != nullptr && launchNeuron->pendingContainerLaunchIsCurrent(launchUUID, admissionGeneration);
        },
        "container launch retired during artifact preparation"_ctv, failure);
  }

  static ProdigyHostTask<bool> materializeContainerArtifactWhileCurrentAsync(
      Container *container, String compressedContainerPath, std::function<bool()> current,
      String retiredReport, String *failure)
  {
    NeuronBase *neuron = thisNeuron;
    ProdigyArtifactIO *io = neuron ? neuron->containerArtifactIO() : nullptr;
    if (!container || !io || !prodigyEnsureSigchldDefaultWaitable())
    {
      if (failure) failure->assign("container artifact worker unavailable"_ctv);
      co_return false;
    }
    struct Result {
      bool prepared = false;
      String failure;
    };
    auto result = std::make_shared<Result>();
    const bool submitted = co_await ProdigyHostCompletion<bool>(
        [io, container, compressedContainerPath = std::move(compressedContainerPath), result](auto complete) {
          if (!io->submitFinal(0,
              [container, compressedContainerPath, result] {
                result->prepared = materializeContainerArtifact(container, compressedContainerPath, &result->failure);
              },
              [complete] { complete(true); },
              [result, complete](std::exception_ptr) {
                result->failure.assign("container artifact preparation failed"_ctv);
                complete(true);
              }))
          {
            result->failure.assign("container artifact worker admission rejected"_ctv);
            complete(false);
          }
        });
    if (failure) *failure = std::move(result->failure);
    // A kill or control-generation change can arrive while extraction owns
    // the private object. A completed image is not permission to launch it.
    if (!current())
    {
      if (failure) failure->assign(retiredReport);
      co_return false;
    }
    co_return submitted && result->prepared;
  }

  static ProdigyHostTask<bool> createContainer(ContainerPlan& plan,
                                               const String& compressedContainerPath,
                                               Container *& container,
                                               String *failure = nullptr,
                                               uint64_t admissionGeneration = 0,
                                               const RetainedStorage *retained = nullptr)
  {
    container = nullptr;
    if (failure)
    {
      failure->clear();
    }
    if (approveCapabilities(plan) == false)
    {
      if (failure)
      {
        failure->assign(
            "host network namespace or requested capability is not approved"_ctv);
      }
      nameContainerStartupFailure(failure, ContainerStartupStep::admission, EPERM);
      co_return false;
    }
    if (thisNeuron == nullptr ||
        !prodigyValidateContainerPlanMeshIdentity(plan, thisNeuron->lcsubnet6))
    {
      if (failure)
      {
        failure->assign("container mesh identity is invalid"_ctv);
      }
      nameContainerStartupFailure(failure, ContainerStartupStep::admission, EINVAL);
      co_return false;
    }
    if (ensureRootCgroupReady(failure) == false)
    {
      nameContainerStartupFailure(failure, ContainerStartupStep::cgroup, errno);
      co_return false;
    }
    uint32_t userID = 0;
    uint32_t executionHostID = 0;
    if (prodigyDeriveContainerHostIDs(plan, userID, executionHostID) == false)
    {
      if (failure)
      {
        failure->assign("invalid container user namespace mapping"_ctv);
        nameContainerStartupFailure(failure, ContainerStartupStep::idmap, EINVAL);
      }
      basics_log("createContainer rejected deploymentID=%llu appID=%u reason=invalid user namespace mapping\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID));
      co_return false;
    }

    container = new Container();
    container->plan = plan;
    container->name.assignItoa(plan.uuid);
    container->userID = userID;
    container->executionHostID = executionHostID;
    container->rBuffer.reserve(8_KB);
    container->wBuffer.reserve(16_KB);
    if (container->plan.usesIsolatedCPUs())
    {
      if (co_await allocateCores(container) == false)
      {
        if (failure)
        {
          failure->snprintf<"insufficient isolated cores: requested={itoa} available={itoa}"_ctv>(uint64_t(plan.logicalCores()), uint64_t(thisNeuron->lcoreCount));
          nameContainerStartupFailure(failure, ContainerStartupStep::admission, ENOSPC);
        }
        basics_log("createContainer rejected deploymentID=%llu appID=%u reason=insufficient isolated cores requested=%u lcoreCount=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.config.applicationID),
                   unsigned(plan.logicalCores()),
                   unsigned(thisNeuron->lcoreCount));
        delete container;
        container = nullptr;
        co_return false;
      }
    }

    String rejectedArtifactJanitorFailure = {};
    if (co_await runStorageStepOnWorker(
            [keep = retainedContainerArtifactNames()](String *janitorFailure) {
              return cleanupRejectedOrphanedContainerArtifactsAtPath(ContainerStoreRoot::containers(), keep, janitorFailure);
            },
            &rejectedArtifactJanitorFailure) == false && rejectedArtifactJanitorFailure.size() > 0)
    {
      basics_log("createContainer rejected/orphaned artifact janitor encountered errors reason=%s\n",
                 rejectedArtifactJanitorFailure.c_str());
    }

    // this must come after the name and cores assignments
    String cgroupFailure;
    container->cgroup = create_cgroupv2(container, &cgroupFailure);
    if (container->cgroup < 0)
    {
      const int cgroupErrno = errno;
      if (failure)
      {
        failure->assign(cgroupFailure.size() > 0
                            ? cgroupFailure
                            : "container cgroup creation failed"_ctv);
        nameContainerStartupFailure(failure, ContainerStartupStep::cgroup, cgroupErrno);
      }
      basics_log("createContainer rejected uuid=%llu reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 cgroupFailure.size() > 0 ? cgroupFailure.c_str() :
                                            "container cgroup creation failed");
      cleanupContainerAfterFailedCreate(container);
      container = nullptr;
      co_return false;
    }

    if (co_await materializeContainerArtifactAsync(
            container, compressedContainerPath, admissionGeneration, failure) == false)
    {
      nameContainerStartupFailure(failure, ContainerStartupStep::artifactReceive, errno);
      cleanupContainerAfterFailedCreate(container);
      container = nullptr;
      co_return false;
    }
    prodigyTraceContainerStage("neuron-rootfs-prepared", plan.config.deploymentID(), plan.uuid);

    if (plan.config.storageMB > 0)
    {
      // The full grant is fallocated and fsynced; that is disk-bound work.
      String storageFailure;
      if (co_await runStorageStepOnWorker(
              [container, retained](String *stepFailure) {
                return prepareGrantedContainerStorage(container, stepFailure, retained != nullptr, retained);
              },
              &storageFailure) == false)
      {
        const int storageErrno = errno;
        if (failure)
        {
          failure->assign(storageFailure.size() > 0 ? storageFailure : "container storage preparation failed"_ctv);
          nameContainerStartupFailure(failure, ContainerStartupStep::storage, storageErrno);
        }
        basics_log("createContainer storage prepare failed uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   storageFailure.size() ? storageFailure.c_str() : "unknown");
        cleanupContainerAfterFailedCreate(container);
        container = nullptr;
        co_return false;
      }
    }
    prodigyTraceContainerStage("neuron-storage-prepared", plan.config.deploymentID(), plan.uuid);
    co_return true;
  }

  static void seedDynamicData(Container *container)
  {
    // seed dynamic data to neuron socket
    // otherwise we need to write 2 pathways in every application to handle dynamic data through main() and neuron socket. this makes more sense

    uint32_t advertisementPairingCount = 0;
    uint32_t subscriptionPairingCount = 0;

    // Each frame names the peer: an advertiser's frame the subscriber's
    // application, a subscriber's the advertiser's.  A pairing on a slot that
    // is not one of the five roles is never delivered.
    for (const auto& [service, pairings] : container->plan.advertisementPairings)
    {
      for (const AdvertisementPairing& pairing : pairings)
      {
        ProdigyPairingFrame frame = {};
        String payload;
        if (ProdigyWire::containerPairingFrameFor(pairing, prodigyContainerAdvertisedPort(container->plan, pairing.service),
                                                  true, frame) == false ||
            prodigyEncodePairingFrame(frame, payload) == false)
        {
          prodigyLogUndeliveredPairing("seedDynamicData advertisement", container->plan.uuid, pairing.service,
                                       pairing.peerApplicationName);
          continue;
        }
        advertisementPairingCount += 1;
        if (container->pairingForwardingReady(pairing.address))
          ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::advertisementPairing, payload);
        else thisNeuron->deferStartupPairing(container->plan.uuid, true,
                 prodigyStartupPairingControl(pairing.secret, pairing.address, pairing.service, frame.port,
                                              pairing.peerShardGroup, pairing.peerApplicationName));
      }
    }

    for (const auto& [service, pairings] : container->plan.subscriptionPairings)
    {
      for (const SubscriptionPairing& pairing : pairings)
      {
        ProdigyPairingFrame frame = {};
        String payload;
        if (ProdigyWire::containerPairingFrameFor(pairing, true, frame) == false ||
            prodigyEncodePairingFrame(frame, payload) == false)
        {
          prodigyLogUndeliveredPairing("seedDynamicData subscription", container->plan.uuid, pairing.service,
                                       pairing.peerApplicationName);
          continue;
        }
        subscriptionPairingCount += 1;
        if (container->pairingForwardingReady(pairing.address))
          ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::subscriptionPairing, payload);
        else thisNeuron->deferStartupPairing(container->plan.uuid, false,
                 prodigyStartupPairingControl(pairing.secret, pairing.address, pairing.service, pairing.port,
                                              pairing.peerShardGroup, pairing.peerApplicationName));
      }
    }

    Message::appendEcho(container->wBuffer, ContainerTopic::none); // so they can know they've received the last of the initial inputs
    appendContainerTrace(container,
                         "seedDynamicData adv=%u sub=%u queuedBytes=%u pendingSend=%d pendingRecv=%d isFixed=%d fslot=%d registeredFD=%d\n",
                         unsigned(advertisementPairingCount),
                         unsigned(subscriptionPairingCount),
                         unsigned(container->wBuffer.size()),
                         int(container->pendingSend),
                         int(container->pendingRecv),
                         int(container->isFixedFile),
                         container->fslot,
                         (container->isFixedFile && container->fslot >= 0 ? Ring::getFDFromFixedFileSlot(container->fslot) : container->fd));
    basics_log(
        "seedDynamicData uuid=%llu deploymentID=%llu appID=%u advertises=%u advPairings=%u subPairings=%u queuedBytes=%u\n",
        (unsigned long long)container->plan.uuid,
        (unsigned long long)container->plan.config.deploymentID(),
        unsigned(container->plan.config.applicationID),
        unsigned(container->plan.advertisements.size()),
        unsigned(advertisementPairingCount),
        unsigned(subscriptionPairingCount),
        unsigned(container->wBuffer.size()));
    Ring::queueSend(container);
    appendContainerTrace(container,
                         "seedDynamicData queued-send pendingSend=%d pendingSendBytes=%u outstanding=%llu isFixed=%d fslot=%d registeredFD=%d\n",
                         int(container->pendingSend),
                         unsigned(container->pendingSendBytes),
                         (unsigned long long)container->queuedSendOutstandingBytes(),
                         int(container->isFixedFile),
                         container->fslot,
                         (container->isFixedFile && container->fslot >= 0 ? Ring::getFDFromFixedFileSlot(container->fslot) : container->fd));
  }

  static bool mapIDs(Container *container, String *failureReport = nullptr)
  {
    uint32_t userID = 0;
    uint32_t executionHostID = 0;
    if (container == nullptr ||
        prodigyDeriveContainerHostIDs(container->plan, userID, executionHostID) == false ||
        container->userID != userID || container->executionHostID != executionHostID)
    {
      if (failureReport)
      {
        failureReport->assign("refusing zero container user namespace mapping"_ctv);
      }
      return false;
    }

    String path;
    String idWrite;
    // posix says the minimum number of userids should be 65535
    idWrite.snprintf<"0 {itoa} 65535\n"_ctv>(container->userID);

    String pid_string;
    pid_string.assignItoa(container->pid);

    auto writeMapping = [&](const char *mappingName, String& mappingPath, StringType auto&& payload) -> bool {
      String mappingNameText = {};
      if (mappingName != nullptr)
      {
        mappingNameText.assign(mappingName);
      }

      int written = Filesystem::openWriteAtClose(-1, mappingPath, payload);
      if (written == int(payload.size()))
      {
        return true;
      }

      int mappingErrno = errno;
      basics_log("mapIDs failed uuid=%llu pid=%d userID=%u mapping=%s path=%s written=%d expected=%zu errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 int(container->pid),
                 unsigned(container->userID),
                 mappingName,
                 mappingPath.c_str(),
                 written,
                 size_t(payload.size()),
                 mappingErrno,
                 strerror(mappingErrno));

      if (failureReport)
      {
        failureReport->snprintf<"mapIDs failed for container {itoa} mapping={} errno={}"_ctv>(
            container->plan.uuid,
            mappingNameText,
            String(strerror(mappingErrno)));
      }

      return false;
    };

    path.snprintf<"/proc/{}/uid_map"_ctv>(pid_string);
    if (writeMapping("uid_map", path, idWrite) == false)
    {
      return false;
    }

    path.snprintf<"/proc/{}/setgroups"_ctv>(pid_string);
    if (writeMapping("setgroups", path, "deny"_ctv) == false)
    {
      return false;
    }

    path.snprintf<"/proc/{}/gid_map"_ctv>(pid_string);
    if (writeMapping("gid_map", path, idWrite) == false)
    {
      return false;
    }

    return true;
  }

  template <typename MountOperation, typename BindOperation>
  static bool mountRequiredContainerStorage(String& source, String& target, int idMapPID,
                                           MountOperation&& mountOperation, BindOperation&& bindOperation,
                                           String *failureReport = nullptr)
  {
    const bool useIDMapMounts = idMapPID > 0;
    int result = mountOperation(source, target,
                                MOUNT_ATTR_NOSUID | (useIDMapMounts ? MOUNT_ATTR_IDMAP : 0), idMapPID);
    int mountError = result == 0 ? 0 : errno;
    if (result != 0 && useIDMapMounts == false &&
        (mountError == EPERM || mountError == EOPNOTSUPP || mountError == EINVAL))
    {
      result = bindOperation(source.c_str(), target.c_str(), MS_BIND | MS_REC);
      if (result == 0)
      {
        result = bindOperation(nullptr, target.c_str(), MS_BIND | MS_REMOUNT | MS_NOSUID);
      }
      mountError = result == 0 ? 0 : errno;
    }
    if (result == 0)
    {
      if (failureReport) failureReport->clear();
      return true;
    }
    if (failureReport)
    {
      failureReport->snprintf<"required storage mount failed source={} target={} errno={itoa}({})"_ctv>(
          source, target, mountError, String(strerror(mountError)));
    }
    errno = mountError;
    // Never let an application write persistent state into its disposable
    // rootfs when the declared storage owner could not be mounted.
    return false;
  }

  // The Neuron, privileged over the rootfs superblock, builds the rootfs's
  // idmapped tree for the cloned child's user namespace. The child cannot:
  // an idmapped mount needs CAP_SYS_ADMIN over the filesystem's superblock
  // namespace, so its own attempt always fails with EPERM. Returns the
  // detached tree (O_CLOEXEC), or -1 with failureErrno set.
  static int openIdmappedContainerRootfsTree(String& rootfsPath, pid_t userNamespacePID, uint64_t attributes,
                                             int& failureErrno)
  {
    failureErrno = 0;
    if (rootfsPath.size() == 0 || userNamespacePID <= 0)
    {
      failureErrno = EINVAL;
      return -1;
    }
    String userNamespacePath = {};
    userNamespacePath.snprintf<"/proc/{itoa}/ns/user"_ctv>(int64_t(userNamespacePID));
    const int userNamespaceFD = open(userNamespacePath.c_str(), O_RDONLY | O_CLOEXEC);
    if (userNamespaceFD < 0)
    {
      failureErrno = errno;
      return -1;
    }
    const int tree = int(syscall(SYS_open_tree, -1, rootfsPath.c_str(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE));
    if (tree < 0)
    {
      failureErrno = errno;
      close(userNamespaceFD);
      return -1;
    }
    struct mount_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = MOUNT_ATTR_IDMAP | attributes;
    attr.userns_fd = uint64_t(userNamespaceFD);
    const long result = syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr, sizeof(attr));
    failureErrno = (result == 0) ? 0 : errno;
    close(userNamespaceFD);
    if (result != 0)
    {
      close(tree);
      return -1;
    }
    return tree;
  }

  // Neuron side of the child's rootfs mount: the idmapped tree for the child's
  // user namespace (container->pid), and the rootfs directory's on-disk owner
  // to match. Production filesystems support idmapped mounts, so there is no
  // other way to mount the rootfs: on failure treeFD is -1, failureStep names
  // the step (idmap for the tree, rootfs for its ownership), errno is set and
  // the launch must fail closed.
  static bool prepareIdmappedContainerRootfsForChild(Container *container, int& treeFD, String *failureReport = nullptr,
                                                     ContainerStartupStep *failureStep = nullptr)
  {
    treeFD = -1;
    const uint64_t attributes = MOUNT_ATTR_NOSUID |
        (container->plan.config.rootFilesystemReadOnly ? MOUNT_ATTR_RDONLY : 0);
    int treeErrno = 0;
    treeFD = openIdmappedContainerRootfsTree(container->rootfsPath, container->pid, attributes, treeErrno);
    if (treeFD < 0)
    {
      std::fprintf(stderr, "neuron rootfs idmapped tree failed uuid=%llu path=%s errno=%d(%s)\n",
                   (unsigned long long)container->plan.uuid, container->rootfsPath.c_str(), treeErrno, strerror(treeErrno));
      std::fflush(stderr);
      if (failureReport)
      {
        failureReport->snprintf<"idmapped rootfs tree {}"_ctv>(container->rootfsPath);
      }
      if (failureStep) *failureStep = ContainerStartupStep::idmap;
      errno = treeErrno;
      return false;
    }
    String ownershipFailure = {};
    if (assignContainerRootfsDirectoryForMount(container, &ownershipFailure) == false)
    {
      const int ownershipErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"rootfs directory ownership for idmapped mount: {}"_ctv>(ownershipFailure);
      }
      if (failureStep) *failureStep = ContainerStartupStep::rootfs;
      close(treeFD);
      treeFD = -1;
      errno = ownershipErrno;
      return false;
    }
    return true;
  }

  // On-disk ownership of the rootfs directory itself follows the idmapped
  // mount: on-disk root is namespace root, so the directory is owned by 0,
  // and the Neuron makes oldroot because the child cannot write the
  // underlying directory.
  static bool assignContainerRootfsDirectoryForMount(Container *container, String *failureReport = nullptr)
  {
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, failureReport) == false)
    {
      return false;
    }
    bool ready = assignContainerRootfsOwnership(rootfd, uid_t(0), gid_t(0), failureReport);
    if (ready)
    {
      int oldrootFD = -1;
      ready = openContainerDirectoryTreeAt(rootfd, "oldroot"_ctv, true, S_IRWXU, oldrootFD, failureReport);
      if (oldrootFD >= 0) close(oldrootFD);
    }
    const int savedErrno = errno;
    close(rootfd);
    errno = savedErrno;
    return ready;
  }

  // Attaches the Neuron-built idmapped rootfs tree over the rootfs in the
  // child's mount namespace. There is no fallback: without the tree (or when
  // it cannot be attached) the child refuses to start.
  static bool mountContainerRootfsInCurrentNamespace(String& path, int idmappedRootTreeFD,
                                                     ContainerStartupStep& failureStep, int& failureErrno,
                                                     String& failureReport)
  {
    failureStep = ContainerStartupStep::none;
    failureErrno = 0;
    failureReport.clear();
    if (idmappedRootTreeFD < 0)
    {
      failureStep = ContainerStartupStep::idmap;
      failureErrno = EBADF;
      failureReport.snprintf<"no idmapped rootfs tree from the Neuron for {}"_ctv>(path);
      return false;
    }
    if (syscall(SYS_move_mount, idmappedRootTreeFD, "", -1, path.c_str(), MOVE_MOUNT_F_EMPTY_PATH) != 0)
    {
      failureStep = ContainerStartupStep::mount;
      failureErrno = errno;
      failureReport.snprintf<"attach idmapped tree -> {}"_ctv>(path);
      return false;
    }
    return true;
  }

  // idmappedRootTreeFD: the detached idmapped rootfs tree the Neuron built
  // for this child (see openIdmappedContainerRootfsTree); required. On
  // failure failureStep and failureErrno name the step and its errno.
  static bool mountRootFSInCurrentNamespace(Container *container, bool isRestart, int idmappedRootTreeFD,
                                            String *failureReport = nullptr,
                                            ContainerStartupStep *failureStep = nullptr,
                                            int *failureErrno = nullptr)
  {
    (void)isRestart;
    String path;
    String path2;
    String containerRoot;
    containerRoot.assign(container->rootfsPath);

    int containersAccess = access(ContainerStoreRoot::containersPath().c_str(), F_OK);
    int containersAccessErrno = errno;
    // The detail leads and the root path trails: a bounded reason keeps the
    // cause, and the step and errno travel separately.
    auto fail = [&](ContainerStartupStep step, const char *stage, int err, const String *detail = nullptr) -> bool {
      if (failureStep) *failureStep = step;
      if (failureErrno) *failureErrno = err;
      if (failureReport)
      {
        failureReport->assign(stage);
        if (detail != nullptr && detail->size() > 0)
        {
          failureReport->append(": "_ctv);
          failureReport->append(*detail);
        }
        failureReport->append(" root="_ctv);
        failureReport->append(containerRoot);
      }
      return false;
    };

    String rootfsFailure = {};
    int rootfd = -1;
    if (openVerifiedContainerRootfs(container, rootfd, &rootfsFailure) == false)
    {
      int openErrno = errno;
      basics_log("mountRootFS failed to open container root uuid=%llu path=%s containersAccess=%d(%d) openErrno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 containersAccess,
                 containersAccessErrno,
                 openErrno,
                 strerror(openErrno));
      if (rootfsFailure.size() > 0)
      {
        basics_log("mountRootFS secure rootfs validation failed uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   rootfsFailure.c_str());
      }
      return fail(ContainerStartupStep::rootfs, "open rootfs", openErrno, &rootfsFailure);
    }

    int oldrootFD = -1;
    if (openContainerDirectoryTreeAt(rootfd, "oldroot"_ctv, true, S_IRWXU, oldrootFD) == false)
    {
      const int oldrootErrno = errno;
      basics_log("mountRootFS failed to create oldroot uuid=%llu path=%s errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 errno,
                 strerror(errno));
      close(rootfd);
      return fail(ContainerStartupStep::mkdir, "oldroot", oldrootErrno);
    }
    close(oldrootFD);

    // this mount has to be first otherwise the others screw up the id mapping
    path.assign(containerRoot);
    {
      ContainerStartupStep rootMountStep = ContainerStartupStep::none;
      int rootMountErrno = 0;
      String rootMountFailure = {};
      if (mountContainerRootfsInCurrentNamespace(path, idmappedRootTreeFD, rootMountStep, rootMountErrno,
                                                 rootMountFailure) == false)
      {
        basics_log("mountRootFS root mount failed uuid=%llu path=%s errno=%d(%s) reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   path.c_str(),
                   rootMountErrno,
                   strerror(rootMountErrno),
                   rootMountFailure.c_str());
        close(rootfd);
        return fail(rootMountStep, "rootfs", rootMountErrno, &rootMountFailure);
      }
    }

    close(rootfd);
    rootfd = -1;

    String postMountRootfsFailure = {};
    if (openVerifiedContainerRootfs(container, rootfd, &postMountRootfsFailure) == false)
    {
      const int reopenErrno = errno;
      basics_log("mountRootFS failed to reopen container root uuid=%llu path=%s errno=%d(%s) reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 errno,
                 strerror(errno),
                 postMountRootfsFailure.c_str());
      return fail(ContainerStartupStep::rootfs, "reopen rootfs", reopenErrno, &postMountRootfsFailure);
    }

    String launchTargetFailure = {};
    if (validateContainerLaunchTargetsInRootfs(container, rootfd, &launchTargetFailure) == false)
    {
      const int launchTargetErrno = (errno != 0) ? errno : EINVAL;
      basics_log("mountRootFS launch target validation failed uuid=%llu root=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 launchTargetFailure.size() > 0 ? launchTargetFailure.c_str() : "unknown");
      close(rootfd);
      return fail(ContainerStartupStep::rootfs, "validate launch targets", launchTargetErrno, &launchTargetFailure);
    }


    close(rootfd);

    String deviceMountFailure = {};
    if (bindMountHostDeviceIntoRootFS("/dev/null"_ctv, containerRoot, &deviceMountFailure) == false || bindMountHostDeviceIntoRootFS("/dev/zero"_ctv, containerRoot, &deviceMountFailure) == false || bindMountHostDeviceIntoRootFS("/dev/random"_ctv, containerRoot, &deviceMountFailure) == false || bindMountHostDeviceIntoRootFS("/dev/urandom"_ctv, containerRoot, &deviceMountFailure) == false)
    {
      const int deviceMountErrno = errno;
      basics_log("mountRootFS host device mount failed uuid=%llu root=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 deviceMountFailure.c_str());
      return fail(ContainerStartupStep::mount, "host devices", deviceMountErrno, &deviceMountFailure);
    }


    if (container->plan.config.storageMB > 0)
    {
      if (container->storagePayloadPath.size() > 0)
      {
        path.assign(container->storagePayloadPath);
      }
      else
      {
        prodigyContainerStorageRootPathForName(container->name, path);
      }
      path2.assign(containerRoot);
      path2.append("/storage"_ctv);
      String storageMountFailure;
      // Storage keeps host-ID ownership (executionHostID) on disk, so the
      // child binds it plainly: the user namespace maps it to runAsID.
      if (mountRequiredContainerStorage(
              path, path2, -1,
              [](String& source, String& target, uint64_t attributes, int mappingPID) {
                return mount2(source, target, attributes, mappingPID);
              },
              [](const char *source, const char *target, unsigned long flags) {
                return mount(source, target, nullptr, flags, nullptr);
              }, &storageMountFailure) == false)
      {
        const int storageMountError = errno;
        basics_log("mountRootFS storage mount failed uuid=%llu source=%s target=%s errno=%d(%s)\n",
                   (unsigned long long)container->plan.uuid,
                   path.c_str(),
                   path2.c_str(),
                   storageMountError,
                   strerror(storageMountError));
        return fail(ContainerStartupStep::mount, "required storage", storageMountError, &storageMountFailure);
      }
    }

    // Only host DNS configuration is projected into the container rootfs.
    // Trust stores and other host service state must come from the artifact itself.
    path.assign(containerRoot);
    path.append("/etc/resolv.conf"_ctv);
    mount2("/etc/resolv.conf"_ctv, path, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID);

    String gpuMountFailure = {};
    int gpuRootFD = -1;
    if (openVerifiedContainerRootfs(container, gpuRootFD, &gpuMountFailure) == false)
    {
      const int gpuRootErrno = errno;
      basics_log("mountRootFS gpu rootfs validation failed uuid=%llu root=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 gpuMountFailure.c_str());
      return fail(ContainerStartupStep::rootfs, "validate gpu rootfs", gpuRootErrno, &gpuMountFailure);
    }
    if (mountAssignedGPUDevicesInCurrentNamespace(container, containerRoot, gpuRootFD, &gpuMountFailure) == false)
    {
      const int gpuMountErrno = errno;
      close(gpuRootFD);
      basics_log("mountRootFS gpu device mount failed uuid=%llu root=%s reason=%s\n",
                 (unsigned long long)container->plan.uuid,
                 containerRoot.c_str(),
                 gpuMountFailure.c_str());
      return fail(ContainerStartupStep::mount, "gpu devices", gpuMountErrno, &gpuMountFailure);
    }
    close(gpuRootFD);

    // we need to mount proc first here, then we mount over it in the child and it's correct
    // it used to just work only mounting /proc in the child... but won't now... doesn't matter beyond the vanity of the mount tree lol
    path.assign(containerRoot);
    path.append("/proc"_ctv);
    if (mount(NULL, path.c_str(), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
    {
      const int procErrno = errno;
      basics_log("mountRootFS mount /proc failed uuid=%llu path=%s errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 path.c_str(),
                 errno,
                 strerror(errno));
      String procTarget = {};
      procTarget.snprintf<"-> {}"_ctv>(path);
      return fail(ContainerStartupStep::mount, "proc", procErrno, &procTarget);
    }

    path.assign(containerRoot);
    path2.assign(containerRoot);
    path2.append("/oldroot"_ctv);
    if (syscall(SYS_pivot_root, path.c_str(), path2.c_str()) != 0)
    {
      const int pivotErrno = errno;
      basics_log("mountRootFS pivot_root failed uuid=%llu newroot=%s putold=%s errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 path.c_str(),
                 path2.c_str(),
                 errno,
                 strerror(errno));
      return fail(ContainerStartupStep::mount, "pivot_root", pivotErrno);
    }

    umount2("/oldroot", MNT_DETACH);
    rmdir("/oldroot");

    return true;
  }

  static bool restrictCapabilityBounds(Container *container, String *failureReport = nullptr)
  {
    cap_iab_t iab_caps = cap_iab_init();
    if (iab_caps == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"restrictCapabilityBounds cap_iab_init failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      return false;
    }

    for (int index = 0; index < cap_max_bits(); index++)
    {
      if (container->plan.config.capabilities.contains(index))
      {
        continue;
      }

      if (cap_iab_set_vector(iab_caps, CAP_IAB_BOUND, index, CAP_SET) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"restrictCapabilityBounds failed to bound capability {itoa} for container {itoa}: {}"_ctv>(
              uint32_t(index),
              container->plan.uuid,
              String(strerror(errno)));
        }
        cap_free(iab_caps);
        return false;
      }
    }

    for (int capability : container->plan.config.capabilities)
    {
      if (cap_iab_set_vector(iab_caps, CAP_IAB_AMB, capability, CAP_SET) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"restrictCapabilityBounds failed to allow ambient capability {itoa} for container {itoa}: {}"_ctv>(
              uint32_t(capability),
              container->plan.uuid,
              String(strerror(errno)));
        }
        cap_free(iab_caps);
        return false;
      }
    }

    if (cap_iab_set_proc(iab_caps) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"restrictCapabilityBounds cap_iab_set_proc failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      cap_free(iab_caps);
      return false;
    }
    cap_free(iab_caps);
    return true;
  }

  static bool applyConfiguredCapabilities(Container *container, String *failureReport = nullptr)
  {
    cap_t procCaps = cap_init();
    if (procCaps == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"applyConfiguredCapabilities cap_init failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      return false;
    }

    for (int capability : container->plan.config.capabilities)
    {
      cap_value_t value = cap_value_t(capability);
      if (cap_set_flag(procCaps, CAP_PERMITTED, 1, &value, CAP_SET) != 0 || cap_set_flag(procCaps, CAP_EFFECTIVE, 1, &value, CAP_SET) != 0 || cap_set_flag(procCaps, CAP_INHERITABLE, 1, &value, CAP_SET) != 0)
      {
        if (failureReport)
        {
          failureReport->snprintf<"applyConfiguredCapabilities failed to configure process capability {itoa} for container {itoa}: {}"_ctv>(
              uint32_t(capability),
              container->plan.uuid,
              String(strerror(errno)));
        }
        cap_free(procCaps);
        return false;
      }
    }

    if (cap_set_proc(procCaps) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"applyConfiguredCapabilities cap_set_proc failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      cap_free(procCaps);
      return false;
    }

    cap_free(procCaps);
    return true;
  }

  // This path runs in the child of a raw clone3, rather than fork().  Do not
  // use libc's setres*id wrappers here: after a multithreaded parent raw-clones
  // a child, NPTL can still believe sibling threads exist and wait forever for
  // its setxid rendezvous.  The child has one thread, and these direct kernel
  // transitions preserve the exact uid/gid and verification contract without
  // entering that rendezvous.
  static bool rawClonedChildSetresIDs(uid_t uid, gid_t gid)
  {
    if (::syscall(SYS_setresgid, gid, gid, gid) != 0 ||
        ::syscall(SYS_setresuid, uid, uid, uid) != 0)
    {
      return false;
    }

    uid_t realUID = -1, effectiveUID = -1, savedUID = -1;
    gid_t realGID = -1, effectiveGID = -1, savedGID = -1;
    return ::syscall(SYS_getresgid, &realGID, &effectiveGID, &savedGID) == 0 &&
        ::syscall(SYS_getresuid, &realUID, &effectiveUID, &savedUID) == 0 &&
        realUID == uid && effectiveUID == uid && savedUID == uid &&
        realGID == gid && effectiveGID == gid && savedGID == gid;
  }

  static bool dropRawClonedChildToApplicationIdentity(Container *container, String *failureReport = nullptr)
  {
    const uid_t id = container->plan.config.runAsID;
    if (id == 0 || container->plan.config.capabilities.empty() == false ||
        rawClonedChildSetresIDs(id, id) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to drop container {itoa} to uid/gid {itoa}: {}"_ctv>(
            container->plan.uuid, uint32_t(id), String(strerror(errno)));
      }
      return false;
    }

    if (getgroups(0, nullptr) != 0)
    {
      if (failureReport && failureReport->size() == 0)
      {
        failureReport->snprintf<"container {itoa} identity drop verification failed"_ctv>(container->plan.uuid);
      }
      return false;
    }

    cap_t capabilities = cap_get_proc();
    if (capabilities == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container {itoa} capability verification failed: {}"_ctv>(
            container->plan.uuid, String(strerror(errno)));
      }
      return false;
    }

    bool empty = true;
    for (int capability = 0; capability < cap_max_bits() && empty; ++capability)
    {
      for (cap_flag_t flag : {CAP_EFFECTIVE, CAP_PERMITTED, CAP_INHERITABLE})
      {
        cap_flag_value_t value = CAP_CLEAR;
        if (cap_get_flag(capabilities, cap_value_t(capability), flag, &value) != 0 || value != CAP_CLEAR)
        {
          empty = false;
          break;
        }
      }
    }
    cap_free(capabilities);
    if (empty == false && failureReport)
    {
      failureReport->snprintf<"container {itoa} retained capabilities after identity drop"_ctv>(container->plan.uuid);
    }
    return empty;
  }

public:

  static scmp_filter_ctx buildContainerSyscallFilter(Container *container, String *failureReport = nullptr)
  {
    scmp_filter_ctx seccomp = seccomp_init(SCMP_ACT_ALLOW);
    if (seccomp == nullptr)
    {
      basics_log("restrictContainerSyscalls seccomp_init failed uuid=%llu errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 errno,
                 strerror(errno));
      if (failureReport)
      {
        failureReport->snprintf<"restrictContainerSyscalls seccomp_init failed for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      return nullptr;
    }

    auto denySyscallByName = [&](const char *name) -> bool {
      int32_t syscallNumber = seccomp_syscall_resolve_name(name);
      if (syscallNumber == __NR_SCMP_ERROR)
      {
        return true;
      }

      int addRuleResult = seccomp_rule_add(seccomp, SCMP_ACT_ERRNO(EPERM), syscallNumber, 0);
      if (addRuleResult != 0)
      {
        basics_log("restrictContainerSyscalls seccomp_rule_add failed uuid=%llu syscall=%s rc=%d\n",
                   (unsigned long long)container->plan.uuid,
                   name,
                   addRuleResult);
        if (failureReport)
        {
          failureReport->snprintf<"restrictContainerSyscalls seccomp_rule_add failed for container {itoa} syscall {} rc {itoa}"_ctv>(
              container->plan.uuid,
              String {name},
              uint64_t(uint32_t(addRuleResult)));
        }
        return false;
      }

      return true;
    };

    constexpr const char *alwaysDeniedSyscalls[] = {
        "bpf",
        "perf_event_open",
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "process_madvise",
        "kcmp",
        "pidfd_open",
        "pidfd_getfd",
        "pidfd_send_signal",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "syslog",
        "reboot",
        "swapon",
        "swapoff",
        "mount",
        "umount2",
        "pivot_root",
        "move_mount",
        "open_tree",
        "fsopen",
        "fsconfig",
        "fsmount",
        "mount_setattr",
        "setns",
        "unshare",
        "userfaultfd",
        "name_to_handle_at",
        "open_by_handle_at",
        "iopl",
        "ioperm",
        "settimeofday",
        "clock_settime",
        "clock_adjtime",
        "adjtimex",
        "acct",
        "quotactl",
        "quotactl_fd",
        "add_key",
        "request_key",
        "keyctl"};

    for (const char *name : alwaysDeniedSyscalls)
    {
      if (denySyscallByName(name) == false)
      {
        seccomp_release(seccomp);
        return nullptr;
      }
    }

    if (container->plan.usesSharedCPUs())
    {
      // Shared CPU mode stays OS-scheduled and must not let the workload pin itself.
      if (denySyscallByName("sched_setaffinity") == false)
      {
        seccomp_release(seccomp);
        return nullptr;
      }
    }

    return seccomp;
  }

  static bool loadContainerSyscallFilter(Container *container, scmp_filter_ctx seccomp, String *failureReport = nullptr)
  {
    if (seccomp == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"restrictContainerSyscalls missing seccomp filter for container {itoa}"_ctv>(
            container->plan.uuid);
      }
      return false;
    }

    int loadResult = seccomp_load(seccomp);
    seccomp_release(seccomp);
    if (loadResult != 0)
    {
      basics_log("restrictContainerSyscalls seccomp_load failed uuid=%llu rc=%d\n",
                 (unsigned long long)container->plan.uuid,
                 loadResult);
      if (failureReport)
      {
        failureReport->snprintf<"restrictContainerSyscalls seccomp_load failed for container {itoa} rc {itoa}"_ctv>(
            container->plan.uuid,
            uint64_t(uint32_t(loadResult)));
      }
      return false;
    }

    return true;
  }

  static bool restrictContainerSyscalls(Container *container, String *failureReport = nullptr)
  {
    scmp_filter_ctx seccomp = buildContainerSyscallFilter(container, failureReport);
    if (seccomp == nullptr)
    {
      return false;
    }

    return loadContainerSyscallFilter(container, seccomp, failureReport);
  }

private:

  static bool applyContainerPostMountExecutionSecurityPolicy(Container *container, String *failureReport = nullptr, scmp_filter_ctx prebuiltSeccomp = nullptr)
  {
    if (restrictCapabilityBounds(container, failureReport) == false ||
        (container->plan.config.runAsID != 0
             ? dropRawClonedChildToApplicationIdentity(container, failureReport)
             : applyConfiguredCapabilities(container, failureReport)) == false)
    {
      return false;
    }

    if (prebuiltSeccomp != nullptr)
    {
      if (loadContainerSyscallFilter(container, prebuiltSeccomp, failureReport) == false)
      {
        return false;
      }
    }
    else if (restrictContainerSyscalls(container, failureReport) == false)
    {
      return false;
    }

    return true;
  }

public:

  static void retryQuarantinedContainerNetworks(void)
  {
    if (thisNeuron == nullptr)
    {
      return;
    }

    Vector<Container *> retry;
    for (const auto& [uuid, container] : thisNeuron->quarantinedContainerNetworks)
    {
      if (container)
      {
        retry.push_back(container);
      }
    }

    for (Container *container : retry)
    {
      if (container->cleanupNetwork() == false)
      {
        continue;
      }
      auto retained = thisNeuron->quarantinedContainerNetworks.find(container->plan.uuid);
      if (retained != thisNeuron->quarantinedContainerNetworks.end() && retained->second == container)
      {
        thisNeuron->quarantinedContainerNetworks.erase(retained);
        container->networkQuarantineRetained = false;
        deleteContainerWhenStorageIdle(container);
      }
    }
    queueQuarantinedContainerNetworkRetry();
  }

  // A process retained across replacement of its Neuron is not its child.
  // Cancel its pidfd poll before this Neuron itself execs, then let the
  // original terminal CQE release the old poll ownership. The replacement
  // Neuron will reopen and re-arm the pidfd after stateUpload.
  static bool quiesceRetainedNonChildPidfdPollsForBundleExec(void)
  {
    if (thisNeuron == nullptr)
    {
      return true;
    }

    bool drained = true;
    for (const auto& [uuid, container] : thisNeuron->containers)
    {
      (void)uuid;
      if (container == nullptr || container->nonChildPidfdLiveness == false ||
          container->nonChildPidfdTicket == Ring::invalidRawPollTicket)
      {
        continue;
      }

      drained = false;
      if (container->nonChildPidfdCancellationRequested)
      {
        continue;
      }

      container->nonChildPidfdCancellationRequested = true;
      if (Ring::cancelRawFDPoll(container->nonChildPidfdTicket) == false)
      {
        basics_log("bundle exec retained pidfd poll cancellation pending uuid=%llu pid=%d ticket=%llu\n",
                   (unsigned long long)container->plan.uuid,
                   int(container->pid),
                   (unsigned long long)container->nonChildPidfdTicket);
      }
    }
    return drained;
  }

  // Signal only the exact process this container still owns. After waitid has
  // reaped it (pidfd closed, no wait pending), the raw PID may already belong
  // to an unrelated process during the restart backoff.
  static bool signalLiveContainerProcess(Container *container, int signal)
  {
    if (container == nullptr || container->pid <= 0)
    {
      return false;
    }
    if (container->pidfd > 0)
    {
#ifdef SYS_pidfd_send_signal
      if (syscall(SYS_pidfd_send_signal, container->pidfd, signal, nullptr, 0) == 0)
      {
        return true;
      }
      if (errno != ENOSYS)
      {
        return false;
      }
#endif
    }
    if (container->waitidPending == false)
    {
      return false;
    }
    return prodigySignalProcess(container->pid, signal) == 0;
  }

  static void queueContainerWaitid(Container *container)
  {
    container->waitidPending = true;
    container->destroyCloseCompleted = false;
    if (container->retainedPidfdWaitabilityFailed)
    {
      std::fprintf(stderr, "queueContainerWaitid retained pidfd waitability is unavailable uuid=%llu pid=%d pidfd=%d; retaining lifecycle owner\n",
                 (unsigned long long)container->plan.uuid,
                 int(container->pid),
                 container->pidfd);
      return;
    }
#ifdef __linux__
    if (container->pidfd >= 0)
    {
      if (container->nonChildPidfdLiveness)
      {
        container->nonChildPidfdCancellationRequested = false;
        container->nonChildPidfdTicket = Ring::queueRawFDPoll(container, uint64_t(container->pid), container->pidfd, POLLIN);
        if (container->nonChildPidfdTicket == Ring::invalidRawPollTicket)
        {
          std::fprintf(stderr, "queueContainerWaitid could not queue retained pidfd poll uuid=%llu pid=%d pidfd=%d\n",
                     (unsigned long long)container->plan.uuid,
                     int(container->pid),
                     container->pidfd);
          // Keep waitidPending set so teardown cannot free a Container whose
          // retained process has not received a terminal liveness result.
          return;
        }
        return;
      }
      Ring::queueWaitid(container, static_cast<idtype_t>(3), id_t(container->pidfd));
      return;
    }
#endif
    Ring::queueWaitid(container, P_PID, id_t(container->pid));
  }

  // A retained container is not our child, so pidfd readiness proves only that
  // it exited. The poll CQE is the sole lifetime acknowledgement: destruction
  // must keep both the Container and pidfd alive until this transition runs.
  static bool completeNonChildPidfdPoll(Container *container,
                                        uint64_t generation,
                                        Ring::RawPollTicket ticket,
                                        int result)
  {
    if (container == nullptr || container->nonChildPidfdLiveness == false ||
        container->nonChildPidfdTicket != ticket || generation != uint64_t(container->pid))
    {
      return false;
    }

    container->nonChildPidfdTicket = Ring::invalidRawPollTicket;
    container->nonChildPidfdCancellationRequested = false;
    if (result == -ECANCELED)
    {
      container->nonChildPidfdLiveness = false;
      container->waitidPending = false;
      if (container->pidfd >= 0)
      {
        close(container->pidfd);
        container->pidfd = -1;
      }
      finalizeContainerDestroyIfReady(container);
      return false;
    }

    if (result < 0 || (result & POLLIN) == 0)
    {
      std::fprintf(stderr, "retained pidfd poll did not report POLLIN uuid=%llu pid=%d pidfd=%d result=%d; retaining process ownership\n",
                 (unsigned long long)container->plan.uuid,
                 int(container->pid),
                 container->pidfd,
                 result);
      // Keep waitidPending set. Releasing this Container would drop the only
      // liveness owner for an app whose process may still be running.
      return false;
    }

    container->nonChildPidfdLiveness = false;
    container->pidfdExitStatusUnknown = true;
    container->infop = {};
    container->infop.si_pid = container->pid;
    return true;
  }

  // A resize's grant: CPU, then storage on the artifact worker under the
  // container's storage turn, then memory, as applyContainerResourceTargets
  // orders them; Ring never waits on the storage step. done runs on Ring,
  // unless the container is destroyed first. A failed step leaves the
  // previous CPU grant in place.
  static void applyContainerResizeGrant(Container *container, uint16_t targetCores, uint32_t targetMemoryMB,
                                        uint32_t targetStorageMB, std::function<void(bool, const String&)> done)
  {
    String failure;
    if (container == nullptr) co_return;
    if (targetStorageMB == 0)
    {
      failure.assign("target storage must be positive"_ctv);
      done(false, failure);
      co_return;
    }
    StorageTurn turn(container);
    if (!tryAcquireStorageTurn(turn) && !co_await acquireStorageTurn(turn)) co_return;
    const uint16_t oldCores = uint16_t(container->plan.config.nLogicalCores);
    if (!applyContainerCPUCoreTarget(container, oldCores, targetCores, &failure))
    {
      turn.release();
      done(false, failure);
      co_return;
    }
    bool ok = true;
    if (targetStorageMB != container->plan.config.storageMB)
    {
      ok = co_await runStorageStepOnWorker(
          [container, targetStorageMB](String *stepFailure) { return resizeContainerStorage(container, targetStorageMB, stepFailure); },
          &failure);
      if (!turn.alive()) co_return;
    }
    if (ok) ok = applyContainerMemoryTarget(container, targetMemoryMB, &failure);
    if (!ok)
    {
      String rollbackFailure;
      (void)applyContainerCPUCoreTarget(container, targetCores, oldCores, &rollbackFailure);
      turn.release();
      done(false, failure);
      co_return;
    }
    applicationApplyCPUCoreTarget(container->plan.config, targetCores);
    container->plan.config.memoryMB = targetMemoryMB;
    container->plan.config.storageMB = targetStorageMB;
    turn.release();
    done(true, failure);
  }

  // Puts CPU and memory back to an earlier grant after a refused or unused
  // upscale. Storage never shrinks. A few cgroup writes, inline on Ring.
  static bool revertContainerResizeGrant(Container *container, uint16_t cores, uint32_t memoryMB, String *failureReport)
  {
    if (container == nullptr) return false;
    bool ok = applyContainerCPUCoreTarget(container, uint16_t(container->plan.config.nLogicalCores), cores, failureReport);
    if (ok) applicationApplyCPUCoreTarget(container->plan.config, cores);
    if (applyContainerMemoryTarget(container, memoryMB, failureReport)) container->plan.config.memoryMB = memoryMB;
    else ok = false;
    return ok;
  }

  // memory.current of the container's slice in MiB; UINT64_MAX when unread,
  // which never permits a revert.
  static uint64_t containerMemoryCurrentMB(const Container *container)
  {
    int sliceFD = -1;
    if (container == nullptr || openContainerSliceFD(container, sliceFD) == false) return UINT64_MAX;
    String text;
    Filesystem::openReadAtClose(sliceFD, "memory.current"_ctv, text);
    close(sliceFD);
    return prodigyContainerMemoryCurrentMiB(std::string_view(reinterpret_cast<const char *>(text.data()), text.size()));
  }

  // A state upload recovers the leaf fd of a surviving workload. On its
  // next launch, recover the same sibling cgroups a fresh launch provisions.
  static bool ensureIsolatedChildCgroupDescriptors(Container *container, String *failureReport)
  {
    const auto& config = container->plan.config;
    if (prodigyApplicationIsolatedChildCgroupsValid(config) == false)
    {
      if (failureReport) failureReport->assign("invalid isolated-child cgroup bounds"_ctv);
      return false;
    }
    if (config.isolatedChildCgroups == 0) return container->isolatedChildCgroups.empty();
    const uint32_t expected = config.isolatedChildCgroups;
    if (container->isolatedChildCgroups.size() == expected) return true;
    if (!container->isolatedChildCgroups.empty())
    {
      if (failureReport) failureReport->assign("incomplete isolated-child cgroup descriptor set"_ctv);
      return false;
    }

    Vector<int> recovered;
    recovered.reserve(expected);
    for (uint32_t index = 0; index < expected; ++index)
    {
      String sibling;
      sibling.snprintf<"../isolated.{itoa}"_ctv>(index);
      const int fd = openat(container->cgroup, sibling.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0)
      {
        if (failureReport) failureReport->snprintf<"failed to reopen isolated-child cgroup {itoa}: {}"_ctv>(
            index, String(strerror(errno)));
        for (int acquired : recovered) close(acquired);
        return false;
      }
      recovered.push_back(fd);
    }
    container->isolatedChildCgroups = std::move(recovered);
    return true;
  }

  static bool ensureBackgroundChildCgroupDescriptor(Container *container, String *failureReport)
  {
    const auto& config = container->plan.config;
    if (prodigyApplicationBackgroundChildValid(config) == false)
    {
      if (failureReport) failureReport->assign("invalid background child cgroup bounds"_ctv);
      return false;
    }
    if (config.backgroundChildMemoryPercent == 0) return container->backgroundChildCgroup < 0;
    if (container->backgroundChildCgroup >= 0) return true;
    const int fd = openat(container->cgroup, "../background", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
    {
      if (failureReport) failureReport->snprintf<"failed to reopen the background child cgroup: {}"_ctv>(
          String(strerror(errno)));
      return false;
    }
    container->backgroundChildCgroup = fd;
    return true;
  }

  static void closeContainerStartupFailureChannel(Container *container)
  {
    if (container != nullptr && container->startupFailureFD >= 0)
    {
      close(container->startupFailureFD);
      container->startupFailureFD = -1;
    }
  }

  // The reason for a child that exited 125 before exec: its validated
  // failure packet, else the crash report it may have left in its rootfs,
  // else the bare step-less reason. Bounded for the crash report's wire bound.
  static void containerStartupFailureReason(Container *container, String& reason)
  {
    reason.clear();
    ContainerStartupFailure failure = {};
    const ContainerStartupFailureReceive received =
        containerStartupFailureReceive(container ? container->startupFailureFD : -1, failure);
    if (received == ContainerStartupFailureReceive::received)
    {
      String detail = {};
      detail.append(failure.text, failure.textBytes);
      formatContainerStartupFailure(reason, failure.step, failure.error, detail, prodigyContainerStartupFailureReasonMaxBytes);
      return;
    }
    if (received == ContainerStartupFailureReceive::invalid)
    {
      formatContainerStartupFailure(reason, ContainerStartupStep::startupSync, EPROTO,
                                    "child sent an invalid startup failure report"_ctv,
                                    prodigyContainerStartupFailureReasonMaxBytes);
      return;
    }
    String crashReport = {};
    if (container != nullptr && container->rootfsPath.size() > 0)
    {
      String path = {};
      path.assign(container->rootfsPath);
      path.append("/crashreport.txt"_ctv);
      prodigyReadContainerReportFile(path, crashReport);
    }
    if (crashReport.size() > 0 && isContainerStartupFailureReason(crashReport))
    {
      reason.assign(crashReport.substr(0, std::min<uint64_t>(crashReport.size(), prodigyContainerStartupFailureReasonMaxBytes), Copy::yes));
      trimTrailingWhitespace(reason);
      return;
    }
    formatContainerStartupFailure(reason, ContainerStartupStep::none, 0, crashReport, prodigyContainerStartupFailureReasonMaxBytes);
  }

  // startContainerProcessAsync's failure paths set errno to the failed step's
  // cause and return; these cleanups run after that, while startContainer
  // reads errno. Their own close, mkdir or unlink failures (EBADF, EEXIST,
  // ENOENT) must never replace the step's errno, or a report names a cause
  // that did not happen.
  struct StartupOutputLogCleanup {
    int *fds = nullptr;

    ~StartupOutputLogCleanup()
    {
      const int stepErrno = errno;
      if (fds != nullptr)
      {
        for (uint8_t index = 0; index < 2; ++index)
        {
          if (fds[index] >= 0)
          {
            close(fds[index]);
          }
        }
      }
      errno = stepErrno;
    }
  };

  struct StartupNeuronListenerCleanup {
    Container *container = nullptr;
    int *listenerFD = nullptr;
    bool released = false;

    ~StartupNeuronListenerCleanup()
    {
      const int stepErrno = errno;
      if (listenerFD != nullptr && *listenerFD >= 0)
      {
        close(*listenerFD);
        *listenerFD = -1;
      }
      if (released == false)
      {
        ContainerManager::cleanupContainerNeuronListener(container);
      }
      errno = stepErrno;
    }
  };

  // Every Neuron-side step before the child execs names itself and its errno
  // in failureReport (see startContainerProcessAsync for the steps); the
  // child's own steps arrive later over the startup failure channel.
  //
  // The start suspends on the Ring (see startContainerProcessAsync). When it
  // resumes false, the caller must check that the container still exists
  // before touching it: a start abandoned because the container was destroyed
  // meanwhile reports ECANCELED and leaves it alone.
  static ProdigyHostTask<bool> startContainerAsync(Container *container, bool isRestart = false, String *failureReport = nullptr,
                                                   std::function<bool()> current = {})
  {
    ContainerStartupStep step = ContainerStartupStep::admission;
    String localFailure = {};
    String *failure = failureReport ? failureReport : &localFailure;
    const std::weak_ptr<uint8_t> lifetime = container ? container->storageLifetime : std::weak_ptr<uint8_t> {};
    errno = 0;
    if (co_await startContainerProcessAsync(container, isRestart, failure, step, std::move(current)))
    {
      co_return true;
    }
    const int stepErrno = errno;
    if (lifetime.expired() == false)
    {
      closeContainerStartupFailureChannel(container);
    }
    if (failure->size() == 0)
    {
      failure->assign("container start failed"_ctv);
    }
    nameContainerStartupFailure(failure, step, stepErrno);
    co_return false;
  }

  // A child cloned for a start that then failed: kill it and hand it to the
  // Ring's reaper instead of waiting for it here, and close the start's
  // pidfd. Preserves errno, which names the failed step.
  static void abandonStartupChild(pid_t childPid, int& pidfd)
  {
    const int stepErrno = errno;
    (void)ProdigyKilledChildReaper::killAndReap(childPid, "container startup child");
    if (pidfd > 0)
    {
      close(pidfd);
      pidfd = -1;
    }
    errno = stepErrno;
  }

  // The container was deleted while its start was suspended: close the
  // descriptors the start still owns (never the container's own, which its
  // destroy path closes), hand the child to the reaper, errno = ECANCELED.
  static void abandonStartOfDeletedContainer(pid_t childPid, std::initializer_list<int> startOwnedFDs)
  {
    for (int fd : startOwnedFDs)
    {
      if (fd >= 0) close(fd);
    }
    int unownedPidfd = -1;
    errno = ECANCELED;
    abandonStartupChild(childPid, unownedPidfd);
  }

  // Waits on the Ring for a startup descriptor to become readable.
  static ProdigyHostCompletion<ProdigyRingReadableWait::Outcome> awaitStartupReadable(int fd, uint64_t timeoutMs)
  {
    return ProdigyRingReadableWait::await(fd, timeoutMs);
  }

  // Starts the container's process. It suspends at most three times, each on
  // the Ring and never blocking it:
  //   1. the child's first startup handshake byte (a Ring poll bounded by
  //      containerStartupHandshakeTimeoutMs);
  //   2. only if that handshake failed, up to 200 ms for the child's exit, to
  //      name how it ended;
  //   3. the host netkit peer's udev initialization, inside setupNetworkAsync.
  // After each, the container is re-checked:
  //   - destroyed (its lifetime token expired): nothing of it is touched. The
  //     child is handed to the reaper, the start's own descriptors close, and
  //     the neuron listener, unix pair half, pidfd and network are left to the
  //     destroy path that already owns them. errno = ECANCELED.
  //   - pending destroy, or `current` says the start is no longer wanted: the
  //     ordinary failure path for that step runs, in its existing order, with
  //     errno = ECANCELED.
  // A child of any failed start is killed and reaped on the Ring without
  // waiting for it here (abandonStartupChild).
  static ProdigyHostTask<bool> startContainerProcessAsync(Container *container, bool isRestart, String *failureReport, ContainerStartupStep& step,
                                                          std::function<bool()> current = {})
  {
    step = ContainerStartupStep::admission;
    if (container == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("container is unavailable"_ctv);
      }
      errno = EINVAL;
      co_return false;
    }
    const std::weak_ptr<uint8_t> lifetime = container->storageLifetime;
    // Valid only while lifetime has not expired.
    auto stillWanted = [&]() -> bool {
      return container->pendingDestroy == false && (!current || current());
    };
    closeContainerStartupFailureChannel(container);
    container->networkCleanupComplete = false;
    container->networkCleanupPending = false;
    container->networkDeviceObserveOnly = false;
    container->networkDeviceRetirementIfidx = 0;
    container->networkCleanupAttempts = 0;
    if (approveCapabilities(container->plan) == false)
    {
      if (failureReport)
      {
        failureReport->assign(
            "host network namespace or requested capability is not approved"_ctv);
      }
      errno = EPERM;
      co_return false;
    }
    step = ContainerStartupStep::cgroup;
    if (container->cgroup < 0)
    {
      if (failureReport)
      {
        failureReport->assign("container cgroup is unavailable"_ctv);
      }
      errno = EBADF;
      co_return false;
    }
    if (!ensureIsolatedChildCgroupDescriptors(container, failureReport)) co_return false;
    if (!ensureBackgroundChildCgroupDescriptor(container, failureReport)) co_return false;
    ensureSigchldIsWaitable();

    step = ContainerStartupStep::mkdir;
    if (prepareContainerArtifactParent(failureReport) == false)
    {
      co_return false;
    }

    if (container->artifactRootPath.size() == 0)
    {
      if (ContainerStoreRoot::containersEntry(container->name, container->artifactRootPath, "container start") == false)
      {
        if (failureReport) failureReport->assign("container name is not a valid store entry"_ctv);
        co_return false;
      }
    }

    if (container->rootfsPath.size() == 0)
    {
      container->rootfsPath.assign(container->artifactRootPath);
      container->rootfsPath.append("/rootfs"_ctv);
    }

    step = ContainerStartupStep::rootfs;
    container->artifactQuotaVerified = enforceArtifactQuota(container->artifactRootPath, container->plan.filesystemMB(),
                                                            false, failureReport);
    if (!container->artifactQuotaVerified)
      co_return false;
    if (container->executePath.size() == 0 || container->executeArchitecture == MachineCpuArchitecture::unknown)
    {
      String launchMetadataFailure = {};
      if (loadContainerLaunchMetadata(container, &launchMetadataFailure) == false)
      {
        const int launchMetadataErrno = errno;
        if (failureReport)
        {
          failureReport->snprintf<"launch metadata load failed for container {itoa}: {}"_ctv>(
              container->plan.uuid,
              launchMetadataFailure);
        }

        errno = launchMetadataErrno;
        co_return false;
      }
    }

    step = ContainerStartupStep::identity;
    int parentSupplementaryGroupCount = getgroups(0, nullptr);
    if (parentSupplementaryGroupCount < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to inspect parent supplementary groups for container {itoa}: {}"_ctv>(
            container->plan.uuid,
            String(strerror(errno)));
      }
      co_return false;
    }
    if (parentSupplementaryGroupCount > 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"parent supplementary groups not cleared for container {itoa}: count={itoa}"_ctv>(
            container->plan.uuid,
            uint64_t(uint32_t(parentSupplementaryGroupCount)));
      }
      errno = EPERM;
      co_return false;
    }

    int containerOutputLogFDs[2] = {-1, -1};
    StartupOutputLogCleanup containerOutputLogCleanup {containerOutputLogFDs};
    step = ContainerStartupStep::output;
    if (prepareContainerOutputLogs(container, containerOutputLogFDs[0], containerOutputLogFDs[1], failureReport) == false)
    {
      co_return false;
    }

    int neuronListenerFD = -1;
    StartupNeuronListenerCleanup neuronListenerCleanup;
    neuronListenerCleanup.container = container;
    neuronListenerCleanup.listenerFD = &neuronListenerFD;
    step = ContainerStartupStep::descriptors;
    if (prepareContainerNeuronListener(container, neuronListenerFD, failureReport) == false)
    {
      co_return false;
    }

    int socs[2] = {-1, -1};
    auto closeNeuronSocketPair = [&]() -> void {
      if (socs[0] >= 0)
      {
        close(socs[0]);
        socs[0] = -1;
      }
      if (socs[1] >= 0)
      {
        close(socs[1]);
        socs[1] = -1;
      }
    };

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, socs) != 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"socketpair failed for container {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(errno)));
      }
      co_return false;
    }

    // The child's one failure packet (step, errno, bounded text) travels on
    // this pair; exec closes the child's end (close-on-exec), so a started
    // workload leaves it empty.
    int startupFailureChannel[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, startupFailureChannel) != 0)
    {
      const int channelErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"socketpair(startupFailure) failed for container {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(channelErrno)));
      }
      closeNeuronSocketPair();
      errno = channelErrno;
      co_return false;
    }
    container->startupFailureFD = startupFailureChannel[0];
    // The start owns this end until it succeeds. If the container is deleted
    // while the start is suspended, nothing else closes it.
    const int startupFailureReadFD = startupFailureChannel[0];

    int startupSync[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, startupSync) != 0)
    {
      const int syncErrno = errno;
      if (failureReport)
      {
        failureReport->snprintf<"socketpair(startupSync) failed for container {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(syncErrno)));
      }
      close(startupFailureChannel[1]);
      closeNeuronSocketPair();
      errno = syncErrno;
      co_return false;
    }

    step = ContainerStartupStep::securityPolicy;
    String seccompBuildFailure = {};
    scmp_filter_ctx containerSeccomp = buildContainerSyscallFilter(container, &seccompBuildFailure);
    if (containerSeccomp == nullptr)
    {
      const int seccompErrno = (errno != 0) ? errno : EINVAL;
      if (failureReport)
      {
        if (seccompBuildFailure.size() > 0)
        {
          failureReport->assign(seccompBuildFailure);
        }
        else
        {
          failureReport->snprintf<"failed to build seccomp filter for container {itoa}"_ctv>(container->plan.uuid);
        }
      }

      close(startupSync[0]);
      close(startupSync[1]);
      close(startupFailureChannel[1]);
      closeNeuronSocketPair();
      errno = seccompErrno;
      co_return false;
    }

    struct StartupSyncPayload {
      uint8_t startSignal = 0;
      bool initialPairingsReady = false;
      pid_t idMapPID = -1;
      // The Neuron attached the rootfs's idmapped tree (SCM_RIGHTS).
      bool idmappedRootTree = false;
    };

    struct clone_args args;
    memset(&args, 0, sizeof(args));
    args.pidfd = (uint64_t)&container->pidfd;
    args.exit_signal = SIGCHLD;
    args.flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_PIDFD;

    bool useUserNamespace = true;

    if (useUserNamespace)
    {
      args.flags |= CLONE_NEWUSER;
    }

    if (container->plan.useHostNetworkNamespace == false)
    {
      args.flags |= CLONE_NEWNET;
      container->netdevs.setNames(String {container->plan.fragment});
    }

    if (container->cgroup >= 0)
    {
      step = ContainerStartupStep::cgroup;
      int cgroupEvents = openat(container->cgroup, "cgroup.events", O_RDONLY | O_CLOEXEC);
      if (cgroupEvents < 0)
      {
        const int cgroupErrno = errno;
        seccomp_release(containerSeccomp);
        if (failureReport)
        {
          failureReport->snprintf<"container cgroup became unavailable for {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(cgroupErrno)));
        }
        close(startupSync[0]);
        close(startupSync[1]);
        close(startupFailureChannel[1]);
        closeNeuronSocketPair();
        errno = cgroupErrno;
        co_return false;
      }
      close(cgroupEvents);
      args.flags |= CLONE_INTO_CGROUP;
      args.cgroup = uint64_t(container->cgroup);
    }
    else
    {
      args.cgroup = 0;
    }

    step = ContainerStartupStep::clone;
    container->pid = syscall(SYS_clone3, &args, sizeof(struct clone_args));

    if (container->pid < 0)
    {
      const int cloneErrno = errno;
      seccomp_release(containerSeccomp);
      if (failureReport)
      {
        failureReport->snprintf<"clone3 failed for container {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(cloneErrno)));
      }

      close(startupSync[0]);
      close(startupSync[1]);
      close(startupFailureChannel[1]);
      closeNeuronSocketPair();
      errno = cloneErrno;
      co_return false;
    }

    if (container->pid == 0) // child
    {
      close(startupSync[1]);
      close(startupFailureChannel[0]);
      container->startupFailureFD = -1;
      const int startupFailureFD = startupFailureChannel[1];
      if (socs[0] >= 0)
      {
        close(socs[0]);
      }
      bool insideContainerRoot = false;
      // Every pre-exec step that fails names itself and its errno to the
      // Neuron over the startup failure channel, then exits 125.
      auto failStartup = [&](ContainerStartupStep failedStep, int failedErrno, const char *stage, const String *detail = nullptr) -> void {
        String text = {};
        if (stage != nullptr)
        {
          text.assign(stage);
        }
        if (detail != nullptr && detail->size() > 0)
        {
          if (text.size() > 0) text.append(": "_ctv);
          text.append(*detail);
        }
        containerStartupFailureSend(startupFailureFD, failedStep, failedErrno,
                                    reinterpret_cast<const char *>(text.data()), text.size());
        String report = {};
        formatContainerStartupFailure(report, failedStep, failedErrno, text);
        // The workload stderr log keeps the named line with its full detail
        // (the packet's text is bounded) even when the rootfs cannot take
        // crashreport.txt.
        const int failureLogFD = containerOutputLogFDs[1] >= 0 ? containerOutputLogFDs[1] : STDERR_FILENO;
        (void)write(failureLogFD, report.data(), report.size());
        (void)write(failureLogFD, "\n", 1);
        if (insideContainerRoot)
        {
          Filesystem::openWriteAtClose(-1, "/crashreport.txt"_ctv, report);
        }
        else if (container->rootfsPath.size() > 0)
        {
          String path = {};
          path.assign(container->rootfsPath);
          path.append("/crashreport.txt"_ctv);
          Filesystem::openWriteAtClose(-1, path, report);
        }
        _exit(containerStartupFailureExitCode);
      };

      String privilegedFDCloseFailure = {};
      if (closeContainerChildPrivilegedFDs(container, &privilegedFDCloseFailure) == false)
      {
        const int closeErrno = errno;
        basics_log("startContainer failed to close inherited privileged fds uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   privilegedFDCloseFailure.c_str());
        failStartup(ContainerStartupStep::descriptors, closeErrno, "close privileged fds", &privilegedFDCloseFailure);
      }

      const uint8_t groupsEmpty = 1;
      if (getgroups(0, nullptr) != 0 ||
          write(startupSync[0], &groupsEmpty, sizeof(groupsEmpty)) != ssize_t(sizeof(groupsEmpty)))
      {
        const int groupsErrno = (errno != 0) ? errno : EPERM;
        String groupsFailure = {};
        groupsFailure.snprintf<"failed to clear supplementary groups errno={itoa}({})"_ctv>(groupsErrno, String(strerror(groupsErrno)));
        failStartup(ContainerStartupStep::identity, groupsErrno, "supplementary group handshake", &groupsFailure);
      }

      StartupSyncPayload startupPayload;
      iovec startupIO = {&startupPayload, sizeof(startupPayload)};
      msghdr startupMessage = {};
      startupMessage.msg_iov = &startupIO; startupMessage.msg_iovlen = 1;
      // The startup sync carries at most the rootfs's idmapped tree, and only
      // when the payload says so; anything else fails closed below.
      alignas(struct cmsghdr) uint8_t startupControl[CMSG_SPACE(sizeof(int))] = {};
      startupMessage.msg_control = startupControl;
      startupMessage.msg_controllen = sizeof(startupControl);
      errno = 0;
      ssize_t startupRead = recvmsg(startupSync[0], &startupMessage, MSG_CMSG_CLOEXEC);
      const int startupReadErrno = errno;
      close(startupSync[0]);
      bool childUsesUserNamespace = useUserNamespace;
      int idmappedRootTreeFD = -1;
      uint32_t startupDescriptorCount = 0;
      bool startupControlValid = true;
      if (startupRead > 0)
      {
        for (struct cmsghdr *control = CMSG_FIRSTHDR(&startupMessage); control != nullptr;
             control = CMSG_NXTHDR(&startupMessage, control))
        {
          if (control->cmsg_level == SOL_SOCKET && control->cmsg_type == SCM_RIGHTS &&
              control->cmsg_len == CMSG_LEN(sizeof(int)) && startupDescriptorCount == 0)
          {
            memcpy(&idmappedRootTreeFD, CMSG_DATA(control), sizeof(int));
            startupDescriptorCount += 1;
          }
          else
          {
            startupControlValid = false;
          }
        }
      }

      if (startupRead != ssize_t(sizeof(startupPayload)) || (startupMessage.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
          startupPayload.startSignal != 1 || (childUsesUserNamespace && startupPayload.idMapPID <= 0) ||
          startupControlValid == false ||
          startupDescriptorCount != (startupPayload.idmappedRootTree ? 1u : 0u) ||
          (startupPayload.idmappedRootTree && childUsesUserNamespace == false))
      {
        String startupFailure = {};
        startupFailure.snprintf<"read={itoa} signal={itoa} idMapPID={itoa} userns={itoa} flags={itoa} fds={itoa} tree={itoa}"_ctv>(
            int64_t(startupRead),
            uint64_t(startupPayload.startSignal),
            int64_t(startupPayload.idMapPID),
            uint64_t(childUsesUserNamespace),
            uint64_t(startupMessage.msg_flags),
            uint64_t(startupDescriptorCount),
            uint64_t(startupPayload.idmappedRootTree));
        failStartup(ContainerStartupStep::startupSync, (startupRead < 0 && startupReadErrno != 0) ? startupReadErrno : EPROTO,
                    "startup sync", &startupFailure);
      }

      if (rawClonedChildSetresIDs(0, 0) == false)
      {
        const int identityErrno = errno;
        String identityFailure = {};
        identityFailure.snprintf<"failed to establish namespace root errno={itoa}({})"_ctv>(identityErrno, String(strerror(identityErrno)));
        failStartup(ContainerStartupStep::identity, identityErrno, "namespace root", &identityFailure);
      }


      String noNewPrivsFailure = {};
      if (setContainerNoNewPrivileges(container, &noNewPrivsFailure) == false)
      {
        const int noNewPrivsErrno = errno;
        basics_log("startContainer failed to set no_new_privs uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   noNewPrivsFailure.c_str());
        failStartup(ContainerStartupStep::securityPolicy, noNewPrivsErrno, "no_new_privs", &noNewPrivsFailure);
      }

      String mountRootFailure = {};
      ContainerStartupStep mountRootStep = ContainerStartupStep::mount;
      int mountRootErrno = 0;
      if (mountRootFSInCurrentNamespace(container, isRestart, idmappedRootTreeFD,
                                        &mountRootFailure, &mountRootStep, &mountRootErrno) == false)
      {
        failStartup(mountRootStep, mountRootErrno, nullptr, &mountRootFailure);
      }
      if (idmappedRootTreeFD >= 0)
      {
        close(idmappedRootTreeFD);
        idmappedRootTreeFD = -1;
      }

      insideContainerRoot = true;

      if (sethostname("x", 1) != 0)
      {
        const int hostnameErrno = errno;
        basics_log("startContainer sethostname failed uuid=%llu errno=%d(%s)\n",
                   (unsigned long long)container->plan.uuid,
                   errno,
                   strerror(errno));
        failStartup(ContainerStartupStep::hostname, hostnameErrno, "sethostname");
      }

      if (setdomainname("x", 1) != 0)
      {
        const int domainErrno = errno;
        basics_log("startContainer setdomainname failed uuid=%llu errno=%d(%s)\n",
                   (unsigned long long)container->plan.uuid,
                   errno,
                   strerror(errno));
        failStartup(ContainerStartupStep::hostname, domainErrno, "setdomainname");
      }

      String fastOpenFailure = {};
      if (container->plan.useHostNetworkNamespace == false && enableContainerTCPFastOpen(container->plan.uuid, &fastOpenFailure) == false)
      {
        const int fastOpenErrno = errno;
        basics_log("startContainer failed to enable tcp_fastopen uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   fastOpenFailure.c_str());
        failStartup(ContainerStartupStep::sysctl, fastOpenErrno, "tcp_fastopen", &fastOpenFailure);
      }

      String policyFailure = {};
      if (applyContainerPostMountExecutionSecurityPolicy(container, &policyFailure, containerSeccomp) == false)
      {
        const int policyErrno = errno;
        basics_log("startContainer failed to apply post-mount security policy uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   policyFailure.c_str());
        failStartup(ContainerStartupStep::securityPolicy, policyErrno, "post-mount", &policyFailure);
      }

      if (chdir(container->executeCwd.c_str()) != 0)
      {
        const int chdirErrno = errno;
        String chdirFailure = {};
        chdirFailure.snprintf<"cwd={} errno={itoa}({})"_ctv>(container->executeCwd, chdirErrno, String(strerror(chdirErrno)));
        basics_log("startContainer chdir failed uuid=%llu cwd=%s errno=%d(%s)\n",
                   (unsigned long long)container->plan.uuid,
                   container->executeCwd.c_str(),
                   errno,
                   strerror(errno));
        failStartup(ContainerStartupStep::chdir, chdirErrno, container->executeCwd.c_str());
      }

      if (prodigyClearInheritedContainerEnvironment() == false)
      {
        const int environmentErrno = (errno != 0) ? errno : EINVAL;
        failStartup(ContainerStartupStep::environment, environmentErrno, "clear inherited environment");
      }

      int execNeuronFD = socs[1];
      int execNeuronListenerFD = neuronListenerFD;
      String execDescriptorFailure = {};
      if (moveContainerExecDescriptorAboveMinimum(execNeuronFD, &execDescriptorFailure) == false)
      {
        basics_log("startContainer failed to move inherited neuron fd uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   execDescriptorFailure.c_str());
        failStartup(ContainerStartupStep::descriptors, EBADF, "move neuron fd", &execDescriptorFailure);
      }
      if (moveContainerExecDescriptorAboveMinimum(execNeuronListenerFD, &execDescriptorFailure) == false)
      {
        basics_log("startContainer failed to move inherited neuron listener fd uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   execDescriptorFailure.c_str());
        failStartup(ContainerStartupStep::descriptors, EBADF, "move neuron listener fd", &execDescriptorFailure);
      }

      int execParamsFD = -1;
      Vector<int32_t> execIsolatedChildCgroups;
      execIsolatedChildCgroups.reserve(container->isolatedChildCgroups.size());
      for (int inheritedFD : container->isolatedChildCgroups)
      {
        int execFD = inheritedFD;
        if (moveContainerExecDescriptorAboveMinimum(execFD, &execDescriptorFailure) == false)
        {
          failStartup(ContainerStartupStep::descriptors, EBADF, "move isolated child cgroup fd", &execDescriptorFailure);
        }
        execIsolatedChildCgroups.push_back(execFD);
      }
      int32_t execBackgroundChildCgroup = -1;
      if (container->backgroundChildCgroup >= 0)
      {
        int execFD = container->backgroundChildCgroup;
        if (moveContainerExecDescriptorAboveMinimum(execFD, &execDescriptorFailure) == false)
        {
          failStartup(ContainerStartupStep::descriptors, EBADF, "move background child cgroup fd", &execDescriptorFailure);
        }
        execBackgroundChildCgroup = execFD;
      }
      String listenerFDText = {};
      listenerFDText.assignItoa(uint64_t(execNeuronListenerFD));
      if (setenv("PRODIGY_NEURON_LISTENER_FD", listenerFDText.c_str(), 1) != 0)
      {
        const int listenerEnvironmentErrno = errno;
        failStartup(ContainerStartupStep::environment, listenerEnvironmentErrno, "PRODIGY_NEURON_LISTENER_FD");
      }

      // The workload writes /crashreport.txt and /bootstage.txt only while its
      // "/" is the root recorded here, after pivot_root.
      char containerRootIdentity[64];
      if (prodigyFormatContainerRootIdentity(containerRootIdentity, sizeof(containerRootIdentity)) == 0 ||
          setenv(PRODIGY_CONTAINER_ROOT_ENVIRONMENT, containerRootIdentity, 1) != 0)
      {
        const int rootEnvironmentErrno = (errno != 0) ? errno : EINVAL;
        failStartup(ContainerStartupStep::environment, rootEnvironmentErrno, PRODIGY_CONTAINER_ROOT_ENVIRONMENT);
      }

      ContainerParameters parameters;
      parameters.uuid = container->plan.uuid;
      parameters.deploymentID = container->plan.config.deploymentID();
      parameters.taskAttemptNumber = container->plan.taskAttemptNumber;
      parameters.neuronFD = execNeuronFD;
      parameters.justCrashed = isRestart;

      parameters.memoryMB = container->plan.config.memoryMB;
      parameters.storageMB = container->plan.config.storageMB;
      parameters.nLogicalCores = uint16_t(applicationSharedCPUCoreHint(container->plan.config));
      parameters.isolatedChildCgroups = execIsolatedChildCgroups;
      parameters.backgroundChildCgroup = execBackgroundChildCgroup;
      parameters.cpuMode = container->plan.config.cpuMode;
      parameters.requestedCPUMillis = applicationRequestedCPUMillis(container->plan.config);
      if (container->plan.usesIsolatedCPUs())
      {
        parameters.lowCPU = container->lcores[0];
        parameters.highCPU = container->lcores[container->plan.config.nLogicalCores - 1];
      }
      else
      {
        parameters.lowCPU = -1;
        parameters.highCPU = -1;
      }

      if (prodigyFillContainerStartupIdentity(container->plan, startupPayload.initialPairingsReady, parameters) == false)
      {
        failStartup(ContainerStartupStep::parameters, EINVAL, "container application name is not reserved or invalid");
      }
      parameters.wormholes = container->plan.wormholes;
      parameters.whiteholes = container->plan.whiteholes;
      parameters.statefulTopology = container->plan.statefulTopology;
      for (const IPPrefix& address : container->plan.addresses)
      {
        if (address.network.is6)
        {
          parameters.private6 = address;
          break;
        }
      }

      prodigyBuildContainerStartupFlags(container->plan, parameters.flags);

      parameters.hasCredentialBundle = container->plan.hasCredentialBundle;
      if (parameters.hasCredentialBundle)
      {
        parameters.credentialBundle = container->plan.credentialBundle;
      }

      if (parameters.hasCredentialBundle || container->plan.wormholes.empty() == false)
      {
        basics_log(
            "startContainer params appID=%u uuid=%llu hasCredentialBundle=%u tlsIdentities=%u apiCredentials=%u wormholes=%u whiteholes=%u\n",
            unsigned(container->plan.config.applicationID),
            (unsigned long long)container->plan.uuid,
            unsigned(parameters.hasCredentialBundle),
            unsigned(parameters.credentialBundle.tlsIdentities.size()),
            unsigned(parameters.credentialBundle.apiCredentials.size()),
            unsigned(parameters.wormholes.size()),
            unsigned(parameters.whiteholes.size()));
      }

      if (container->plan.useHostNetworkNamespace == false && container->plan.whiteholes.empty() == false)
      {
        enableWhiteholeNonlocalBind(container->plan);
      }

      bool needsFullStatefulPayload = (parameters.ownRoles != 0 || parameters.statefulTopology.configured());

      // ProdigyWire covers the compact stateless startup path. Wormhole and
      // whitehole startup data plus stateful topology metadata use the full
      // container-parameter serializer.
      String serializedParameters;
      if (parameters.wormholes.empty() == false || parameters.whiteholes.empty() == false || needsFullStatefulPayload)
      {
        if (ProdigyWire::serializeFullContainerParameters(serializedParameters, parameters) == false)
        {
          failStartup(ContainerStartupStep::parameters, EINVAL, "serialize full container params");
        }
      }
      else if (ProdigyWire::serializeContainerParameters(serializedParameters, parameters) == false)
      {
        failStartup(ContainerStartupStep::parameters, EINVAL, "serialize compact container params");
      }

      int pfd = Memfd::create("container.params"_ctv);
      if (pfd >= 0)
      {
        Memfd::writeAll(pfd, serializedParameters);
        // Move the inherited params memfd above the normal low-fd range so
        // the child can close everything else before exec without relying
        // on a fragile fixed descriptor number.
        execParamsFD = pfd;
        if (moveContainerExecDescriptorAboveMinimum(execParamsFD, &execDescriptorFailure) == false)
        {
          basics_log("startContainer failed to move inherited params fd uuid=%llu reason=%s\n",
                     (unsigned long long)container->plan.uuid,
                     execDescriptorFailure.c_str());
          failStartup(ContainerStartupStep::descriptors, EBADF, "move params fd", &execDescriptorFailure);
        }

        String paramsFDText = {};
        paramsFDText.assignItoa(uint64_t(execParamsFD));
        setenv("PRODIGY_PARAMS_FD", paramsFDText.c_str(), 1);
      }
      else
      {
        unsetenv("PRODIGY_PARAMS_FD");
        unsetenv("PRODIGY_NEURON_LISTENER_FD");
      }

      // Keep test-only stdbuf variables explicitly denied if a future
      // pre-exec step admits them after the allowlist boundary above.
      unsetenv("LD_PRELOAD");
      unsetenv("_STDBUF_I");
      unsetenv("_STDBUF_O");
      unsetenv("_STDBUF_E");

      for (const String& assignment : container->executeEnv)

      {
        uint64_t equalsIndex = 0;
        bool foundEquals = false;
        for (; equalsIndex < assignment.size(); ++equalsIndex)
        {
          if (assignment[equalsIndex] == '=')
          {
            foundEquals = true;
            break;
          }
        }

        if (foundEquals == false || equalsIndex == 0)
        {
          failStartup(ContainerStartupStep::environment, EINVAL, "invalid execute env assignment");
        }

        String key = {};
        key.append(reinterpret_cast<const char *>(assignment.data()), size_t(equalsIndex));

        String value = {};
        value.append(reinterpret_cast<const char *>(assignment.data() + equalsIndex + 1), size_t(assignment.size() - equalsIndex - 1));

        if (setenv(key.c_str(), value.c_str(), 1) != 0)
        {
          const int setenvErrno = errno;
          basics_log("startContainer setenv failed uuid=%llu key=%s errno=%d(%s)\n",
                     (unsigned long long)container->plan.uuid,
                     key.c_str(),
                     errno,
                     strerror(errno));
          String setenvFailure = {};
          setenvFailure.snprintf<"setenv {}"_ctv>(key);
          failStartup(ContainerStartupStep::environment, setenvErrno, nullptr, &setenvFailure);
        }
      }

      if (dup2(containerOutputLogFDs[0], STDOUT_FILENO) < 0 ||
          dup2(containerOutputLogFDs[1], STDERR_FILENO) < 0)
      {
        const int redirectErrno = errno;
        failStartup(ContainerStartupStep::output, redirectErrno, "redirect stdout/stderr");
      }
      close(containerOutputLogFDs[0]);
      close(containerOutputLogFDs[1]);
      containerOutputLogFDs[0] = -1;
      containerOutputLogFDs[1] = -1;

      Vector<int32_t> execAdditionalPreservedFDs = execIsolatedChildCgroups;
      if (execBackgroundChildCgroup >= 0)
      {
        execAdditionalPreservedFDs.push_back(execBackgroundChildCgroup);
      }
      if (execNeuronListenerFD >= 0)
      {
        execAdditionalPreservedFDs.push_back(execNeuronListenerFD);
      }
      if (startupFailureFD >= 0)
      {
        execAdditionalPreservedFDs.push_back(startupFailureFD);
      }
      if (closeAllContainerExecDescriptorsExcept(
              execNeuronFD,
              execParamsFD,
              execAdditionalPreservedFDs,
              &execDescriptorFailure) == false)
      {
        basics_log("startContainer failed to sanitize inherited exec fds uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   execDescriptorFailure.c_str());
        failStartup(ContainerStartupStep::descriptors, EBADF, "sanitize exec fds", &execDescriptorFailure);
      }

      extern char **environ;
      Vector<char *> args;
      args.reserve(container->executeArgs.size() + 2);
      args.push_back(const_cast<char *>(container->executePath.c_str()));
      for (String& arg : container->executeArgs)
      {
        args.push_back(const_cast<char *>(arg.c_str()));
      }
      args.push_back(nullptr);

      const char *argv0 = container->executePath.c_str();
      int binaryAccess = access(argv0, X_OK);
      int binaryAccessErrno = errno;
      int ldAccess = access("/lib64/ld-linux-x86-64.so.2", R_OK);
      int ldAccessErrno = errno;
      int usrLdAccess = access("/usr/lib64/ld-linux-x86-64.so.2", R_OK);
      int usrLdAccessErrno = errno;
      execve(argv0, args.data(), environ);
      int execErrno = errno;
      String execFailureReport = {};
      execFailureReport.snprintf<"execve failed path={} errno={itoa}({}) bin={itoa}({itoa}) ld={itoa}({itoa}) usrld={itoa}({itoa})"_ctv>(
          container->executePath,
          execErrno,
          String(strerror(execErrno)),
          binaryAccess,
          binaryAccessErrno,
          ldAccess,
          ldAccessErrno,
          usrLdAccess,
          usrLdAccessErrno);
      Filesystem::openWriteAtClose(-1, "/crashreport.txt"_ctv, execFailureReport);
      basics_log("startContainer execve failed uuid=%llu path=%s errno=%d(%s)\n",
                 (unsigned long long)container->plan.uuid,
                 argv0,
                 execErrno,
                 strerror(execErrno));
      basics_log("startContainer pre-exec access uuid=%llu bin=%d(%d) ld=%d(%d) usrld=%d(%d)\n",
                 (unsigned long long)container->plan.uuid,
                 binaryAccess,
                 binaryAccessErrno,
                 ldAccess,
                 ldAccessErrno,
                 usrLdAccess,
                 usrLdAccessErrno);

      // when PID 1, process only receive receives signals it has set a mask for.... so this doesn't really matter for us?
      failStartup(ContainerStartupStep::exec, execErrno, container->executePath.c_str());
    }
    else // host, clone doesn't return until child calls exec
    {
      prodigyTraceContainerStage("neuron-process-cloned", container->plan.config.deploymentID(), container->plan.uuid);
      seccomp_release(containerSeccomp);
      close(startupSync[0]);
      close(startupFailureChannel[1]);
      if (socs[1] >= 0)
      {
        close(socs[1]);
      }
      if (neuronListenerFD >= 0)
      {
        close(neuronListenerFD);
        neuronListenerFD = -1;
      }
      step = ContainerStartupStep::identity;
      const pid_t childPid = container->pid;
      uint8_t groupsCleared = 0;
      errno = 0;
      // The cloned child runs between clone and this write in a copy of a
      // multithreaded process; if it stalls there (a lock another Neuron
      // thread held at clone time), a plain read would hold this Ring
      // forever. Wait for the byte on a Ring poll bounded by a Ring timer,
      // then take the failure path below, which reports and kills the child.
      const ProdigyRingReadableWait::Outcome groupsReady =
          co_await awaitStartupReadable(startupSync[1], uint64_t(containerStartupHandshakeTimeoutMs));
      if (lifetime.expired())
      {
        // Destroyed while waiting: the destroy path owns the container's
        // pidfd and neuron listener; the pair halves are still the start's.
        neuronListenerCleanup.released = true;
        abandonStartOfDeletedContainer(childPid, {startupSync[1], socs[0], startupFailureReadFD});
        co_return false;
      }
      bool handshakeCompleted = false;
      if (stillWanted() == false)
      {
        errno = ECANCELED;
      }
      else if (groupsReady == ProdigyRingReadableWait::Outcome::timedOut)
      {
        errno = ETIMEDOUT;
      }
      else if (groupsReady == ProdigyRingReadableWait::Outcome::failed)
      {
        errno = EIO;
      }
      else
      {
        ssize_t received = -1;
        do received = recv(startupSync[1], &groupsCleared, sizeof(groupsCleared), MSG_DONTWAIT);
        while (received < 0 && errno == EINTR);
        handshakeCompleted = received == ssize_t(sizeof(groupsCleared)) && groupsCleared == 1;
      }
      if (handshakeCompleted == false)
      {
        const int groupsErrno = (errno != 0) ? errno : EPROTO;
        if (failureReport)
        {
          if (groupsErrno == ECANCELED)
          {
            failureReport->snprintf<"container {itoa} start was superseded during the supplementary group handshake"_ctv>(container->plan.uuid);
          }
          else
          {
            failureReport->snprintf<"supplementary group handshake failed for container {itoa}"_ctv>(container->plan.uuid);
          }
          // A child that failed before the handshake wrote its stage to the
          // workload's stderr log: name it, or the report says only that the
          // child is gone.
          char stage[512];
          const ssize_t staged = containerOutputLogFDs[1] >= 0 ? pread(containerOutputLogFDs[1], stage, sizeof(stage), 0) : -1;
          if (staged > 0)
          {
            ssize_t end = staged;
            while (end > 0 && (stage[end - 1] == '\n' || stage[end - 1] == '\0')) end -= 1;
            failureReport->append(": child: "_ctv);
            failureReport->append(stage, uint64_t(end));
          }
          // Name how the child ended (or that it still runs) before the kill
          // below hides it. Its pidfd turns readable when it exits; give it
          // up to 200 ms on the Ring.
          if (container->pidfd > 0)
          {
            (void)co_await awaitStartupReadable(container->pidfd, 200);
            if (lifetime.expired())
            {
              neuronListenerCleanup.released = true;
              abandonStartOfDeletedContainer(childPid, {startupSync[1], socs[0], startupFailureReadFD});
              co_return false;
            }
          }
          siginfo_t ended = {};
          const bool exited = waitid(P_PID, id_t(childPid), &ended, WEXITED | WNOHANG | WNOWAIT | __WALL) == 0 && ended.si_pid == childPid;
          if (exited == false) failureReport->append("; child still running"_ctv);
          else if (ended.si_code == CLD_EXITED) failureReport->snprintf_add<"; child exited with code {itoa}"_ctv>(int64_t(ended.si_status));
          else failureReport->snprintf_add<"; child killed by signal {itoa}"_ctv>(int64_t(ended.si_status));
        }
        close(startupSync[1]);
        if (socs[0] >= 0)
        {
          close(socs[0]);
        }
        errno = groupsErrno;
        abandonStartupChild(childPid, container->pidfd);
        co_return false;
      }
      step = ContainerStartupStep::idmap;
      if (useUserNamespace && mapIDs(container, failureReport) == false)
      {
        const int mapErrno = errno;
        close(startupSync[1]);
        if (socs[0] >= 0)
        {
          close(socs[0]);
        }

        abandonStartupChild(childPid, container->pidfd);

        errno = mapErrno;
        co_return false;
      }

      // Build the rootfs's idmapped tree for the child's namespace (it cannot
      // build one itself), and the rootfs directory's on-disk owner to match.
      // There is no other way to mount the rootfs: failure fails the launch
      // closed under the named step (idmap, or rootfs for the ownership).
      int idmappedRootTreeFD = -1;
      if (useUserNamespace)
      {
        String ownershipFailure = {};
        if (prepareIdmappedContainerRootfsForChild(container, idmappedRootTreeFD, &ownershipFailure, &step) == false)
        {
          const int ownershipErrno = errno;
          if (failureReport)
          {
            failureReport->assign(ownershipFailure);
          }
          close(startupSync[1]);
          if (socs[0] >= 0)
          {
            close(socs[0]);
          }
          abandonStartupChild(childPid, container->pidfd);
          errno = ownershipErrno;
          co_return false;
        }
      }

      prodigyTraceContainerStage("neuron-identity-prepared", container->plan.config.deploymentID(), container->plan.uuid);
      container->setUnixPairHalf(socs[0]);

      if (container->plan.requiresDatacenterUniqueTag)
      {
        Message::construct(container->wBuffer, ContainerTopic::datacenterUniqueTag, thisNeuron->datacenterUniqueTag());
      }

      if (container->plan.useHostNetworkNamespace == false)
      {
        step = ContainerStartupStep::network;
        // The udev wait inside resumes through this stack; it is retired
        // once its last consumer returns (see ReplacementWaitStack).
        struct NetworkWaitStack {
          ReplacementWaitStack *stack = new ReplacementWaitStack();
          ~NetworkWaitStack() { stack->finish(); }
        } networkWait;
        const bool networkReady = co_await container->setupNetworkAsync(networkWait.stack, failureReport,
            [&]() -> bool { return stillWanted(); });
        if (lifetime.expired())
        {
          // Destroyed during the udev wait: its destroy path owns the
          // container's pidfd, neuron listener, unix pair half and network.
          neuronListenerCleanup.released = true;
          abandonStartOfDeletedContainer(childPid, {idmappedRootTreeFD, startupSync[1], startupFailureReadFD});
          co_return false;
        }
        if (networkReady == false)
        {
          const int networkErrno = errno;
          if (idmappedRootTreeFD >= 0) close(idmappedRootTreeFD);
          close(startupSync[1]);
          if (socs[0] >= 0)
          {
            close(socs[0]);
          }
          // The container still names this now-closed process fd as its unfixed
          // pair half. A later destroyContainer would read that union as a live
          // fixed-file slot and abort the whole Neuron.
          if (container->isFixedFile == false && container->fd == socs[0])
          {
            container->fd = -1;
            container->isPair = false;
          }

          abandonStartupChild(childPid, container->pidfd);

          errno = networkErrno;
          co_return false;
        }
      }
      else
      {
        for (const IPPrefix& prefix : container->plan.addresses)
        {
          thisNeuron->eth.addIP(prefix);
        }

        // Host-netns containers still need datacenter-scoped mesh routes for
        // container-to-container probes and other mesh-targeted traffic.
        installContainerMeshRoutes(thisNeuron->eth);
      }

      if (container->plan.usesIsolatedCPUs())
      {
        // Apply an explicit affinity mask as a safety backstop even when cgroup
        // constraints are unavailable; this keeps container CPU usage bounded to
        // the scheduler-assigned logical cores.
        cpu_set_t affinity;
        CPU_ZERO(&affinity);

        uint16_t nAffinityCores = uint16_t(container->plan.logicalCores());
        for (uint16_t index = 0; index < nAffinityCores; index++)
        {
          uint16_t lcore = container->lcores[index];
          if (lcore < CPU_SETSIZE)
          {
            CPU_SET(lcore, &affinity);
          }
        }

        if (CPU_COUNT(&affinity) > 0)
        {
          if (sched_setaffinity(container->pid, sizeof(affinity), &affinity) != 0)
          {
            basics_log("startContainer sched_setaffinity failed pid=%d errno=%d(%s)\n",
                       int(container->pid), errno, strerror(errno));
          }
        }
      }

      // The forked child's plan predates pending control messages. Use socket
      // replay for that snapshot if a pairing is pending or its table is late.
      auto mapped = [&](const auto& byService) {
        for (const auto& [service, pairings] : byService.map)
          for (const auto& pairing : pairings)
            if (!container->pairingForwardingReady(pairing.address)) return false;
        return true;
      };
      const bool initialPairingsReady = !thisNeuron->hasPendingStartupPairings(container->plan.uuid) &&
          mapped(container->plan.subscriptionPairings) && mapped(container->plan.advertisementPairings);
      prodigyTraceContainerStage("neuron-network-prepared", container->plan.config.deploymentID(), container->plan.uuid);
      thisNeuron->pushContainer(container);
      StartupSyncPayload startupPayload;
      startupPayload.startSignal = 1;
      startupPayload.initialPairingsReady = initialPairingsReady;
      startupPayload.idMapPID = useUserNamespace ? container->pid : -1;
      startupPayload.idmappedRootTree = (idmappedRootTreeFD >= 0);
      iovec startupIO = {&startupPayload, sizeof(startupPayload)};
      msghdr startupMessage = {}; startupMessage.msg_iov = &startupIO; startupMessage.msg_iovlen = 1;
      alignas(struct cmsghdr) uint8_t startupControl[CMSG_SPACE(sizeof(int))] = {};
      if (idmappedRootTreeFD >= 0)
      {
        startupMessage.msg_control = startupControl;
        startupMessage.msg_controllen = sizeof(startupControl);
        struct cmsghdr *control = CMSG_FIRSTHDR(&startupMessage);
        control->cmsg_level = SOL_SOCKET;
        control->cmsg_type = SCM_RIGHTS;
        control->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(control), &idmappedRootTreeFD, sizeof(int));
      }
      step = ContainerStartupStep::startupSync;
      ssize_t startupWrite = sendmsg(startupSync[1], &startupMessage, MSG_NOSIGNAL);
      const int startupWriteErrno = errno;
      close(startupSync[1]);
      if (idmappedRootTreeFD >= 0)
      {
        close(idmappedRootTreeFD);
        idmappedRootTreeFD = -1;
      }
      if (startupWrite != ssize_t(sizeof(startupPayload)))
      {
        if (failureReport)
        {
          failureReport->snprintf<"startup sync write failed for container {itoa}: {}"_ctv>(container->plan.uuid, String(strerror(startupWriteErrno)));
        }
        thisNeuron->popContainer(container); releaseUnpublishedContainerSocket(container);
        abandonStartupChild(childPid, container->pidfd);
        errno = startupWriteErrno;
        co_return false;
      }

      appendContainerTrace(container,
                           "startContainer after-push pendingSend=%d pendingRecv=%d outstanding=%llu isFixed=%d fslot=%d registeredFD=%d fd=%d\n",
                           int(container->pendingSend),
                           int(container->pendingRecv),
                           (unsigned long long)container->queuedSendOutstandingBytes(),
                           int(container->isFixedFile),
                           container->fslot,
                           (container->isFixedFile && container->fslot >= 0 ? Ring::getFDFromFixedFileSlot(container->fslot) : container->fd),
                           container->fd);
      Ring::queueRecv(container);
      appendContainerTrace(container,
                           "startContainer after-queueRecv pendingSend=%d pendingRecv=%d outstanding=%llu\n",
                           int(container->pendingSend),
                           int(container->pendingRecv),
                           (unsigned long long)container->queuedSendOutstandingBytes());
      queueContainerWaitid(container);
      seedDynamicData(container);

      String pendingMarkerFailure = {};
      if (clearContainerCreatePendingMarker(container->artifactRootPath, &pendingMarkerFailure) == false)
      {
        basics_log("startContainer failed to clear pending-create marker uuid=%llu artifactRoot=%s reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   container->artifactRootPath.c_str(),
                   pendingMarkerFailure.c_str());
      }

      if (container->cgroup >= 0)
      {
        Filesystem::openWriteAtClose(container->cgroup, "cgroup.freeze"_ctv, "0"_ctv);
      }

      // The control stream's receive is already pending, so a receive
      // timeout here could never arm: the deadline has its own timer.
      container->armHealthDeadline();
      appendContainerTrace(container,
                           "startContainer after-health-deadline pendingSend=%d pendingRecv=%d pendingSendBytes=%u outstanding=%llu isFixed=%d fslot=%d registeredFD=%d\n",
                           int(container->pendingSend),
                           int(container->pendingRecv),
                           unsigned(container->pendingSendBytes),
                           (unsigned long long)container->queuedSendOutstandingBytes(),
                           int(container->isFixedFile),
                           container->fslot,
                           (container->isFixedFile && container->fslot >= 0 ? Ring::getFDFromFixedFileSlot(container->fslot) : container->fd));
      neuronListenerCleanup.released = true;
      co_return true;
    }

    co_return false;
  }

  // Coroutine arguments must own every value used after suspension. Callers
  // commonly supply a handler-local or temporary metric policy.
  static void spinContainer(ContainerPlan plan, uint128_t replaceContainerUUID,
                            NeuronContainerMetricPolicy metricPolicy)
  {
#if PRODIGY_DEBUG
    PRODIGY_DEBUG_LOG("executeWork spinContainer deploymentID=%llu containerUUID=%llu replaceUUID=%llu lifecycle=construct-or-updateInPlace\n",
                      (unsigned long long)plan.config.deploymentID(),
                      (unsigned long long)plan.uuid,
                      (unsigned long long)replaceContainerUUID);
#endif
    const uint64_t launchAdmissionGeneration =
        thisNeuron != nullptr ? thisNeuron->beginPendingContainerLaunch(plan) : 0;
    if (thisNeuron != nullptr && launchAdmissionGeneration == 0)
    {
      // Duplicate transport/recovery frames converge on the original launch.
      co_return;
    }
    struct PendingLaunchScope {
      NeuronBase *neuron = nullptr;
      uint128_t uuid = 0;
      uint64_t admissionGeneration = 0;
      ~PendingLaunchScope()
      {
        if (neuron != nullptr)
        {
          // A started launch already answered its confirmation request; any
          // other ending answers through its failure report or a kill.
          neuron->forgetContainerLaunchConfirmation(uuid);
          neuron->finishPendingContainerLaunch(uuid, admissionGeneration);
        }
      }
    } pendingLaunch {thisNeuron, plan.uuid, launchAdmissionGeneration};
    prodigyTraceContainerStage("neuron-launch-admitted", plan.config.deploymentID(), plan.uuid);

    bool skipLaunch = false;
    String taskGateFailure = {};
    if (thisNeuron != nullptr && thisNeuron->prepareTaskAttemptLaunch(plan, skipLaunch, &taskGateFailure) == false)
    {
      const int taskGateErrno = errno;
      reportSpinContainerFailure(plan, taskGateFailure, ContainerStartupStep::mkdir, taskGateErrno);
      co_return;
    }
    if (skipLaunch)
    {
      co_return;
    }

    String cgroupFailure = {};
    if (ensureRootCgroupReady(&cgroupFailure) == false)
    {
      const int cgroupErrno = errno;
      if (cgroupFailure.size() == 0)
      {
        cgroupFailure.assign("root cgroup initialization failed"_ctv);
      }
      reportSpinContainerFailure(plan, cgroupFailure, ContainerStartupStep::cgroup, cgroupErrno);
      co_return;
    }

    uint64_t deploymentID = plan.config.deploymentID();
    String compressedContainerPath = ContainerStore::pathForContainerImage(deploymentID);
    if (ContainerStore::contains(deploymentID) == false)
    {
      CoroutineStack pullWaiter;
      uint32_t suspendIndex = pullWaiter.nextSuspendIndex();
      thisNeuron->downloadContainer(&pullWaiter, deploymentID);
      co_await pullWaiter.suspendAtIndex(suspendIndex);
    }

    // A terminal kill can arrive while the artifact download owns this
    // suspended launch. Do not resume publication for its retired UUID.
    if (thisNeuron != nullptr &&
        thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
    {
      co_return;
    }

    if (access(compressedContainerPath.c_str(), R_OK) != 0)
    {
      int imageErrno = errno;
      String report = {};
      report.snprintf<"missing container image {} errno={itoa}({})"_ctv>(compressedContainerPath, uint64_t(imageErrno), String(strerror(imageErrno)));
      reportSpinContainerFailure(plan, report, ContainerStartupStep::artifactReceive, imageErrno);
      co_return;
    }

    String blobVerificationFailure = {};
    if (co_await verifyCompressedContainerBlobAsync(
            compressedContainerPath,
            plan.config.containerBlobSHA256,
            plan.config.containerBlobBytes,
            plan.uuid,
            launchAdmissionGeneration,
            &blobVerificationFailure) == false)
    {
      // A terminal kill or newer control generation can retire this launch
      // while its worker owns the verifier.  That obsolete completion must
      // not report a failure against the newer owner.
      if (thisNeuron != nullptr &&
          thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
      {
        co_return;
      }
      if (blobVerificationFailure.size() == 0)
      {
        blobVerificationFailure.assign("container image verification failed"_ctv);
      }
      reportSpinContainerFailure(plan, blobVerificationFailure);
      co_return;
    }
    ContainerRegistry::retain(deploymentID);
    prodigyTraceContainerStage("neuron-artifact-verified", deploymentID, plan.uuid);

    // Declared storage must be quota-backed. Refuse before stopping any
    // predecessor so an unenforceable successor never retires the data owner.
    // The installer may have prepared /containers after this Neuron booted.
    if (!containerQuotaFilesystem) (void)bootContainerStorage();
    if (!containerQuotaFilesystem || !plan.filesystemMB())
    {
      reportSpinContainerFailure(plan, "a simple-quota Btrfs /containers and positive filesystemMB are required"_ctv);
      co_return;
    }
    if (plan.config.storageMB > 0)
    {
      String successorName;
      successorName.assignItoa(plan.uuid);
      Vector<ProdigyContainerStorageDevicePlan> quotaDevices;
      if (collectEligibleStorageDevicePlans(successorName, plan.config.storageMB, quotaDevices) == false ||
          quotaDevices.empty())
      {
        String quotaFailure;
        (void)refuseUnquotedContainerStorage(&quotaFailure);
        reportSpinContainerFailure(plan, quotaFailure);
        co_return;
      }
    }

    // Verify the intended artifact before stopping any predecessor. A missing
    // or rejected successor must never retire the application's data owner.
    String stagedLegacyPayload;
    RetainedStorage retained;
    if (replaceContainerUUID > 0)
    {
      auto it = thisNeuron->containers.find(replaceContainerUUID);
      String replacementFailure;
      Container *old = (it == thisNeuron->containers.end()) ? nullptr : it->second;
      const bool livePredecessor = replacementPredecessorReady(old, plan, &replacementFailure);
      const bool crashBackoffPredecessor =
          livePredecessor == false && crashBackoffReplacementPredecessorReady(old, plan, &replacementFailure);
      if (livePredecessor == false && crashBackoffPredecessor == false)
      {
        reportSpinContainerFailure(plan, replacementFailure);
        co_return;
      }
      {
        const bool hasStorage = old->plan.config.storageMB > 0;
#if PRODIGY_DEBUG
        appendContainerTrace(old, "legacy-pre-stop replacement=%llu successor=%llu oldStorageMB=%u successorStorageMB=%u hasStorage=%d\n",
                             (unsigned long long)replaceContainerUUID, (unsigned long long)plan.uuid,
                             unsigned(old->plan.config.storageMB), unsigned(plan.config.storageMB), int(hasStorage));
#endif
        String legacySource;
        struct stat legacyIdentity = {};
        bool renameLoopArtifacts = false;
        if (hasStorage && crashBackoffPredecessor)
        {
          if (selectObservedCrashBackoffStorage(old, plan, legacySource, legacyIdentity,
                                                renameLoopArtifacts, &replacementFailure) == false)
          {
            reportSpinContainerFailure(plan, replacementFailure);
            co_return;
          }
        }
        if (hasStorage && livePredecessor)
        {
          String originalRoot;
          (void)ContainerStoreRoot::containersEntry(old->name, originalRoot, "legacy storage comparison", "/rootfs/storage");
          String liveRoot;
          liveRoot.snprintf<"/proc/{itoa}/root/storage"_ctv>(uint64_t(old->pid));
          struct stat live = {}, original = {};
          const int liveResult = stat(liveRoot.c_str(), &live);
          const int originalResult = lstat(originalRoot.c_str(), &original);
#if PRODIGY_DEBUG
          appendContainerTrace(old, "legacy-root-compare replacement=%llu liveResult=%d originalResult=%d liveDev=%llu liveInode=%llu originalDev=%llu originalInode=%llu\n",
                               (unsigned long long)replaceContainerUUID, liveResult, originalResult,
                               (unsigned long long)live.st_dev, (unsigned long long)live.st_ino,
                               (unsigned long long)original.st_dev, (unsigned long long)original.st_ino);
#endif
          if (liveResult != 0 || originalResult != 0)
          {
            reportSpinContainerFailure(plan, "cannot identify predecessor storage before replacement"_ctv);
            co_return;
          }
          if (live.st_dev == original.st_dev && live.st_ino == original.st_ino)
          {
#if PRODIGY_DEBUG
            appendContainerTrace(old, "legacy-selection replacement=%llu successor=%llu storageMB=%u dev=%llu inode=%llu rootDev=%llu rootInode=%llu\n",
                                 (unsigned long long)replaceContainerUUID, (unsigned long long)plan.uuid,
                                 unsigned(plan.config.storageMB), (unsigned long long)live.st_dev,
                                 (unsigned long long)live.st_ino, (unsigned long long)original.st_dev,
                                 (unsigned long long)original.st_ino);
#endif
            std::error_code error;
            bool empty = std::filesystem::is_empty(prodigyFilesystemPathFromString(originalRoot), error);
            if (error || !S_ISDIR(original.st_mode))
            {
              reportSpinContainerFailure(plan, "predecessor legacy storage cannot be inspected"_ctv);
              co_return;
            }
            if (!empty)
            {
              String successorName;
              successorName.assignItoa(plan.uuid);
              Vector<ProdigyContainerStorageDevicePlan> devices;
              if (plan.config.storageMB == 0 ||
                  collectEligibleStorageDevicePlans(successorName, plan.config.storageMB, devices) == false || !devices.empty())
              {
                reportSpinContainerFailure(plan, "legacy storage handoff requires the existing no-device backend"_ctv);
                co_return;
              }
              legacySource.assign(originalRoot);
              legacyIdentity = original;
            }
          }
          else if (!old->storageUsesLoopFilesystem)
          {
            // A direct backend also contains predecessor-owned descendants.
            // Renaming it and chowning only its root cannot transfer a private
            // database directory to the successor's different execution ID.
            String directRoot;
            prodigyContainerStorageRootPathForName(old->name, directRoot);
            struct stat direct = {};
            if (lstat(directRoot.c_str(), &direct) == 0 &&
                S_ISDIR(direct.st_mode) && direct.st_dev == live.st_dev && direct.st_ino == live.st_ino)
            {
              String successorName;
              successorName.assignItoa(plan.uuid);
              Vector<ProdigyContainerStorageDevicePlan> devices;
              if (plan.config.storageMB == 0 ||
                  collectEligibleStorageDevicePlans(successorName, plan.config.storageMB, devices) == false || !devices.empty())
              {
                reportSpinContainerFailure(plan, "direct storage handoff requires the existing no-device backend"_ctv);
                co_return;
              }
              // Select even an empty live directory: the predecessor can write
              // its first entry before stop. Capture only after it is quiescent.
              // The original remains available throughout successor creation.
              legacySource.assign(directRoot);
              legacyIdentity = direct;
            }
          }
        }
        if (old->storageUsesLoopFilesystem && !pinRetainedStorage(old->storageLoopDevices, retained, &replacementFailure))
        {
          reportSpinContainerFailure(plan, replacementFailure);
          co_return;
        }
        // Verifying and growing the grant waits on the member's dirty data,
        // so it runs on the artifact worker. Ring keeps serving meanwhile and
        // may retire the predecessor: find it again before relying on it.
        if (!co_await reserveReplacementStorageAsync(old, plan, &replacementFailure))
        {
          reportSpinContainerFailure(plan, replacementFailure);
          co_return;
        }
        if (thisNeuron != nullptr &&
            thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
          co_return;
        {
          auto again = thisNeuron->containers.find(replaceContainerUUID);
          String changed;
          if (again == thisNeuron->containers.end() || again->second != old ||
              (livePredecessor ? !replacementPredecessorReady(old, plan, &changed)
                               : !crashBackoffReplacementPredecessorReady(old, plan, &changed)))
          {
            reportSpinContainerFailure(plan, "replacement predecessor changed while its storage was reserved"_ctv);
            co_return;
          }
        }
        old->deleteStorageOnCleanUp = false;
        if (crashBackoffPredecessor)
        {
          if (claimCrashBackoffReplacementPredecessor(old, plan, &replacementFailure) == false)
          {
            reportSpinContainerFailure(plan, replacementFailure);
            co_return;
          }
        }
        else
        {
          ReplacementWaitStack *coro = new ReplacementWaitStack();
          old->resumeAfterShutdown = coro;
          old->stop();
          co_await coro->suspend();
          coro->finish();
          if (thisNeuron != nullptr &&
              thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
          {
            // The predecessor was already stopped for an obsolete command.
            // Retire it without acknowledging or reporting that command on a
            // replacement Brain stream; its next inventory owns reconciliation.
            old->pendingKillAckToBrain = false;
            destroyContainer(old);
            co_return;
          }
        }

        // An isolated or background child can outlive the main process and
        // still hold the storage: its slice is killed and must empty before
        // any storage passes on. A large child can take seconds to free.
        const bool predecessorChildCgroups = old->plan.config.isolatedChildMemoryMB != 0 ||
                                             old->plan.config.backgroundChildMemoryPercent != 0;
        bool cgroupDrained = legacySource.size() == 0 && (hasStorage == false || predecessorChildCgroups == false);
        String cgroupDrainFailure = {};
        if (cgroupDrained == false)
        {
          const uint64_t drainBoundUs = predecessorChildCgroups ? 10'000'000 : 1'000'000;
          ReplacementWaitStack *coro = new ReplacementWaitStack();
          if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
                waitForPredecessorCgroupDrain(old, coro, cgroupDrained, &cgroupDrainFailure, drainBoundUs);
              }))
          {
            co_await coro->suspendAtIndex(suspendIndex);
          }
          coro->finish();
          if (thisNeuron != nullptr &&
              thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
          {
            old->pendingKillAckToBrain = false;
            destroyContainer(old);
            co_return;
          }
        }

        String handoffFailure;
        bool staged = cgroupDrained && (retained.files.empty() ||
                      verifyRetainedStorage(old->storageLoopDevices, retained, &handoffFailure));
        if (staged && legacySource.size() > 0)
        {
          std::weak_ptr<uint8_t> predecessorLifetime = old->storageLifetime;
          staged = co_await stageQuiescedLegacyStorageOnWorker(old, plan, legacySource, legacyIdentity,
                                                               stagedLegacyPayload, &handoffFailure);
          if (predecessorLifetime.expired())
          {
            reportSpinContainerFailure(plan, "replacement predecessor retired during its storage handoff"_ctv);
            co_return;
          }
        }
        if (cgroupDrained == false)
        {
          handoffFailure.assign(cgroupDrainFailure.size() > 0 ? cgroupDrainFailure :
                                "legacy storage handoff requires an empty predecessor cgroup"_ctv);
        }
#if PRODIGY_DEBUG
        appendContainerTrace(old, "legacy-stage replacement=%llu successor=%llu sourceSelected=%d staged=%d payloadPresent=%d reason=%s\n",
                             (unsigned long long)replaceContainerUUID, (unsigned long long)plan.uuid,
                             int(legacySource.size() > 0), int(staged), int(stagedLegacyPayload.size() > 0), handoffFailure.c_str());
#endif
        // waitid now leaves retirement to this owner, after the quiesced capture.
        // Legacy rootfs-local data remains retained even when capture fails.
        old->pendingKillAckToBrain = true;
        StorageTurn predecessorStorage(old);
        destroyContainer(old);
        // The predecessor's storage teardown runs on the artifact worker.
        // Its grant must be unmounted before the successor takes it over.
        if (co_await acquireStorageTurn(predecessorStorage)) predecessorStorage.release();
        if (!staged)
        {
          reportSpinContainerFailure(plan, handoffFailure);
          co_return;
        }
        if (crashBackoffPredecessor && hasStorage && legacySource.size() == 0 && renameLoopArtifacts == false)
        {
          reportSpinContainerFailure(plan, "observed crash-backoff storage backend was not selected"_ctv);
          co_return;
        }
        if (hasStorage && legacySource.size() == 0)
        {
          if (!renameContainerStorageArtifacts(replaceContainerUUID, plan.uuid, &handoffFailure))
          {
            reportSpinContainerFailure(plan, handoffFailure);
            co_return;
          }
        }
      }
    }

    // Replacement shutdown and storage handoff can also suspend. A kill for
    // this successor remains terminal after those waits complete.
    if (thisNeuron != nullptr &&
        thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration) == false)
    {
      co_return;
    }

    Container *container = nullptr;
    String createFailure = {};
    co_await createContainer(plan, compressedContainerPath, container, &createFailure, launchAdmissionGeneration,
                             retained.files.empty() ? nullptr : &retained);
    if (container == nullptr)
    {
      if (thisNeuron != nullptr &&
          !thisNeuron->pendingContainerLaunchIsCurrent(plan.uuid, launchAdmissionGeneration))
        co_return;
      String report = {};
      report.assign(createFailure.size() > 0 ? createFailure : "container creation failed"_ctv);
      reportSpinContainerFailure(plan, report);
      co_return;
    }

    if (stagedLegacyPayload.size() > 0)
    {
      std::error_code error;
      const auto target = prodigyFilesystemPathFromString(container->storagePayloadPath);
      bool empty = std::filesystem::is_empty(target, error);
      if (error || !empty || container->storageUsesLoopFilesystem ||
          rename(stagedLegacyPayload.c_str(), container->storagePayloadPath.c_str()) != 0)
      {
        cleanupContainerAfterFailedCreate(container);
        reportSpinContainerFailure(plan, "legacy storage publication failed; original rootfs and staged capture retained"_ctv);
        co_return;
      }
#if PRODIGY_DEBUG
      appendContainerTrace(container, "legacy-publication replacement=%llu successor=%llu storageMB=%u target=%s published=1\n",
                           (unsigned long long)replaceContainerUUID, (unsigned long long)plan.uuid,
                           unsigned(plan.config.storageMB), container->storagePayloadPath.c_str());
#endif
      int parent = open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      bool durable = parent >= 0 && fsync(parent) == 0;
      if (parent >= 0) close(parent);
      if (!durable)
      {
        container->deleteStorageOnCleanUp = false;
        cleanupContainerAfterFailedCreate(container);
        reportSpinContainerFailure(plan, "legacy storage publication sync failed; original and new storage retained"_ctv);
        co_return;
      }
      String provenanceFailure;
      if (!writeDirectStorageProvenance(container, &provenanceFailure, true))
      {
        container->deleteStorageOnCleanUp = false;
        cleanupContainerAfterFailedCreate(container);
        reportSpinContainerFailure(plan, provenanceFailure);
        co_return;
      }
    }

    container->neuronScalingDimensionsMask = metricPolicy.scalingDimensionsMask;
    container->neuronMetricsCadenceMs = metricPolicy.metricsCadenceMs;

    if (thisNeuron != nullptr && container->plan.whiteholes.empty() == false)
    {
      thisNeuron->openWhiteholesForLocalContainer(container->plan.fragment, container->plan.whiteholes);
    }

    String failureReport;
    auto launchCurrent = [uuid = plan.uuid, launchAdmissionGeneration]() -> bool {
      return thisNeuron == nullptr || thisNeuron->pendingContainerLaunchIsCurrent(uuid, launchAdmissionGeneration);
    };
    const std::weak_ptr<uint8_t> startLifetime = container->storageLifetime;
    const bool started = co_await startContainerAsync(container, false, &failureReport, launchCurrent);
    // Deleted while the start was suspended (Neuron teardown): nothing left to touch.
    if (startLifetime.expired()) co_return;
    if (started == false)
    {
      if (failureReport.size() == 0)
      {
        failureReport.assign("startContainer failed"_ctv);
      }
      if (thisNeuron != nullptr && container->plan.whiteholes.empty() == false)
      {
        thisNeuron->closeWhiteholesForLocalContainer(container->plan.fragment);
      }
      // A destroy that arrived during the start owns the container's teardown.
      if (container->pendingDestroy) co_return;
      cleanupContainerAfterFailedCreate(container);
      // A superseded launch is withdrawn silently, as after createContainer.
      if (launchCurrent() == false) co_return;
      reportSpinContainerFailure(plan, failureReport);
      co_return;
    }

    prodigyTraceContainerStage("neuron-process-started", deploymentID, plan.uuid);
    if (container->storageUsesLoopFilesystem)
      container->deleteStorageOnCleanUp = true; // ordinary lifecycle owns the launched backend
    if (thisNeuron != nullptr)
    {
      thisNeuron->noteTaskAttemptRunning(plan);
      thisNeuron->noteContainerLaunched(container->plan.uuid, container->plan.initialLaunchOperationID);
    }
  }

  // stateful.allowUpdateInPlace: replace a live member's binary inside its
  // own container (prodigy/container.inplace.update.h).  The container keeps
  // its UUID, fragment and address, cgroup, storage and Neuron record.
  static void containerInPlaceArtifactPaths(uint128_t uuid, String& livePath, String& stagingName, String& stagingPath)
  {
    stagingName.assignItoa(uuid);
    stagingName.append(".inplace"_ctv);
    String name = {};
    name.assignItoa(uuid);
    (void)ContainerStoreRoot::containersEntry(name, livePath, "in-place live artifact");
    (void)ContainerStoreRoot::containersEntry(stagingName, stagingPath, "in-place staging artifact");
  }

  static bool containerInPlaceUpdateRunningMember(const Container *container, String *refusal)
  {
    if (container == nullptr || container->pid <= 0 || container->waitidPending == false ||
        container->killedOnPurpose || container->pendingDestroy || container->resumeAfterShutdown != nullptr ||
        container->resumeAfterControlClose != nullptr || container->restartTimer != nullptr ||
        container->restartAfterClose || container->cgroup < 0 || container->inPlaceUpdateInProgress ||
        container->replacementTCPStopIssued)
    {
      if (refusal) refusal->assign("the member is not a running process owned only by its ordinary lifecycle"_ctv);
      return false;
    }
    return true;
  }

  // Storage that lives inside the artifact rootfs would leave with the old
  // artifact.  Only an empty host-side mount point is acceptable.
  static bool containerInPlaceUpdateRootfsHoldsStorage(const Container *container)
  {
    if (container == nullptr || container->rootfsPath.size() == 0) return true;
    std::error_code error;
    const auto storage = prodigyFilesystemPathFromString(container->rootfsPath) / "storage";
    auto status = std::filesystem::symlink_status(storage, error);
    if (error == std::errc::no_such_file_or_directory ||
        (error.value() == 0 && std::filesystem::exists(status) == false))
    {
      return false;
    }
    if (error || std::filesystem::is_directory(status) == false) return true;
    const bool empty = std::filesystem::is_empty(storage, error);
    return error || empty == false;
  }

  // The exchange is published only once its parent is durable. If that sync
  // fails, put the names back so memory, disk and the journal agree on the
  // old orientation; a failed undo leaves the journaled exchange in place.
  static bool exchangeContainerArtifactRoots(const String& stagingPath, const String& livePath, String& report)
  {
#ifdef __linux__
    String staging = stagingPath;
    String live = livePath;
    if (::syscall(SYS_renameat2, AT_FDCWD, staging.c_str(), AT_FDCWD, live.c_str(), RENAME_EXCHANGE) != 0)
    {
      report.snprintf<"atomic artifact exchange failed errno={itoa}({})"_ctv>(uint64_t(errno), String(strerror(errno)));
      return false;
    }
    ProdigyBundleArtifactFD parent;
    parent = open(ContainerStoreRoot::containersPath().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parent >= 0 && fsync(parent) == 0) return true;
    const int syncErrno = parent < 0 ? errno : errno;
    if (::syscall(SYS_renameat2, AT_FDCWD, staging.c_str(), AT_FDCWD, live.c_str(), RENAME_EXCHANGE) != 0)
    {
      std::fprintf(stderr, "neuron in-place exchange kept without parent sync live=%s errno=%d\n", live.c_str(), syncErrno);
      return true;
    }
    if (parent >= 0) (void)fsync(parent);
    report.snprintf<"atomic artifact exchange could not be made durable errno={itoa}({})"_ctv>(
        uint64_t(syncErrno), String(strerror(syncErrno)));
    return false;
#else
    (void)stagingPath;
    (void)livePath;
    report.assign("atomic artifact exchange requires Linux renameat2"_ctv);
    return false;
#endif
  }

  static String containerInPlaceJournalPath(uint128_t uuid)
  {
    String path = {};
    (void)ContainerStoreRoot::containersEntry(prodigyContainerInPlaceJournalName(uuid), path, "in-place journal");
    return path;
  }

  static bool containerArtifactRootIdentity(const String& path, uint64_t& identity)
  {
    String copy = path;
    return prodigyReadContainerArtifactRootIdentity(copy.c_str(), identity);
  }

  static bool openContainerInPlacePool(ProdigyBundleArtifactFD& parent)
  {
    uint128_t filesystem = 0;
    struct stat owner = {};
    return openContainerQuotaRoot(parent, filesystem) && filesystem == containerQuotaFilesystem &&
           !fstat(parent, &owner) && !owner.st_uid && ProdigyStorageOwnership::subvolumeID(parent);
  }

  static bool writeContainerInPlaceJournal(uint128_t uuid, const ContainerInPlaceArtifactJournal& journal,
                                           bool& retainStaging, String& failure)
  {
    ProdigyBundleArtifactFD parent;
    if (!openContainerInPlacePool(parent))
    {
      retainStaging = true;
      failure.assign("in-place artifact journal parent identity unavailable"_ctv);
      return false;
    }
    return prodigyPublishContainerInPlaceJournal(parent, uuid, journal, retainStaging, failure);
  }

  static bool readContainerInPlaceJournal(int parent, uint128_t uuid, ContainerInPlaceArtifactJournal& journal)
  {
    String name = prodigyContainerInPlaceJournalName(uuid);
    ProdigyBundleArtifactFD fd;
    fd = openat(parent, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    struct stat status = {}, directory = {};
    String text;
    return fd >= 0 && !fstat(fd, &status) && S_ISREG(status.st_mode) && !status.st_uid &&
           !(status.st_mode & 0022) && status.st_nlink == 1 && !fstat(parent, &directory) &&
           directory.st_dev == status.st_dev && status.st_size > 0 && status.st_size <= 128 &&
           readOpenFileDescriptorIntoString(fd, text, 128) && text.size() == uint64_t(status.st_size) &&
           journal.decode(text);
  }

  // An image root is a subvolume directly in /containers, on its mount.
  static bool readContainerInPlaceRoot(int parent, const String& name, uint64_t& identity,
                                       ProdigyBundleArtifactFD *held = nullptr)
  {
    identity = 0;
    String path = name;
    ProdigyBundleArtifactFD root;
    root = openat(parent, path.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (root < 0) return errno == ENOENT;
    struct statx pool = {}, child = {};
    struct btrfs_ioctl_get_subvol_info_args volume = {};
    if (statx(parent, "", AT_EMPTY_PATH, STATX_MNT_ID | STATX_INO, &pool) || !(pool.stx_mask & STATX_MNT_ID) ||
        statx(root, "", AT_EMPTY_PATH, STATX_MNT_ID | STATX_INO, &child) ||
        !(child.stx_mask & STATX_MNT_ID) || child.stx_mnt_id != pool.stx_mnt_id ||
        child.stx_ino != BTRFS_FIRST_FREE_OBJECTID || ioctl(root, BTRFS_IOC_GET_SUBVOL_INFO, &volume) < 0 ||
        volume.treeid < BTRFS_FIRST_FREE_OBJECTID || volume.parent_id != ProdigyStorageOwnership::subvolumeID(parent) ||
        volume.dirid != pool.stx_ino || strcmp(reinterpret_cast<const char *>(volume.name), path.c_str()))
      return false;
    identity = volume.treeid;
    if (held) *held = std::move(root);
    return true;
  }

  // A create marker whose creator is gone, or is this very process with no
  // in-place update of that member running here (an exec keeps the PID).
  static bool stagedCreatorAbandoned(const String& stagingPath, uint128_t uuid)
  {
    bool present = false;
    pid_t pid = -1;
    uint64_t start = 0, self = 0;
    String original;
    if (!readContainerCreatePendingMarker(stagingPath, present, pid, start, nullptr, &original) || !present ||
        pid <= 0 || !start || original != ProdigyReceive::pendingCreatePayload(pid, start)) return false;
    if (pid == getpid() && ProdigyReceive::readProcessStartTime(pid, self) && self == start)
    {
      if (!thisNeuron) return true;
      auto it = thisNeuron->containers.find(uuid);
      return it == thisNeuron->containers.end() || !it->second || !it->second->inPlaceUpdateInProgress;
    }
    return !ProdigyReceive::isLivePendingCreateOwner(pid, start);
  }

  // A stage that never got its journal was never exchanged: the live root is
  // untouched. Destroy that stage by the ID first observed, on the artifact
  // worker under the receive lock, and only while it still has no journal.
  static void destroyJournalLessInPlaceStage(uint128_t uuid, uint64_t stagedID)
  {
    ProdigyArtifactIO *io = thisNeuron ? thisNeuron->containerArtifactIO() : nullptr;
    if (!io || stagedID < BTRFS_FIRST_FREE_OBJECTID) return;
    auto destroyed = std::make_shared<bool>(false);
    auto report = [uuid, destroyed] {
      if (!*destroyed)
        std::fprintf(stderr, "neuron in-place stage without journal retained uuid=%llu\n", (unsigned long long)uuid);
    };
    if (!io->submitFinal(0, [uuid, stagedID, destroyed] {
          ProdigyBundleArtifactFD parent, store;
          String livePath, stagingName, stagingPath;
          containerInPlaceArtifactPaths(uuid, livePath, stagingName, stagingPath);
          uint64_t current = 0;
          struct stat status = {};
          if (!openContainerInPlacePool(parent)) return;
          store = openat(parent, "store", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
          ProdigyReceive::ExclusiveLock storeLock(store);
          if (!storeLock ||
              !::fstatat(parent, prodigyContainerInPlaceJournalName(uuid).c_str(), &status, AT_SYMLINK_NOFOLLOW) ||
              errno != ENOENT || !readContainerInPlaceRoot(parent, stagingName, current) || current != stagedID) return;
          struct btrfs_ioctl_vol_args_v2 args = {};
          args.flags = BTRFS_SUBVOL_SPEC_BY_ID;
          args.subvolid = stagedID;
          *destroyed = !ioctl(parent, BTRFS_IOC_SNAP_DESTROY_V2, &args) && !fsync(parent);
        }, report, [report](std::exception_ptr) { report(); })) report();
  }

  // Members whose in-place pair could not be resolved at state upload. Each
  // is held alone: not adopted, both roots and any process left untouched,
  // and the reason reported to the Brain. A later upload re-evaluates it.
  static inline bytell_hash_map<uint128_t, String> heldInPlaceRecoveries;

  enum class InPlaceRecovery { adopt, hold };

  // A retry may observe either orientation or a stage already destroyed by
  // the worker. Retirement of the non-live root runs beside the adopted
  // member, exactly as after an in-process update.
  template <typename VerifyProcessRoot>
  static InPlaceRecovery resolveContainerInPlaceStaging(uint128_t uuid, uint64_t expectedDeploymentID, bool processRunning,
                                                        VerifyProcessRoot&& verifyProcessRoot, String& reason)
  {
    reason.clear();
    String livePath, stagingName, stagingPath;
    containerInPlaceArtifactPaths(uuid, livePath, stagingName, stagingPath);
    auto hold = [&](const char *why) {
      reason.snprintf<"in-place recovery held: {}"_ctv>(String(why));
      heldInPlaceRecoveries.insert_or_assign(uuid, reason);
      std::fprintf(stderr, "neuron in-place recovery held uuid=%llu expectedDeploymentID=%llu running=%d reason=%s\n",
                   (unsigned long long)uuid, (unsigned long long)expectedDeploymentID, int(processRunning), why);
      return InPlaceRecovery::hold;
    };
    auto adopt = [&] {
      heldInPlaceRecoveries.erase(uuid);
      return InPlaceRecovery::adopt;
    };
    // This process is still retiring one of the member's roots.
    if (containerInPlaceRetirementPending(uuid)) return hold("retirement of a root is still in progress");
    struct stat status = {};
    const bool stagePresent = ::lstat(stagingPath.c_str(), &status) == 0 || errno != ENOENT;
    const bool journalPresent = ::lstat(containerInPlaceJournalPath(uuid).c_str(), &status) == 0 || errno != ENOENT;
    if (!stagePresent && !journalPresent) return adopt();

    ProdigyBundleArtifactFD parent, live;
    ContainerInPlaceArtifactJournal journal;
    String name;
    name.assignItoa(uuid);
    uint64_t liveID = 0, stagedID = 0;
    auto readPair = [&]() {
      return readContainerInPlaceRoot(parent, name, liveID, &live) && liveID &&
             readContainerInPlaceRoot(parent, stagingName, stagedID);
    };
    if (!openContainerInPlacePool(parent) || !readPair()) return hold("unverified live or staged root");
    if (!journalPresent)
    {
      // Published before its journal: nothing was exchanged.
      if (!stagedCreatorAbandoned(stagingPath, uuid)) return hold("journal-less stage creator may still be live");
      if (processRunning && !verifyProcessRoot(int(live))) return hold("process root is not the live root");
      destroyJournalLessInPlaceStage(uuid, stagedID);
      return adopt();
    }
    if (!readContainerInPlaceJournal(parent, uuid, journal) || !containerInPlaceRetirementMatches(uuid, journal))
      return hold("unverified journal");
    if (const char *why = ProdigyInPlaceRetirement::orient(
            journal, liveID, stagedID, expectedDeploymentID, processRunning,
            [&] { return verifyProcessRoot(int(live)); },
            [&] { return ::syscall(SYS_renameat2, int(parent), stagingName.c_str(), int(parent), name.c_str(), RENAME_EXCHANGE); },
            readPair, [&](ContainerInPlaceArtifactJournal& check) { return readContainerInPlaceJournal(parent, uuid, check); }))
      return hold(why);
    if (liveID == journal.stagedRoot)
    {
      bool present = false;
      pid_t pid = -1;
      uint64_t start = 0;
      String original;
      if (!readContainerCreatePendingMarker(livePath, present, pid, start, nullptr, &original) ||
          (present && (pid <= 0 || !start || original != ProdigyReceive::pendingCreatePayload(pid, start) ||
                       !stagedCreatorAbandoned(livePath, uuid) || !clearContainerCreatePendingMarker(livePath))))
        return hold("unresolved create marker");
    }
    // The worker syncs the parent before destruction and proves physical
    // release even if the stage name disappeared before restart.
    requestContainerInPlaceRetirement(uuid, journal, expectedDeploymentID);
    return adopt();
  }

  // What the worker observed of one orphan's roots. Ring decides from it.
  struct InPlaceOrphanSample {
    uint128_t uuid = 0;
    bool roots = false;
    uint64_t liveID = 0, stagedID = 0;
    bool journalRead = false, journalMissing = false;
    ContainerInPlaceArtifactJournal journal;
    bool markerSelf = false, markerAbandoned = false;
  };

  // Filesystem half of the sweep, on the artifact worker: list /containers
  // and read each orphan's root IDs, journal and creator marker. `owned` is
  // Ring's snapshot of live, pending and held UUIDs.
  static void sampleOrphanContainerInPlaceStaging(const bytell_hash_set<uint128_t>& owned,
                                                  Vector<InPlaceOrphanSample>& samples)
  {
    DIR *directory = opendir(ContainerStoreRoot::containersPath().c_str());
    if (directory == nullptr) return;
    Vector<uint128_t> orphans = {};
    while (struct dirent *entry = readdir(directory))
    {
      const char *name = entry->d_name;
      const char *suffix = std::strstr(name, ".inplace");
      if (!suffix || suffix == name || name[0] == '0' ||
          (strcmp(suffix, ".inplace") && strcmp(suffix, ".inplace.journal"))) continue;
      uint128_t uuid = 0;
      bool decimal = true;
      for (const char *cursor = name; cursor < suffix && decimal; ++cursor)
      {
        if (*cursor < '0' || *cursor > '9' || uuid > (~uint128_t(0) - uint128_t(*cursor - '0')) / 10) decimal = false;
        else uuid = uuid * 10 + uint128_t(*cursor - '0');
      }
      if (decimal == false || uuid == 0 || owned.contains(uuid)) continue;
      if (std::find(orphans.begin(), orphans.end(), uuid) == orphans.end()) orphans.push_back(uuid);
    }
    closedir(directory);
    for (uint128_t uuid : orphans)
    {
      InPlaceOrphanSample& sample = samples.emplace_back();
      sample.uuid = uuid;
      String livePath, stagingName, stagingPath, name;
      containerInPlaceArtifactPaths(uuid, livePath, stagingName, stagingPath);
      name.assignItoa(uuid);
      ProdigyBundleArtifactFD parent;
      struct stat status = {};
      sample.roots = openContainerInPlacePool(parent) && readContainerInPlaceRoot(parent, name, sample.liveID) &&
          readContainerInPlaceRoot(parent, stagingName, sample.stagedID);
      if (!sample.roots) continue;
      sample.journalRead = readContainerInPlaceJournal(parent, uuid, sample.journal);
      if (sample.journalRead || !sample.stagedID) continue;
      sample.journalMissing = ::fstatat(parent, prodigyContainerInPlaceJournalName(uuid).c_str(), &status, AT_SYMLINK_NOFOLLOW) &&
          errno == ENOENT;
      bool present = false;
      pid_t pid = -1;
      uint64_t start = 0, self = 0;
      String original;
      if (!readContainerCreatePendingMarker(stagingPath, present, pid, start, nullptr, &original) || !present ||
          pid <= 0 || !start || original != ProdigyReceive::pendingCreatePayload(pid, start)) continue;
      sample.markerSelf = pid == getpid() && ProdigyReceive::readProcessStartTime(pid, self) && self == start;
      sample.markerAbandoned = !sample.markerSelf && !ProdigyReceive::isLivePendingCreateOwner(pid, start);
    }
  }

  // Leftover staged roots whose container this Neuron no longer owns. The
  // directory scan and reads run on the artifact worker; Ring rechecks
  // ownership on return, then requests retirement or destroys a stage that
  // never got its journal (both of which run on the worker).
  static void sweepOrphanContainerInPlaceStaging(void)
  {
    if (thisNeuron == nullptr) return;
    ProdigyArtifactIO *io = thisNeuron->containerArtifactIO();
    if (!io) return;
    // A held member is quarantined, not orphaned.
    auto owned = std::make_shared<bytell_hash_set<uint128_t>>();
    for (const auto& [uuid, container] : thisNeuron->containers) owned->insert(uuid);
    for (const auto& [uuid, reason] : heldInPlaceRecoveries) owned->insert(uuid);
    auto samples = std::make_shared<Vector<InPlaceOrphanSample>>();
    auto apply = [samples] {
      for (const InPlaceOrphanSample& sample : *samples)
      {
        const uint128_t uuid = sample.uuid;
        if (!thisNeuron || thisNeuron->containers.contains(uuid) || thisNeuron->isPendingContainerLaunch(uuid) ||
            heldInPlaceRecoveries.contains(uuid) || containerInPlaceRetirementPending(uuid)) continue;
        if (sample.roots && sample.journalRead && containerInPlaceRetirementMatches(uuid, sample.journal))
        {
          const uint64_t expected = sample.liveID == sample.journal.liveRoot ? sample.journal.liveDeploymentID
                                                                             : sample.journal.stagedDeploymentID;
          if (prodigyResolveContainerInPlaceStaging(&sample.journal, sample.liveID, sample.stagedID, expected, true) ==
              ContainerInPlaceStagingResolution::retireStaging)
          {
            requestContainerInPlaceRetirement(uuid, sample.journal, expected);
            continue;
          }
        }
        else if (sample.roots && !sample.journalRead && sample.stagedID && sample.journalMissing &&
                 (sample.markerAbandoned || sample.markerSelf))
        {
          // destroyJournalLessInPlaceStage rechecks the ID and the missing
          // journal under the receive lock before it destroys anything.
          destroyJournalLessInPlaceStage(uuid, sample.stagedID);
          continue;
        }
        std::fprintf(stderr, "neuron in-place orphan staging retained uuid=%llu ownership or retirement unverified\n",
                     (unsigned long long)uuid);
      }
    };
    if (io->submitFinal(0, [owned, samples] { sampleOrphanContainerInPlaceStaging(*owned, *samples); }, apply,
                        [](std::exception_ptr) { std::fprintf(stderr, "neuron in-place orphan sweep failed\n"); }))
      return;
    // The job limit is full: sweep after the next slot frees.
    io->whenJobSlotAvailable([](bool available) { if (available) sweepOrphanContainerInPlaceStaging(); });
  }

  // Image turns and callbacks belong to Ring. The worker gets journal values,
  // never a Container or a path whose owner it may assume survived a restart.
  // Each member has its own job; one member's hold never blocks another's.
  struct InPlaceRetirement final : public TimeoutDispatcher {
    uint128_t uuid;
    ContainerInPlaceArtifactJournal journal;
    uint64_t expected = 0;
    ProdigyArtifactIO::ImageLease turn;
    bool reconcile = false;
    bool removeLive = false;
    bool deletingLive = false;
    bool syncJournal = false;
    uint32_t delayMs = 100;
    TimeoutPacket wake = {};

    InPlaceRetirement(uint128_t member, const ContainerInPlaceArtifactJournal& record)
        : uuid(member), journal(record) {}

    void dispatchTimeout(TimeoutPacket *) override
    {
      auto it = inPlaceRetirements.find(uuid);
      if (it != inPlaceRetirements.end() && it->second.get() == this) submitContainerInPlaceRetirement(it->second);
    }

    void retry()
    {
      wake.dispatcher = this;
      wake.setTimeoutMs(delayMs);
      delayMs = std::min<uint32_t>(delayMs * 2, 5000);
      Ring::queueTimeout(&wake);
    }
  };
  static inline bytell_hash_map<uint128_t, std::shared_ptr<InPlaceRetirement>> inPlaceRetirements;

  static std::shared_ptr<InPlaceRetirement> containerInPlaceRetirement(uint128_t uuid)
  {
    auto it = inPlaceRetirements.find(uuid);
    return it == inPlaceRetirements.end() ? nullptr : it->second;
  }

  // The job this container's lifecycle owns, if any.
  static std::shared_ptr<InPlaceRetirement> ownedInPlaceRetirement(const Container *container)
  {
    auto job = container ? containerInPlaceRetirement(container->plan.uuid) : nullptr;
    return job && container->inPlaceRetirementOwner.lock() == job ? job : nullptr;
  }

  static bool containerInPlaceRetirementHeld(uint128_t uuid)
  {
    return inPlaceRetirements.contains(uuid);
  }

  static bool containerInPlaceRetirementMatches(uint128_t uuid, const ContainerInPlaceArtifactJournal& journal)
  {
    auto job = containerInPlaceRetirement(uuid);
    return !job || job->journal == journal;
  }

  static bool containerInPlaceRetirementPending(uint128_t uuid)
  {
    auto job = containerInPlaceRetirement(uuid);
    return job && !job->reconcile;
  }

  enum class InPlaceRelease { retry, reconcile, syncJournal, complete };

  static InPlaceRelease retireContainerInPlaceArtifact(
      uint128_t uuid, const ContainerInPlaceArtifactJournal& journal, uint64_t expected,
      bool deletingLive, bool syncJournal)
  {
    ProdigyBundleArtifactFD pool, store;
    // An exhausted descriptor table or interrupted open can recover with
    // no new inventory. An opened pool with a different identity cannot.
    if (!openContainerInPlacePool(pool))
      return pool < 0 ? InPlaceRelease::retry : InPlaceRelease::reconcile;
    store = openat(pool, "store", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ProdigyReceive::ExclusiveLock storeLock(store);
    if (!storeLock || fsync(pool)) return InPlaceRelease::retry;
    if (syncJournal) return InPlaceRelease::complete;

    const bool applied = expected == journal.stagedDeploymentID;
    const uint64_t live = applied ? journal.stagedRoot : journal.liveRoot;
    const uint64_t retired = applied ? journal.liveRoot : journal.stagedRoot;
    if (!uuid || !journal.valid() || (!applied && expected != journal.liveDeploymentID) ||
        live < BTRFS_FIRST_FREE_OBJECTID || retired < BTRFS_FIRST_FREE_OBJECTID ||
        ProdigyBtrfs::readQuotaMode(pool) != ProdigyBtrfs::QuotaMode::simple) return InPlaceRelease::reconcile;

    String name, stage;
    name.assignItoa(uuid);
    stage.assign(name);
    stage.append(".inplace"_ctv);
    String marker = prodigyContainerInPlaceJournalName(uuid);
    uint64_t current = 0, other = 0;
    auto matches = [&]() {
      if (!readContainerInPlaceRoot(pool, name, current) ||
          !readContainerInPlaceRoot(pool, stage, other)) return false;
      if (deletingLive)
      {
        // Only the positively requested lifecycle retirement, after proof
        // and journal removal. Never follow a replacement at the old name.
        struct stat status = {};
        return (!current || current == live) && !other &&
               fstatat(pool, marker.c_str(), &status, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
      }
      ContainerInPlaceArtifactJournal observed = {};
      return readContainerInPlaceJournal(pool, uuid, observed) && observed == journal &&
             prodigyResolveContainerInPlaceStaging(&observed, current, other, expected, true) ==
                 ContainerInPlaceStagingResolution::retireStaging;
    };
    if (!matches()) return InPlaceRelease::reconcile;
    const uint64_t removed = deletingLive ? live : retired;
    if (!ProdigyInPlaceRetirement::release(pool, removed, deletingLive ? current : other))
      return InPlaceRelease::retry;
    if (!matches() || (deletingLive ? current : other)) return InPlaceRelease::reconcile;
    if (deletingLive) return InPlaceRelease::complete;
    if (unlinkat(pool, marker.c_str(), 0)) return InPlaceRelease::retry;
    return fsync(pool) ? InPlaceRelease::syncJournal : InPlaceRelease::complete;
  }

  static Container *inPlaceRetirementDestroyOwner(const std::shared_ptr<InPlaceRetirement>& job)
  {
    if (!thisNeuron) return nullptr;
    auto it = thisNeuron->containers.find(job->uuid);
    if (it == thisNeuron->containers.end() || !it->second || !it->second->pendingDestroy ||
        it->second->plan.uuid != job->uuid || it->second->plan.config.deploymentID() != job->expected ||
        it->second->inPlaceRetirementOwner.lock() != job) return nullptr;
    return it->second;
  }

  static void submitContainerInPlaceRetirement(const std::shared_ptr<InPlaceRetirement>& job)
  {
    ProdigyArtifactIO *io = thisNeuron ? thisNeuron->containerArtifactIO() : nullptr;
    if (!job || containerInPlaceRetirement(job->uuid) != job) return;
    if (!io)
    {
      job->retry();
      return;
    }
    if (!job->turn)
    {
      io->whenImageTurnAvailable([job, io](ProdigyArtifactIO::ImageLease turn) {
        if (!turn)
        {
          if (io->admission(0) != ProdigyArtifactIO::Admission::stopping) job->retry();
          return;
        }
        job->turn = std::move(turn);
        submitContainerInPlaceRetirement(job);
      });
      return;
    }
    if (io->admission(0) == ProdigyArtifactIO::Admission::jobCapacity)
    {
      io->whenJobSlotAvailable([job](bool ready) { if (ready) submitContainerInPlaceRetirement(job); });
      return;
    }
    if (job->deletingLive && !inPlaceRetirementDestroyOwner(job))
    {
      job->reconcile = true;
      job->turn = {};
      std::fprintf(stderr, "neuron in-place retirement lost its lifecycle owner uuid=%llu\n",
                   (unsigned long long)job->uuid);
      return;
    }
    auto result = std::make_shared<InPlaceRelease>(InPlaceRelease::retry);
    auto complete = [job, result] {
      if (*result != InPlaceRelease::complete)
      {
        std::fprintf(stderr, "neuron in-place retirement held uuid=%llu result=%u\n",
                     (unsigned long long)job->uuid, unsigned(*result));
        if (*result == InPlaceRelease::reconcile)
        {
          // Held for this member alone. Release the image turn so other
          // members' updates and retirements proceed; the next state upload
          // or orphan sweep re-requests this one.
          job->reconcile = true;
          job->turn = {};
        }
        else
        {
          if (*result == InPlaceRelease::syncJournal) job->syncJournal = true;
          job->retry();
        }
        return;
      }
      if (job->removeLive && !job->deletingLive)
      {
        job->deletingLive = true;
        job->syncJournal = false;
        submitContainerInPlaceRetirement(job);
        return;
      }
      if (containerInPlaceRetirement(job->uuid) == job) inPlaceRetirements.erase(job->uuid);
      if (auto *owner = inPlaceRetirementDestroyOwner(job)) finalizeContainerDestroyIfReady(owner);
    };
    if (!io->submitFinal(0, [job, result] {
          *result = retireContainerInPlaceArtifact(job->uuid, job->journal, job->expected,
                                                    job->deletingLive, job->syncJournal);
        }, complete, [complete](std::exception_ptr) { complete(); })) complete();
  }

  static void requestContainerInPlaceRetirement(
      uint128_t uuid, const ContainerInPlaceArtifactJournal& journal, uint64_t expectedDeploymentID,
      ProdigyArtifactIO::ImageLease turn = {}, bool removeLive = false)
  {
    auto job = containerInPlaceRetirement(uuid);
    if (!job)
    {
      job = std::make_shared<InPlaceRetirement>(uuid, journal);
      inPlaceRetirements.insert_or_assign(uuid, job);
    }
    if (job->journal != journal || (job->expected && !job->reconcile) ||
        (job->removeLive && job->expected && job->expected != expectedDeploymentID)) return;
    job->reconcile = false;
    job->expected = expectedDeploymentID;
    job->removeLive |= removeLive;
    if (turn) job->turn = std::move(turn);
    if (thisNeuron && !job->removeLive)
    {
      auto it = thisNeuron->containers.find(uuid);
      if (it != thisNeuron->containers.end() && it->second &&
          it->second->plan.config.deploymentID() == expectedDeploymentID &&
          !it->second->pendingDestroy)
        it->second->inPlaceRetirementOwner = job;
    }
    submitContainerInPlaceRetirement(job);
  }

  // A member adopted at state upload joins the retirement its recovery
  // requested, just as a member that finished an update in this process.
  static void adoptContainerInPlaceRetirement(Container *container)
  {
    auto job = container ? containerInPlaceRetirement(container->plan.uuid) : nullptr;
    if (job && !job->removeLive && job->expected == container->plan.config.deploymentID())
      container->inPlaceRetirementOwner = job;
  }

  static void updateContainerInPlace(uint128_t uuid, ContainerPlan plan, NeuronContainerMetricPolicy metricPolicy)
  {
    const uint64_t requestedDeploymentID = plan.config.deploymentID();
    auto lookup = [uuid]() -> Container * {
      if (thisNeuron == nullptr) return nullptr;
      auto it = thisNeuron->containers.find(uuid);
      return it == thisNeuron->containers.end() ? nullptr : it->second;
    };
    auto send = [uuid, requestedDeploymentID](ContainerInPlaceUpdateResult result, const String& report) -> void {
      std::fprintf(stderr, "neuron in-place update uuid=%llu deploymentID=%llu result=%s report=%.*s\n",
                   (unsigned long long)uuid, (unsigned long long)requestedDeploymentID,
                   prodigyContainerInPlaceUpdateResultName(result), int(report.size()), report.data());
      if (thisNeuron != nullptr)
      {
        thisNeuron->reportContainerUpdatedInPlace(uuid, requestedDeploymentID, result, report);
      }
    };
    // Every outcome is recorded on the container that keeps living, so a
    // repeated command is answered from it.
    auto receipt = [uuid, requestedDeploymentID, lookup, send](ContainerInPlaceUpdateResult result, const String& report) -> void {
      if (Container *owner = lookup(); owner != nullptr && prodigyContainerInPlaceUpdateResultIsOutcome(result))
      {
        owner->inPlaceTargetDeploymentID = requestedDeploymentID;
        owner->inPlaceOutcomeRecorded = true;
        owner->inPlaceOutcome = uint8_t(result);
        owner->inPlaceOutcomeReport = report.substr(0, std::min<uint64_t>(report.size(), prodigyContainerInPlaceUpdateReportMaximumBytes), Copy::yes);
      }
      (void)uuid;
      send(result, report);
    };

    Container *container = lookup();
    if (container == nullptr)
    {
      const String report = "the member's container is not present on this machine"_ctv;
      send(ContainerInPlaceUpdateResult::failed, report);
      if (thisNeuron != nullptr) thisNeuron->reportContainerFailed(uuid, Time::now<TimeResolution::ms>(), 0, report, false);
      co_return;
    }

    switch (prodigyContainerInPlaceUpdateCommandDisposition(
        container->plan.config.deploymentID(), container->inPlaceUpdateInProgress, container->inPlaceTargetDeploymentID,
        container->inPlaceOutcomeRecorded, requestedDeploymentID))
    {
      case ContainerInPlaceUpdateCommandDisposition::awaitRunning:
        {
          // The update this command repeats is still running on this
          // container; its outcome follows on the current control stream.
          // Once the old process is stopping, the command carries the
          // member's newly keyed pairings for the new process's start.
          if (container->inPlaceStopNoticeSent && container->inPlacePlanAdopted == false)
          {
            container->inPlaceStartupPairingsReceived = true;
            container->inPlaceStartupSubscriptionPairings = plan.subscriptionPairings;
            container->inPlaceStartupAdvertisementPairings = plan.advertisementPairings;
          }
          // A Brain that missed the stop notice withdraws the member now.
          if (container->inPlaceStopNoticeSent) send(ContainerInPlaceUpdateResult::stopping, String());
          co_return;
        }
      case ContainerInPlaceUpdateCommandDisposition::repeatOutcome:
        {
          send(ContainerInPlaceUpdateResult(container->inPlaceOutcome), container->inPlaceOutcomeReport);
          co_return;
        }
      case ContainerInPlaceUpdateCommandDisposition::alreadyApplied:
        {
          send(ContainerInPlaceUpdateResult::applied, "the container already runs the requested deployment"_ctv);
          co_return;
        }
      case ContainerInPlaceUpdateCommandDisposition::refuseBusy:
        {
          send(ContainerInPlaceUpdateResult::refused, "another in-place update is running on this container"_ctv);
          co_return;
        }
      case ContainerInPlaceUpdateCommandDisposition::start:
        {
          break;
        }
    }

    String refusal = {};
    uint32_t requestedUserID = 0;
    uint32_t requestedExecutionHostID = 0;
    if (containerInPlaceUpdateRunningMember(container, &refusal) == false ||
        prodigyContainerInPlaceUpdateAdmissible(container->plan, plan, &refusal) == false)
    {
      receipt(ContainerInPlaceUpdateResult::refused, refusal);
      co_return;
    }
    if (approveCapabilities(plan) == false)
    {
      receipt(ContainerInPlaceUpdateResult::refused, "host network namespace or requested capability is not approved"_ctv);
      co_return;
    }
    if (thisNeuron == nullptr || prodigyValidateContainerPlanMeshIdentity(plan, thisNeuron->lcsubnet6) == false ||
        prodigyDeriveContainerHostIDs(plan, requestedUserID, requestedExecutionHostID) == false ||
        requestedUserID != container->userID || requestedExecutionHostID != container->executionHostID)
    {
      receipt(ContainerInPlaceUpdateResult::refused, "in-place update would change the container's mesh or execution identity"_ctv);
      co_return;
    }
    if (plan.config.storageMB > 0 && containerInPlaceUpdateRootfsHoldsStorage(container))
    {
      receipt(ContainerInPlaceUpdateResult::refused, "the member's data lives inside its artifact rootfs"_ctv);
      co_return;
    }

    container->inPlaceUpdateInProgress = true;
    container->inPlaceTargetDeploymentID = requestedDeploymentID;
    container->inPlaceOutcomeRecorded = false;
    container->inPlaceStopNoticeSent = false;
    container->inPlacePlanAdopted = false;
    container->inPlaceStartupPairingsReceived = false;
    container->inPlaceStartupSubscriptionPairings = {};
    container->inPlaceStartupAdvertisementPairings = {};
    container->inPlaceOutcomeReport.clear();
    container->inPlaceInventoryPlan = container->plan;
    // While the old binary still serves, every suspension can end in a kill
    // or a crash; only the same live record continues.
    auto stillServing = [&]() -> bool {
      Container *now = lookup();
      if (now != container) return false;
      if (container->pendingDestroy || container->killedOnPurpose || container->pid <= 0 ||
          container->waitidPending == false || thisNeuron->isContainerLaunchRetired(uuid))
      {
        container->inPlaceUpdateInProgress = false;
        return false;
      }
      return true;
    };

    String livePath, stagingName, stagingPath;
    containerInPlaceArtifactPaths(uuid, livePath, stagingName, stagingPath);
    String compressedContainerPath = ContainerStore::pathForContainerImage(requestedDeploymentID);
    if (ContainerStore::contains(requestedDeploymentID) == false)
    {
      CoroutineStack pullWaiter;
      uint32_t suspendIndex = pullWaiter.nextSuspendIndex();
      thisNeuron->downloadContainer(&pullWaiter, requestedDeploymentID);
      co_await pullWaiter.suspendAtIndex(suspendIndex);
    }
    if (stillServing() == false)
    {
      // A kill or crash took the member while the artifact downloaded; its
      // own lifecycle reports that.  The update never touched it.
      co_return;
    }

    // The same turn follows the journal onto the artifact worker. The
    // process outcome and the right to reuse image space are independent.
    ProdigyArtifactIO *io = thisNeuron->containerArtifactIO();
    auto turn = co_await ProdigyHostCompletion<ProdigyArtifactIO::ImageLease>(
        [io](auto resume) {
          if (io) io->whenImageTurnAvailable(std::move(resume));
          else resume({});
        });
    if (!stillServing()) co_return;
    if (!turn || !prodigyContainerInPlaceUpdateAdmissible(container->plan, plan, &refusal))
    {
      container->inPlaceUpdateInProgress = false;
      receipt(ContainerInPlaceUpdateResult::refused, turn ? refusal : String("image worker unavailable"_ctv));
      co_return;
    }

    String failure = {};
    if (co_await verifyCompressedContainerBlobWhileCurrentAsync(
            compressedContainerPath, plan.config.containerBlobSHA256, plan.config.containerBlobBytes,
            [lookup, container]() -> bool { return lookup() == container; },
            "the member was retired during artifact verification"_ctv, &failure) == false)
    {
      if (stillServing() == false) co_return;
      container->inPlaceUpdateInProgress = false;
      receipt(ContainerInPlaceUpdateResult::refused, failure.size() ? failure : String("container image verification failed"_ctv));
      co_return;
    }
    if (stillServing() == false) co_return;

    // Stage the requested artifact beside the live one while the old binary
    // still serves.  Same identity, so ownership and mount targets match.
    // The staged image is one more full grant beside the live one; capacity
    // admission on the worker counts both until the old root is retired.
    std::unique_ptr<Container> staging = std::make_unique<Container>();
    staging->plan = plan;
    staging->name = stagingName;
    staging->userID = container->userID;
    staging->executionHostID = container->executionHostID;
    if (co_await materializeContainerArtifactWhileCurrentAsync(
            staging.get(), compressedContainerPath,
            [lookup, container]() -> bool { return lookup() == container; },
            "the member was retired during artifact preparation"_ctv, &failure) == false)
    {
      String ignored = {};
      if (staging->artifactRootPath == stagingPath) (void)co_await deleteContainerArtifactTreeAsync(stagingPath);
      if (stillServing() == false) co_return;
      container->inPlaceUpdateInProgress = false;
      receipt(ContainerInPlaceUpdateResult::refused, failure.size() ? failure : String("container artifact preparation failed"_ctv));
      co_return;
    }
    if (stillServing() == false)
    {
      (void)co_await deleteContainerArtifactTreeAsync(stagingPath);
      co_return;
    }

    if (!co_await reserveReplacementStorageAsync(container, plan, &failure))
    {
      (void)co_await deleteContainerArtifactTreeAsync(stagingPath);
      if (stillServing() == false) co_return;
      container->inPlaceUpdateInProgress = false;
      receipt(ContainerInPlaceUpdateResult::refused, failure);
      co_return;
    }

    // Record both roots before anything is exchanged, so a Neuron restarted
    // at any later point can tell which artifact is live.
    ContainerInPlaceArtifactJournal journal = {};
    {
      journal.liveDeploymentID = container->plan.config.deploymentID();
      journal.stagedDeploymentID = requestedDeploymentID;
      bool retainStaging = false;
      if (containerInPlaceRetirementHeld(uuid) || containerArtifactRootIdentity(livePath, journal.liveRoot) == false ||
          containerArtifactRootIdentity(stagingPath, journal.stagedRoot) == false ||
          writeContainerInPlaceJournal(uuid, journal, retainStaging, failure) == false)
      {
        if (!retainStaging)
        {
          // The staged tree is a full artifact; delete it on the artifact
          // worker, still before the refusal is reported.
          (void)co_await deleteContainerArtifactTreeAsync(stagingPath);
          if (stillServing() == false) co_return;
        }
        container->inPlaceUpdateInProgress = false;
        receipt(ContainerInPlaceUpdateResult::refused, failure.size() ? failure : String("in-place artifact journal unavailable"_ctv));
        co_return;
      }
    }

    // Enroll before the first stop suspension. A racing kill cannot remove
    // the live identity the worker needs to prove the other root retired.
    auto retirement = std::make_shared<InPlaceRetirement>(uuid, journal);
    retirement->turn = std::move(turn);
    inPlaceRetirements.insert_or_assign(uuid, retirement);
    container->inPlaceRetirementOwner = retirement;

    // The member leaves the mesh only now, as its process really stops.
    container->inPlaceStopNoticeSent = true;
    send(ContainerInPlaceUpdateResult::stopping, String());

    // The old binary persists its state on its ordinary shutdown path.
    {
      ReplacementWaitStack *coro = new ReplacementWaitStack();
      container->resumeAfterShutdown = coro;
      container->stop();
      co_await coro->suspend();
      coro->finish();
    }
    // waitid queued the kill switch cancel; never let a late expiry signal
    // the restarted process.
    container->killSwitch = nullptr;
    if (Ring::socketIsClosing(container))
    {
      ReplacementWaitStack *coro = new ReplacementWaitStack();
      container->resumeAfterControlClose = coro;
      co_await coro->suspend();
      coro->finish();
    }

    // The grant grows and is proven on the artifact worker, in this quiescent
    // window, holding the container's storage turn; the steps below consume
    // the results in their usual order. Neither binary runs and the plan is
    // not yet adopted; a kill meanwhile is handled by the check below, as one
    // during the stop is. In-place updates never shrink storage or change its
    // owner, so the new binary and a rollback start against the same grant
    // and share one proof.
    StorageTurn storageTurn(container);
    if (!co_await acquireStorageTurn(storageTurn)) co_return;
    struct PreparedStorage {
      bool growNeeded = false;
      bool grown = true;
      String growReport;
      bool verified = true;
      String verifyReport;
    } prepared;
    prepared.growNeeded = plan.config.storageMB > container->plan.config.storageMB;
    if (prepared.growNeeded)
    {
      const uint32_t target = plan.config.storageMB;
      prepared.grown = co_await runStorageStepOnWorker(
          [container, target](String *stepFailure) { return resizeContainerStorage(container, target, stepFailure); },
          &prepared.growReport);
      if (!storageTurn.alive()) co_return;
    }
    if (container->plan.config.storageMB > 0)
    {
      auto proof = storageSnapshot(container);
      // startProcess proves storage after forgetting the old process.
      proof->pid = -1;
      if (prepared.grown) proof->plan.config.storageMB = std::max(proof->plan.config.storageMB, plan.config.storageMB);
      prepared.verified = co_await runStorageStepOnWorker(
          [proof](String *stepFailure) { return verifyWarmRestartStorage(proof.get(), stepFailure); },
          &prepared.verifyReport);
      if (!storageTurn.alive()) co_return;
    }

    if (container->pendingDestroy || container->pendingKillAckToBrain || thisNeuron->isContainerLaunchRetired(uuid))
    {
      // Nothing has been exchanged. A lifecycle kill still owns the live
      // root, but cannot remove it before the staged root is accounted for.
      requestContainerInPlaceRetirement(uuid, journal, journal.liveDeploymentID);
      container->inPlaceUpdateInProgress = false;
      if (container->pendingDestroy == false)
      {
        container->reset();
        container->pendingKillAckToBrain = true;
        destroyContainer(container);
      }
      co_return;
    }
    storageTurn.release();
    container->reset();
    container->killedOnPurpose = false;

    struct Steps {
      Container *container;
      ContainerPlan requested;
      NeuronContainerMetricPolicy metricPolicy;
      const String& livePath;
      const String& stagingPath;
      ContainerPlan previous = {};
      uint64_t previousScalingMask = 0;
      uint32_t previousCadenceMs = 0;
      bool memoryChanged = false;
      std::function<void(ContainerInPlaceUpdateResult, const String&)> receipt;

      bool exchangeArtifact(String& report)
      {
        return exchangeContainerArtifactRoots(stagingPath, livePath, report);
      }

      const PreparedStorage& storage;

      bool adoptPlan(String& report)
      {
        if (storage.growNeeded && storage.grown == false)
        {
          report.assign(storage.growReport);
          return false;
        }
        if (requested.memoryMB() != container->plan.memoryMB() ||
            requested.config.backgroundChildMemoryPercent != container->plan.config.backgroundChildMemoryPercent)
        {
          if (applyContainerMemoryTarget(container, requested.memoryMB(), &report,
                                         requested.config.backgroundChildMemoryPercent) == false) return false;
          memoryChanged = true;
        }
        previous = container->plan;
        previousScalingMask = container->neuronScalingDimensionsMask;
        previousCadenceMs = container->neuronMetricsCadenceMs;
        // Storage that grew stays grown on either outcome.
        previous.config.storageMB = std::max(previous.config.storageMB, requested.config.storageMB);
        prodigyPrepareInPlaceStartPlan(requested, container->inPlaceStartupPairingsReceived,
                                       container->inPlaceStartupSubscriptionPairings,
                                       container->inPlaceStartupAdvertisementPairings);
        container->plan = requested;
        container->inPlacePlanAdopted = true;
        container->inPlaceReplacedDeploymentID = previous.config.deploymentID();
        container->neuronScalingDimensionsMask = metricPolicy.scalingDimensionsMask;
        container->neuronMetricsCadenceMs = metricPolicy.metricsCadenceMs;
        container->executePath.clear();
        container->executeArchitecture = MachineCpuArchitecture::unknown;
        // The container holds one store reference, for its current plan.
        ContainerRegistry::retain(requested.config.deploymentID());
        ContainerRegistry::release(previous.config.deploymentID());
        return true;
      }

      // Set once the member was destroyed or retired while its process start
      // was suspended; nothing here touches it afterwards.
      bool gone = false;

      bool abandoned(void) const
      {
        return gone;
      }

      ProdigyHostTask<bool> startProcess(String& report)
      {
        container->plan.prepareForRestartSchedule();
        if (container->pidfd > 0)
        {
          close(container->pidfd);
          container->pidfd = -1;
        }
        if (thisNeuron != nullptr) thisNeuron->forgetContainerProcessIDs(container);
        container->pid = -1;
        if (container->cleanupNetwork() == false)
        {
          report.assign("container network cleanup failed before restart"_ctv);
          co_return false;
        }
        if (storage.verified == false)
        {
          report.assign(storage.verifyReport);
          co_return false;
        }
        const uint128_t uuid = container->plan.uuid;
        Container *const self = container;
        auto current = [uuid, self]() -> bool {
          if (thisNeuron == nullptr) return true;
          auto it = thisNeuron->containers.find(uuid);
          return it != thisNeuron->containers.end() && it->second == self && self->killedOnPurpose == false;
        };
        const std::weak_ptr<uint8_t> lifetime = container->storageLifetime;
        const bool started = co_await startContainerAsync(container, true, &report, current);
        if (lifetime.expired() || current() == false || container->pendingDestroy)
        {
          gone = true;
          co_return false;
        }
        if (started == false)
        {
          if (report.size() == 0) report.assign("startContainer failed"_ctv);
          co_return false;
        }
        co_return true;
      }

      bool restorePlan(String& report)
      {
        if (memoryChanged && applyContainerMemoryTarget(container, previous.memoryMB(), &report,
                                                        previous.config.backgroundChildMemoryPercent) == false) return false;
        ContainerRegistry::retain(previous.config.deploymentID());
        ContainerRegistry::release(container->plan.config.deploymentID());
        // The restarted old binary is a new process too: its Brain re-keys
        // its pairings and delivers them once it is runtime-ready.
        prodigyPrepareInPlaceStartPlan(previous, false, {}, {});
        container->plan = previous;
        container->inPlaceReplacedDeploymentID = 0;
        container->neuronScalingDimensionsMask = previousScalingMask;
        container->neuronMetricsCadenceMs = previousCadenceMs;
        container->executePath.clear();
        container->executeArchitecture = MachineCpuArchitecture::unknown;
        return true;
      }

      uint64_t runningDeploymentID = 0;
      void retireArtifact(void)
      {
        // Record the successful start. The synchronous outcome must still
        // precede health reports. No storage work belongs on this path.
        runningDeploymentID = container->plan.config.deploymentID();
      }

      void reportReceipt(ContainerInPlaceUpdateResult result, const String& report)
      {
        receipt(result, report);
      }
    } steps {container, std::move(plan), metricPolicy, livePath, stagingPath, {}, 0, 0, false, {}, prepared};
    steps.receipt = receipt;

    const std::weak_ptr<uint8_t> updateLifetime = container->storageLifetime;
    const ContainerInPlaceUpdateResult result = co_await prodigyCompleteContainerInPlaceUpdate(steps);
    if (updateLifetime.expired()) co_return;
    container->inPlaceUpdateInProgress = false;
    // Destroyed or retired while the process started: its lifecycle owns it.
    if (steps.abandoned()) co_return;
    if (steps.runningDeploymentID)
      requestContainerInPlaceRetirement(uuid, journal, steps.runningDeploymentID);
    if (result == ContainerInPlaceUpdateResult::failed)
    {
      if (auto job = containerInPlaceRetirement(uuid))
      {
        // Held for this member; the image turn goes back to the others.
        job->reconcile = true;
        job->turn = {};
      }
      // Neither binary runs.  Keep the storage for recovery and retire the
      // container through its ordinary failure owner.
      const String report = "in-place update could not run the new or the previous binary"_ctv;
      container->deleteStorageOnCleanUp = false;
      if (thisNeuron != nullptr) thisNeuron->reportContainerFailed(uuid, Time::now<TimeResolution::ms>(), 0, report, false);
      container->killedOnPurpose = true;
      destroyContainer(container, DestroyCause::processFailure);
    }
  }


  // Never write cgroup.kill to a cgroup a process may later be cloned into.
  // Linux 7.1 records a CLONE_INTO_CGROUP child's kill sequence from the
  // parent's cgroup but compares it, after the fork, with the target's, so
  // once cgroup.kill has been written to a cgroup every process later cloned
  // into it is SIGKILLed at birth. An in-place update restarts its member in
  // the same cgroup after the stop deadline kills the old process, so signal
  // each process in the tree instead.
  //
  // A pid read from cgroup.procs can be reaped and reused by an unrelated
  // host process before it is signalled, so the signal goes through a pidfd
  // opened first and is sent only if cgroup.procs, read again after the
  // open, still lists that pid. A send that succeeds proves the pidfd's
  // process lived from the open through the send, so the pid the second
  // read listed was that process. One that died first fails the send
  // (ESRCH), and a reused pid outside the tree is not listed again.
  struct ContainerCgroupSignalOps
  {
    int (*openPidfd)(pid_t pid, void *context);
    int (*sendSignal)(int pidfd, int signal, void *context);
    void (*closePidfd)(int pidfd, void *context);
    void *context = nullptr;
  };

  static int openContainerProcessPidfd(pid_t pid, void *)
  {
    return int(syscall(SYS_pidfd_open, pid, 0));
  }

  static int sendContainerProcessSignal(int pidfd, int signal, void *)
  {
    return int(syscall(SYS_pidfd_send_signal, pidfd, signal, nullptr, 0));
  }

  static void closeContainerProcessPidfd(int pidfd, void *)
  {
    close(pidfd);
  }

  static constexpr ContainerCgroupSignalOps containerCgroupSignalOps = {
      openContainerProcessPidfd, sendContainerProcessSignal, closeContainerProcessPidfd, nullptr};

  static void readContainerCgroupProcs(int directoryFD, std::vector<pid_t>& pids)
  {
    pids.clear();
    String procs = {};
    Filesystem::openReadAtClose(directoryFD, "cgroup.procs"_ctv, procs);
    const char *cursor = procs.c_str();
    const char *end = cursor + procs.size();
    while (cursor < end)
    {
      char *next = nullptr;
      const long pid = std::strtol(cursor, &next, 10);
      if (next == cursor)
      {
        cursor += 1;
        continue;
      }
      cursor = next;
      if (pid > 0 && pid <= INT32_MAX) pids.push_back(pid_t(pid));
    }
  }

  static uint32_t signalContainerCgroupTreeProcesses(int directoryFD, int signal,
                                                     const ContainerCgroupSignalOps& ops = containerCgroupSignalOps,
                                                     uint32_t depth = 0)
  {
    uint32_t signalled = 0;
    std::vector<pid_t> listed;
    readContainerCgroupProcs(directoryFD, listed);
    std::vector<std::pair<pid_t, int>> opened;
    opened.reserve(listed.size());
    for (pid_t pid : listed)
    {
      const int pidfd = ops.openPidfd(pid, ops.context);
      if (pidfd >= 0) opened.emplace_back(pid, pidfd);
    }
    if (opened.empty() == false)
    {
      std::vector<pid_t> stillListed;
      readContainerCgroupProcs(directoryFD, stillListed);
      std::sort(stillListed.begin(), stillListed.end());
      for (const auto& [pid, pidfd] : opened)
      {
        if (std::binary_search(stillListed.begin(), stillListed.end(), pid) &&
            ops.sendSignal(pidfd, signal, ops.context) == 0)
        {
          signalled += 1;
        }
        ops.closePidfd(pidfd, ops.context);
      }
    }
    if (depth >= 8) return signalled;
    (void)forEachDirectoryName(directoryFD, [&](const char *name) -> void {
      const int child = openat(directoryFD, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (child < 0) return;
      signalled += signalContainerCgroupTreeProcesses(child, signal, ops, depth + 1);
      close(child);
    }, nullptr);
    return signalled;
  }

  // Kill every process in the container's cgroup tree, not only its main
  // process: a child that escaped the main process's exit must not linger.
  static void killContainer(Container *container)
  {
    int tree = -1;
    bool ownsTree = false;
    if (container->plan.config.isolatedChildMemoryMB != 0 || container->plan.config.backgroundChildMemoryPercent != 0)
    {
      String path;
      prodigyContainerCgroupSlicePath(container->name, path);
      tree = Filesystem::openDirectoryAt(-1, path);
      ownsTree = tree >= 0;
    }
    else
    {
      tree = container->cgroup;
    }
    if (tree < 0) return;
    // Both callers already signalled the PID namespace's init, whose exit
    // also terminates descendants forked during this pass. Do not wait on
    // Ring or poison a tree an in-place restart will reuse. Only destroy
    // may use cgroup.kill when it retires the tree.
    (void)signalContainerCgroupTreeProcesses(tree, SIGKILL);
    if (ownsTree) Filesystem::close(tree);
  }

  // The cgroup and core steps are fixed-size and stay on Ring. Storage
  // preparation (mkfs, fallocate and fsync of the grant, the ownership walk),
  // the image digest and the artifact receive grow with the grant or image
  // and run on the artifact worker. The caller holds the storage turn and
  // checks the container is alive and current after this returns.
  static ProdigyHostTask<bool> prepareColdRestartContainer(Container *container, bool *isolatedCoresAllocated,
                                                           String *failureReport = nullptr)
  {
    if (isolatedCoresAllocated)
    {
      *isolatedCoresAllocated = false;
    }
    if (container == nullptr)
    {
      if (failureReport)
      {
        failureReport->assign("cold restart container is unavailable"_ctv);
      }
      co_return false;
    }

    // A machine reboot leaves the artifact and stateful storage on disk but
    // removes the cgroup which normally owns a restart.  Every failure below
    // must retain those pre-existing paths for the next authoritative upload.
    container->deleteStorageOnCleanUp = false;

    if (ensureRootCgroupReady(failureReport) == false)
    {
      co_return false;
    }

    if (container->plan.usesIsolatedCPUs() && co_await allocateCores(container) == false)
    {
      if (failureReport)
      {
        failureReport->assign("insufficient isolated cores for cold restart"_ctv);
      }
      co_return false;
    }
    if (container->plan.usesIsolatedCPUs() && isolatedCoresAllocated)
    {
      *isolatedCoresAllocated = true;
    }

    String cgroupFailure = {};
    container->cgroup = create_cgroupv2(container, &cgroupFailure);
    if (container->cgroup < 0)
    {
      if (failureReport)
      {
        failureReport->assign(cgroupFailure.size() > 0 ? cgroupFailure : "cold restart cgroup creation failed"_ctv);
      }
      co_return false;
    }

    String storageFailure = {};
    if (co_await runStorageStepOnWorker(
            [container](String *stepFailure) { return prepareGrantedContainerStorage(container, stepFailure, true); },
            &storageFailure) == false)
    {
      if (failureReport)
      {
        failureReport->assign(storageFailure.size() > 0 ? storageFailure : "retained storage preparation failed"_ctv);
      }
      co_return false;
    }

    String artifactRootPath = {};
    artifactRootPath.snprintf<"{}/{itoa}"_ctv>(ContainerStoreRoot::containers(), container->plan.uuid);
    struct stat artifactMetadata = {};
    if (lstat(artifactRootPath.c_str(), &artifactMetadata) == 0)
    {
      if (S_ISLNK(artifactMetadata.st_mode) || !S_ISDIR(artifactMetadata.st_mode))
      {
        if (failureReport)
        {
          failureReport->assign("retained artifact root is not a directory"_ctv);
        }
        co_return false;
      }
      String artifactFailure = {};
      if (validateContainerArtifactShape(artifactRootPath, &artifactFailure) == false)
      {
        if (failureReport)
        {
          failureReport->assign(artifactFailure);
        }
        co_return false;
      }
      container->artifactRootPath.assign(artifactRootPath);
      container->rootfsPath.assign(artifactRootPath);
      container->rootfsPath.append("/rootfs"_ctv);
      co_return true;
    }
    if (errno != ENOENT)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to inspect retained artifact root: {}"_ctv>(String(strerror(errno)));
      }
      co_return false;
    }

    if (container->plan.config.storageMB == 0 || container->storageRootPath.size() == 0 ||
        container->storagePayloadPath.size() == 0)
    {
      if (failureReport)
      {
        failureReport->assign("retained artifact materialization requires an existing storage backend"_ctv);
      }
      co_return false;
    }

    const uint64_t deploymentID = container->plan.config.deploymentID();
    const String compressedContainerPath = ContainerStore::pathForContainerImage(deploymentID);
    String blobFailure = {};
    std::weak_ptr<uint8_t> lifetime = container->storageLifetime;
    auto current = [lifetime, container]() -> bool { return !lifetime.expired() && !container->pendingDestroy; };
    if (co_await verifyCompressedContainerBlobWhileCurrentAsync(
            compressedContainerPath,
            container->plan.config.containerBlobSHA256,
            container->plan.config.containerBlobBytes,
            current, "container retired during cold restart image verification"_ctv,
            &blobFailure) == false)
    {
      if (failureReport)
      {
        failureReport->assign(blobFailure.size() > 0 ? blobFailure : "retained container image verification failed"_ctv);
      }
      co_return false;
    }

    int payloadFD = -1;
    String contractFailure = {};
    const bool contractOK = prodigyOpenContainerBlobPayloadAfterContractHeader(
        compressedContainerPath, payloadFD, &contractFailure);
    if (payloadFD >= 0)
    {
      close(payloadFD);
    }
    if (contractOK == false)
    {
      if (failureReport)
      {
        failureReport->assign(contractFailure.size() > 0 ? contractFailure : "retained container image contract verification failed"_ctv);
      }
      co_return false;
    }

    String materializeFailure = {};
    if (co_await materializeContainerArtifactWhileCurrentAsync(
            container, compressedContainerPath, current,
            "container retired during cold restart artifact preparation"_ctv, &materializeFailure) == false)
    {
      if (failureReport) failureReport->assign(materializeFailure);
      co_return false;
    }
    co_return true;
  }

  enum class DestroyCause : uint8_t { lifecycle, processFailure };

  // `done` receives whether the process runs again and, on failure, why it
  // could not be started; the caller reports that to Brain. The failure stays
  // empty only when no restart was attempted (no container). A failure found
  // before any worker step completes `done` before this returns.
  //
  // Cold preparation and the warm storage proof run on the artifact worker.
  // Meanwhile Neuron defers Brain lifecycle frames for its UUID until `done`
  // has run, and its storage turn keeps every other storage step queued. If
  // the container is destroyed meanwhile (only Neuron teardown can do that),
  // `done` is not called.
  using RestartCompletion = std::function<void(bool restarted, String failure)>;

  static void restartContainer(Container *container, RestartCompletion done)
  {
    if (container == nullptr)
    {
      done(false, String {});
      co_return;
    }
    String restartFailure = {};
    // Keep the active pairing snapshot in the restart payload. The old
    // process is gone, but the replacement needs those pairings to rejoin the
    // mesh and reach runtime readiness before it can signal healthy again.
    const bool coldRestart = container->cgroup < 0;
    bool coldRestartCoresAllocated = false;
    container->plan.prepareForRestartSchedule();

    if (container->pidfd > 0)
    {
      close(container->pidfd);
      container->pidfd = -1;
    }
    if (thisNeuron != nullptr)
    {
      thisNeuron->forgetContainerProcessIDs(container);
    }
    container->pid = -1;

    if (container->cleanupNetwork() == false)
    {
      restartFailure.assign("restart could not clean up the previous process network"_ctv);
      if (coldRestart)
      {
        container->deleteStorageOnCleanUp = false;
        cleanupContainerAfterFailedCreate(container, true, coldRestartCoresAllocated);
      }
      else
      {
        destroyContainer(container, DestroyCause::processFailure);
      }
      done(false, std::move(restartFailure));
      co_return;
    }

    String failureReport;
    if (coldRestart && container->removeVerifiedResidualColdRestartNetkit(&failureReport) == false)
    {
      restartFailure.snprintf<"cold restart could not remove the residual netkit: {}"_ctv>(failureReport);
      container->deleteStorageOnCleanUp = false;
      cleanupContainerAfterFailedCreate(container, true, coldRestartCoresAllocated);
      done(false, std::move(restartFailure));
      co_return;
    }

    const uint128_t uuid = container->plan.uuid;
    StorageTurn turn(container);
    if (thisNeuron != nullptr) thisNeuron->deferFramesBehindRestart(uuid);
    // Hands Neuron the frames deferred behind this restart once `done` has
    // reported its outcome; they then see the container as the restart left it.
    struct ReplayDeferred {
      uint128_t uuid;
      ~ReplayDeferred() { if (thisNeuron != nullptr) thisNeuron->replayFramesBehindRestart(uuid); }
    };
    auto settle = [](bool restarted, String failure, RestartCompletion& completion) {
      completion(restarted, std::move(failure));
    };
    ReplayDeferred replay {uuid};
    if (!co_await acquireStorageTurn(turn)) co_return;
    // A destroy that arrived while this restart waited released the
    // container's cores, cgroup and network, and its storage teardown waits
    // for this turn. Preparing now would take them again behind its back.
    if (container->pendingDestroy)
    {
      turn.release();
      settle(false, "container destroyed before its restart began"_ctv, done);
      co_return;
    }

    bool prepared = true;
    if (coldRestart)
    {
      prepared = co_await prepareColdRestartContainer(container, &coldRestartCoresAllocated, &failureReport);
      if (!turn.alive()) co_return;
      if (container->pendingDestroy)
      {
        // Destroyed during the storage step: it released what preparation
        // took (cores, cgroup) exactly once; nothing else may.
        turn.release();
        settle(false, "container destroyed during its cold restart"_ctv, done);
        co_return;
      }
    }
    if (!prepared)
    {
      std::fprintf(stderr,
                   "restartContainer cold preparation failed uuid=%llu reason=%s\n",
                   (unsigned long long)uuid,
                   failureReport.c_str());
      restartFailure.snprintf<"cold restart preparation failed: {}"_ctv>(failureReport);
      turn.release();
      cleanupContainerAfterFailedCreate(container, true, coldRestartCoresAllocated);
      settle(false, std::move(restartFailure), done);
      co_return;
    }
    if (thisNeuron != nullptr && container->plan.whiteholes.empty() == false)
    {
      thisNeuron->openWhiteholesForLocalContainer(container->plan.fragment, container->plan.whiteholes);
    }

    // Cold restarts re-prove storage through prepareContainerStorage.
    bool storageReady = true;
    if (!coldRestart)
    {
      storageReady = co_await verifyWarmRestartStorageOnWorker(container, &failureReport);
      if (!turn.alive()) co_return;
      if (container->pendingDestroy)
      {
        turn.release();
        settle(false, "container destroyed during its warm restart"_ctv, done);
        co_return;
      }
    }
    turn.release();
    bool started = false;
    if (storageReady)
    {
      const std::weak_ptr<uint8_t> startLifetime = container->storageLifetime;
      started = co_await startContainerAsync(container, true, &failureReport);
      // Deleted while the start was suspended (Neuron teardown).
      if (startLifetime.expired()) co_return;
    }
    if (!started)
    {
      if (failureReport.size() == 0)
      {
        failureReport.assign("restart startContainer failed"_ctv);
      }
      if (thisNeuron != nullptr && container->plan.whiteholes.empty() == false)
      {
        thisNeuron->closeWhiteholesForLocalContainer(container->plan.fragment);
      }
      std::fprintf(stderr,
                   "restartContainer %s start failed uuid=%llu reason=%s\n",
                   coldRestart ? "cold" : "warm",
                   (unsigned long long)uuid,
                   failureReport.c_str());
      if (coldRestart) restartFailure.snprintf<"cold restart failed: {}"_ctv>(failureReport);
      else restartFailure.snprintf<"warm restart failed: {}"_ctv>(failureReport);
      if (container->pendingDestroy)
      {
        // A destroy that arrived during the start owns the teardown.
        settle(false, std::move(restartFailure), done);
        co_return;
      }
      if (coldRestart)
      {
        cleanupContainerAfterFailedCreate(container, true, coldRestartCoresAllocated);
      }
      else
      {
        destroyContainer(container, DestroyCause::processFailure);
      }
      settle(false, std::move(restartFailure), done);
      co_return;
    }
    if (coldRestart)
    {
      // Subsequent ordinary lifecycle teardown owns the recovered backend.
      container->deleteStorageOnCleanUp = true;
    }
    container->failedArtifactsPreserved = false;
    container->failedArtifactsObservedAtMs = 0;
    settle(true, String {}, done);
  }

  static void finalizeContainerDestroy(Container *container)
  {
    if (container == nullptr || container->pendingDestroy == false || container->networkQuarantineRetained)
    {
      return;
    }

    if (auto job = ownedInPlaceRetirement(container); job && (container->pendingKillAckToBrain || job->removeLive)) return;

    if (container->pendingKillAckToBrain && thisNeuron != nullptr)
    {
      thisNeuron->queueContainerKillAck(container->plan.uuid);
      container->pendingKillAckToBrain = false;
    }

    ContainerRegistry::pop(container);
    thisNeuron->popContainer(container);
    if (container->networkCleanupPending)
    {
      retainQuarantinedContainerNetwork(container);
    }
    else
    {
      deleteContainerWhenStorageIdle(container);
    }
  }

  static void finalizeContainerDestroyIfReady(Container *container)
  {
    if (container == nullptr || container->pendingDestroy == false)
    {
      return;
    }

    if (container->destroyCloseCompleted == false || container->waitidPending)
    {
      return;
    }

    // A destroy that began before waitid could not remove a live tree.
    (void)reapContainerCgroupTree(container);
    finalizeContainerDestroy(container);
  }

  static void releaseContainerFiles(Container *container, DestroyCause cause,
                                    const String& containersRoot = ContainerStoreRoot::containers())
  {
    // A failed process releases its runtime resources. The retained artifact
    // identifies its storage during the next inventory, including rootfs-local
    // databases from older deployments. Only lifecycle retirement owns removal.
    if (cause == DestroyCause::processFailure && container->plan.config.type == ApplicationType::stateful &&
        container->plan.config.storageMB > 0)
    {
      container->deleteStorageOnCleanUp = false;
      teardownContainerStorage(container);
      return;
    }

    // A nameless or malformed name would resolve to the containers root
    // itself; never derive a removal path from one.
    if (ContainerStoreRoot::validEntryName(container->name) == false)
    {
      std::fprintf(stderr, "destroyContainer refused artifact removal for invalid container name uuid=%llu\n",
                   (unsigned long long)container->plan.uuid);
      teardownContainerStorage(container);
      return;
    }

    String containerSubvolumePath = {};
    containerSubvolumePath.assign(containersRoot);
    containerSubvolumePath.append('/');
    containerSubvolumePath.append(container->name);

    const bool retainStorageRootfs = retainsRootfsLocalStorageForHandoff(container, containersRoot);
    if (retainStorageRootfs)
    {
      basics_log("destroyContainer retains legacy storage rootfs uuid=%llu path=%s for handoff recovery\n",
                 (unsigned long long)container->plan.uuid, containerSubvolumePath.c_str());
    }
    if (auto job = ownedInPlaceRetirement(container))
    {
      // Storage has its own teardown. Never remove a legacy handoff root or
      // strand the other artifact by deleting its live witness too early.
      if (cause == DestroyCause::lifecycle && !retainStorageRootfs) job->removeLive = true;
      teardownContainerStorage(container);
      return;
    }
    if (retainStorageRootfs == false) retireContainerArtifactTree(containerSubvolumePath);

    teardownContainerStorage(container);
  }

  static void destroyContainer(Container *container, DestroyCause cause = DestroyCause::lifecycle)
  {
    if (container == nullptr || container->pendingDestroy)
    {
      return;
    }

    container->pendingDestroy = true;
    String path;

#if PRODIGY_DEBUG
    int processAlive = 0;
    if (container->pid > 0 && prodigySignalProcess(container->pid, 0) == 0)
    {
      processAlive = 1;
    }

    basics_log("destroyContainer begin uuid=%llu pid=%d processAlive=%d killedOnPurpose=%d restartOnFailure=%d state=%u fd=%d fslot=%d artifactRoot=%s rootfs=%s\n",
               (unsigned long long)container->plan.uuid,
               int(container->pid),
               processAlive,
               int(container->killedOnPurpose),
               int(container->plan.restartOnFailure),
               unsigned(container->plan.state),
               container->fd,
               container->fslot,
               container->artifactRootPath.c_str(),
               container->rootfsPath.c_str());

    auto logDestroyFilePreview = [&](StringType auto&& relativePath, const char *label) -> void {
      if (container->artifactRootPath.size() == 0)
      {
        return;
      }

      String fullPath = {};
      fullPath.assign(container->artifactRootPath);
      fullPath.append(relativePath);

      String contents = {};
      prodigyReadContainerReportFile(fullPath, contents);
      if (contents.size() == 0)
      {
        return;
      }

      uint64_t previewBytes = contents.size();
      if (previewBytes > 768)
      {
        previewBytes = 768;
      }

      String preview = {};
      preview.reserve(previewBytes + 1);

      for (uint64_t idx = 0; idx < previewBytes; ++idx)
      {
        char c = contents[idx];
        if (c < 32 || c > 126)
        {
          c = '.';
        }
        preview.append(&c, 1);
      }

      char terminalNull = '\0';
      preview.append(&terminalNull, 1);

      basics_log("destroyContainer %s uuid=%llu bytes=%u preview=%s\n",
                 label,
                 (unsigned long long)container->plan.uuid,
                 unsigned(contents.size()),
                 preview.c_str());
    };

    logDestroyFilePreview("/bootstage.txt"_ctv, "bootstage");
    logDestroyFilePreview("/crashreport.txt"_ctv, "crashreport");
    logDestroyFilePreview("/readytrace.log"_ctv, "readytrace");
#endif

    (void)container->cleanupNetwork();

    if (container->killedOnPurpose == false && container->failedArtifactsPreserved == false && container->infop.si_pid > 0)
    {
      String retainedBundlePath = {};
      String retainedBundleFailure = {};
      if (preserveFailedContainerArtifactsIfNeededWithDefaultRoot(
              container,
              Time::now<TimeResolution::ms>(),
              &retainedBundlePath,
              &retainedBundleFailure) == false)
      {
        basics_log("destroyContainer failed-container artifact retention failed uuid=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid,
                   retainedBundleFailure.c_str());
      }
      else if (retainedBundlePath.size() > 0)
      {
#if PRODIGY_DEBUG
        basics_log("destroyContainer failed-container artifacts retained uuid=%llu path=%s\n",
                   (unsigned long long)container->plan.uuid,
                   retainedBundlePath.c_str());
#endif
      }
    }

    if (container->resourceDeltaTimer)
    {
      Ring::queueCancelTimeout(container->resourceDeltaTimer);
      container->resourceDeltaTimer = nullptr;
    }
    container->resourceDeltaMode = Container::ResourceDeltaMode::none;

    if (container->nonChildPidfdLiveness &&
        container->nonChildPidfdTicket != Ring::invalidRawPollTicket)
    {
      // The raw poll keeps a Container pointer. Its original CQE is the only
      // terminal acknowledgement, including when cancellation wins.
      if (Ring::cancelRawFDPoll(container->nonChildPidfdTicket) == false)
      {
        std::fprintf(stderr, "destroyContainer could not cancel retained pidfd poll uuid=%llu pid=%d ticket=%llu\n",
                   (unsigned long long)container->plan.uuid,
                   int(container->pid),
                   (unsigned long long)container->nonChildPidfdTicket);
        // Leave waitidPending intact so this owner cannot be freed. The raw
        // CQE may already be queued and remains the only safe terminal path.
      }
    }

    // reclaim resources. A queued IORING_OP_WAITID owns the pidfd until its
    // completion is dispatched. Task containers commonly close their control
    // socket just before exiting; teardown must not invalidate that in-flight
    // wait or the task will remain reported as running forever.
    if (container->pidfd > 0 && container->waitidPending == false)
    {
      close(container->pidfd);
      container->pidfd = -1;
    }
    if (container->cgroup >= 0)
    {
      close(container->cgroup);
      container->cgroup = -1;
    }
    for (int fd : container->isolatedChildCgroups)
    {
      if (fd >= 0)
      {
        close(fd);
      }
    }
    container->isolatedChildCgroups.clear();
    if (container->backgroundChildCgroup >= 0)
    {
      close(container->backgroundChildCgroup);
      container->backgroundChildCgroup = -1;
    }

    bool waitingForCloseEvent = false;

    if (Ring::socketIsClosing(container) == false)
    {
      if (container->isFixedFile == false)
      {
        if (container->fslot >= 0)
        {
          basics_log("destroyContainer expected fixed-file socket uuid=%llu fd=%d fslot=%d\n",
                     (unsigned long long)container->plan.uuid, container->fd, container->fslot);
          std::abort();
        }
      }
      else if (container->fslot >= 0)
      {
        Ring::queueCancelAll(container);
        Ring::queueClose(container);
        waitingForCloseEvent = true;
      }
    }
    else
    {
      waitingForCloseEvent = true;
    }

    container->destroyCloseCompleted = (waitingForCloseEvent == false);

    releaseIsolatedCores(container);

    cleanupContainerNeuronListener(container);

    releaseContainerFiles(container, cause);

    // Destroy the cgroup tree. Once the main process is reaped nothing may
    // remain in it; a live main process is still owned by its waitid.
    if (container->waitidPending == false) (void)reapContainerCgroupTree(container);
    else (void)removeContainerCgroupTree(container);

    if (waitingForCloseEvent || container->waitidPending)
    {
      return;
    }

    finalizeContainerDestroyIfReady(container);
  }

  // approve in master before distributing
  // in the future we can provide a way to dynamically update the allowed capabilities, but these should rarely change
  static bool approveCapabilities(const ContainerPlan& plan)
  {
    return prodigyApplicationContainerPrivilegesAllowed(
               plan.useHostNetworkNamespace,
               plan.config);
  }
};
