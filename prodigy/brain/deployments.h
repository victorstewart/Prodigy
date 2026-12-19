#pragma once
#include <arpa/inet.h>
#include <services/debug.h>
#include <prodigy/debug.h>
#include <prodigy/runtime.trace.h>
#include <prodigy/container.mesh.identity.h>
#include <prodigy/container.services.h>
#include <prodigy/container.inplace.update.h>
#include <prodigy/retained.container.recovery.h>
#include <prodigy/stateful.shard.groups.h>
#include <prodigy/stateful.serving.authority.h>
#include <prodigy/brain/timing.knobs.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <limits>
#include <string>

// Host-bound ingress must fit on its owner before the predecessor is retired.
// A routed service can use remote backends while retaining that same owner.
static inline uint32_t prodigyStaticPlacementMaximum(uint32_t replicas, float ratio)
{
  if (replicas == 0 || ratio <= 0.0f)
  {
    return 0;
  }

  const double allowed = std::ceil(static_cast<double>(replicas) * static_cast<double>(ratio));
  return static_cast<uint32_t>(std::max(1.0, std::min(allowed, static_cast<double>(UINT32_MAX))));
}

// Remaining concentration budget once `used` replicas already occupy a
// machine or rack. A target that shrank below existing placements leaves the
// host over its limit; that must clamp to zero rather than wrap.
static inline uint32_t prodigyRemainingPlacementBudget(uint32_t limit, uint32_t used)
{
  return used >= limit ? 0U : limit - used;
}

// A placement may use no more than the request, the rack budget, and the
// machine budget; each bound applies independently.
static inline uint32_t prodigyClampPlacementBudget(uint32_t nToFit, uint32_t rackBudget, uint32_t machineBudget)
{
  return std::min({nToFit, rackBudget, machineBudget});
}

struct ProdigyRegisteredWormholePlacement {
  uint128_t owner = 0;
  bool routed = false;
};

static inline bool prodigyResolveRegisteredWormholePlacement(
    const DeploymentPlan& plan, const Vector<DistributableExternalSubnet>& registeredPrefixes,
    ProdigyRegisteredWormholePlacement& placement, String *failure = nullptr)
{
  placement = {};
  if (failure) failure->clear();
  bool routed = !plan.isStateful && plan.config.type == ApplicationType::stateless;
  const auto reject = [&](const auto& detail) {
    if (failure) failure->assign(detail);
    return false;
  };
  for (const Wormhole& wormhole : plan.wormholes)
  {
    if (wormhole.source != ExternalAddressSource::registeredRoutablePrefix)
    {
      continue;
    }

    const DistributableExternalSubnet *prefix = nullptr;
    for (const auto& registered : registeredPrefixes)
    {
      if (!wormhole.routablePrefixUUID || registered.uuid != wormhole.routablePrefixUUID) continue;
      if (prefix) return reject("registered routable prefix identity has multiple owners"_ctv);
      prefix = &registered;
    }
    if (!prefix) return reject("registered routable prefix is missing"_ctv);
    if (prefix->ingressScope != RoutableIngressScope::singleMachine) continue;
    if (!prefix->machineUUID) return reject("registered routable prefix single-machine ingress has no machine owner"_ctv);
    if (placement.owner && placement.owner != prefix->machineUUID)
      return reject("registered routable prefixes require incompatible single-machine owners"_ctv);

    placement.owner = prefix->machineUUID;
    // Switchboard can forward a public host portal over the machine overlay.
    // A provider-delivered or pinned range still binds the workload to its owner.
    routed = routed && prefix->kind == RoutablePrefixKind::BGP &&
        prefix->routing == ExternalSubnetRouting::switchboardBGP && prefix->usage == ExternalSubnetUsage::wormholes &&
        !prefix->subnet.network.isNull() && distributableExternalSubnetIsHostPrefix(*prefix) &&
        distributableExternalSubnetSwitchboardSubnet(*prefix).equals(prefix->subnet);
  }
  placement.routed = placement.owner && routed;
  return true;
}

static inline bool prodigyStatelessWormholePlacementAdmissionFeasible(
    const DeploymentPlan& plan,
    uint32_t steadyTarget,
    const Vector<DistributableExternalSubnet>& registeredPrefixes,
    const ProdigyDeploymentPlacementPolicy *placementPolicy,
    String *failure = nullptr)
{
  if (failure) failure->clear();
  if (plan.isStateful || plan.config.type != ApplicationType::stateless || (steadyTarget == 0 && plan.canaryCount == 0))
  {
    return true;
  }
  ProdigyRegisteredWormholePlacement ingress = {};
  if (!prodigyResolveRegisteredWormholePlacement(plan, registeredPrefixes, ingress, failure)) return false;
  if (!ingress.owner || ingress.routed) return true;

  if (placementPolicy != nullptr && placementPolicy->eligibleMachineUUIDs.empty() == false &&
      std::binary_search(placementPolicy->eligibleMachineUUIDs.begin(),
                         placementPolicy->eligibleMachineUUIDs.end(), ingress.owner) == false)
  {
    if (failure != nullptr)
    {
      failure->assign("committed placement policy excludes registered routable prefix machine owner"_ctv);
    }
    return false;
  }

  // deployCanaries temporarily sets the base and surge targets to zero.
  // Its concentration limit therefore uses the size of the canary cohort.
  const auto fitsBothPhases = [&](float ratio) {
    return prodigyStaticPlacementMaximum(steadyTarget, ratio) >= plan.stateless.nBase &&
           prodigyStaticPlacementMaximum(plan.canaryCount, ratio) >= plan.canaryCount;
  };
  if (!fitsBothPhases(plan.stateless.maxPerMachineRatio))
  {
    if (failure != nullptr)
    {
      failure->assign("stateless maxPerMachineRatio cannot satisfy single-machine registered routable prefix ingress"_ctv);
    }
    return false;
  }

  if (!fitsBothPhases(plan.stateless.maxPerRackRatio))
  {
    if (failure != nullptr)
    {
      failure->assign("stateless maxPerRackRatio cannot satisfy single-machine registered routable prefix ingress"_ctv);
    }
    return false;
  }

  return true;
}

struct ProdigyDeployHeapMetrics {
  uint64_t used = 0;
  uint64_t mapped = 0;
  uint64_t free = 0;
};

#if PRODIGY_DEBUG
static inline bool prodigyDebugDeployHeapEnabled(void)
{
  static int enabled = []() -> int {
    const char *value = std::getenv("PRODIGY_DEBUG_DEPLOY_HEAP");
    return (value && value[0] == '1' && value[1] == '\0') ? 1 : 0;
  }();

  return (enabled != 0);
}

static inline ProdigyDeployHeapMetrics prodigyReadDeployHeapMetrics(void)
{
  struct mallinfo2 info = mallinfo2();

  ProdigyDeployHeapMetrics metrics = {};
  metrics.used = uint64_t(info.uordblks);
  metrics.mapped = uint64_t(info.arena) + uint64_t(info.hblkhd);
  metrics.free = uint64_t(info.fordblks);
  return metrics;
}

static inline void prodigyLogDeployHeapSnapshot(
    const char *phase,
    uint64_t deploymentID,
    uint32_t applicationID,
    uint64_t toSchedule,
    uint64_t waitingOnContainers,
    uint64_t containers,
    uint32_t nShardGroups,
    uint32_t nTargetBase,
    uint32_t nDeployed,
    uint32_t nHealthy,
    uint64_t aux0 = 0,
    uint64_t aux1 = 0)
{
  if (prodigyDebugDeployHeapEnabled() == false)
  {
    return;
  }

  const ProdigyDeployHeapMetrics heap = prodigyReadDeployHeapMetrics();
  PRODIGY_DEBUG_LOG(
               "prodigy debug deploy-heap phase=%s deploymentID=%llu appID=%u toSchedule=%llu waiting=%llu containers=%llu shardGroups=%u nTargetBase=%u nDeployed=%u nHealthy=%u aux0=%llu aux1=%llu heapUsed=%llu heapMapped=%llu heapFree=%llu\n",
               (phase ? phase : "unknown"),
               (unsigned long long)deploymentID,
               unsigned(applicationID),
               (unsigned long long)toSchedule,
               (unsigned long long)waitingOnContainers,
               (unsigned long long)containers,
               unsigned(nShardGroups),
               unsigned(nTargetBase),
               unsigned(nDeployed),
               unsigned(nHealthy),
               (unsigned long long)aux0,
               (unsigned long long)aux1,
               (unsigned long long)heap.used,
               (unsigned long long)heap.mapped,
               (unsigned long long)heap.free);
  PRODIGY_DEBUG_FLUSH();
}
#else
#define prodigyDebugDeployHeapEnabled() false
#define prodigyReadDeployHeapMetrics() ProdigyDeployHeapMetrics {}
#define prodigyLogDeployHeapSnapshot(...) ((void)0)
#endif

static inline bool prodigyMachineReadyForScheduling(const Machine *machine)
{
  if (machine == nullptr || machine->state != MachineState::healthy)
  {
    return false;
  }

  // Some deployment-unit fixtures exercise pure placement math without a live
  // neuron/control-stream model. Keep those synthetic machines schedulable,
  // but require an explicit runtime-ready barrier once a machine is actually
  // under neuron control.
  if (machine->neuron.machine == nullptr && machine->neuron.connected == false)
  {
    return true;
  }

  return BrainBase::neuronControlStreamActive(machine) && machine->runtimeReady;
}

class MachineResourcesDelta {
public:

  int32_t nLogicalCores = 0;
  int32_t sharedCPUMillis = 0;
  int32_t nMemoryMB = 0;
  int32_t nStorageMB = 0;
  Machine::StoragePools storageReserved;
  uint32_t isolatedLogicalCoresCommitted = 0;
  uint32_t sharedCPUMillisCommitted = 0;
  Vector<uint32_t> gpuMemoryMBs;
  Vector<AssignedGPUDevice> gpuDevices;
};

static bool resolveMachineWhiteholeInternetSourceAddressForDeployment(const Machine *machine, ExternalAddressFamily family, IPAddress& address, String *addressText = nullptr)
{
  address = {};
  if (addressText)
  {
    addressText->clear();
  }

  if (machine == nullptr)
  {
    return false;
  }

  if (thisBrain != nullptr && thisBrain->brainConfig.runtimeEnvironment.test.enabled &&
      family == ExternalAddressFamily::ipv4 &&
      thisBrain->brainConfig.runtimeEnvironment.test.enableFakeIpv4Boundary)
  {
    if (machine->private4 != 0)
    {
      uint64_t offset = uint64_t(ntohl(machine->private4) & 0xffffu);
      if (offset == 0)
      {
        offset = 1;
      }
      if (routablePrefixAddressAtOffset(
              thisBrain->brainConfig.runtimeEnvironment.test.fakePublicSubnet4,
              offset,
              address) == false)
      {
        return false;
      }
      if (addressText)
      {
        (void)ClusterMachine::renderIPAddressLiteral(address, *addressText);
      }
      return true;
    }
  }

  Vector<ClusterMachinePeerAddress> candidates = {};
  prodigyCollectMachinePeerAddresses(*machine, candidates);
  for (const ClusterMachinePeerAddress& candidate : candidates)
  {
    if (prodigyClusterMachinePeerAddressIsPrivate(candidate))
    {
      continue;
    }

    if (candidate.address.size() == 0)
    {
      continue;
    }

    IPAddress candidateAddress = {};
    if (ClusterMachine::parseIPAddressLiteral(candidate.address, candidateAddress) == false)
    {
      continue;
    }

    if (candidateAddress.isNull() || candidateAddress.is6 != (family == ExternalAddressFamily::ipv6))
    {
      continue;
    }

    address = candidateAddress;
    if (addressText)
    {
      addressText->assign(candidate.address);
    }
    return true;
  }

  if (machine->publicAddress.size() > 0)
  {
    IPAddress candidateAddress = {};
    if (ClusterMachine::parseIPAddressLiteral(machine->publicAddress, candidateAddress) && candidateAddress.is6 == (family == ExternalAddressFamily::ipv6) && candidateAddress.isNull() == false)
    {
      address = candidateAddress;
      if (addressText)
      {
        addressText->assign(machine->publicAddress);
      }
      return true;
    }
  }

  if (prodigyResolveMachineInternetSourceAddress(*machine, family, address, addressText))
  {
    return true;
  }

  return false;
}

static bool machineHasWhiteholeInternetAccessForDeployment(const Machine *machine, ExternalAddressFamily family)
{
  if (machine == nullptr)
  {
    return false;
  }

  if (machine->hasInternetAccess)
  {
    return true;
  }

  IPAddress resolvedAddress = {};
  return resolveMachineWhiteholeInternetSourceAddressForDeployment(machine, family, resolvedAddress);
}

static uint32_t applicationRequiredWholeGPUs(const ApplicationConfig& config)
{
  return config.minGPUs;
}

static uint32_t applicationRequiredGPUMemoryGB(const ApplicationConfig& config)
{
  return config.gpuMemoryGB;
}

static uint32_t applicationRequiredGPUMemoryMB(const ApplicationConfig& config)
{
  uint32_t requestedGB = applicationRequiredGPUMemoryGB(config);
  if (requestedGB == 0)
  {
    return 0;
  }

  return requestedGB * 1024u;
}

static uint16_t prodigySharedCPUOvercommitPermille(uint16_t configured)
{
  if (configured < prodigySharedCPUOvercommitMinPermille || configured > prodigySharedCPUOvercommitMaxPermille)
  {
    return prodigySharedCPUOvercommitMinPermille;
  }

  return configured;
}

static uint16_t prodigyActiveSharedCPUOvercommitPermille(void)
{
  if (thisBrain == nullptr)
  {
    return prodigySharedCPUOvercommitMinPermille;
  }

  return prodigySharedCPUOvercommitPermille(thisBrain->brainConfig.sharedCPUOvercommitPermille);
}

static void prodigyRecomputeMachineCPUAvailability(Machine *machine, uint16_t overcommitPermille)
{
  if (machine == nullptr)
  {
    return;
  }

  overcommitPermille = prodigySharedCPUOvercommitPermille(overcommitPermille);

  int64_t physicalFreeCores = int64_t(machine->ownedLogicalCores) - int64_t(machine->isolatedLogicalCoresCommitted);
  int64_t sharedCapacityMillis = physicalFreeCores * int64_t(overcommitPermille);
  int64_t sharedAvailableMillis = sharedCapacityMillis - int64_t(machine->sharedCPUMillisCommitted);
  int64_t isolatedAvailableCores = physicalFreeCores - int64_t(prodigyRoundUpDivideU64(machine->sharedCPUMillisCommitted, overcommitPermille));

  machine->nLogicalCores_available = int32_t(std::clamp<int64_t>(
      isolatedAvailableCores,
      int64_t(std::numeric_limits<int32_t>::min()),
      int64_t(std::numeric_limits<int32_t>::max())));
  machine->sharedCPUMillis_available = int32_t(std::clamp<int64_t>(
      sharedAvailableMillis,
      int64_t(std::numeric_limits<int32_t>::min()),
      int64_t(std::numeric_limits<int32_t>::max())));
}

static void prodigyAdjustMachineCPUCommitment(Machine *machine, const ApplicationConfig& config, int64_t count)
{
  if (machine == nullptr || count == 0)
  {
    return;
  }

  auto saturatingAddUnsigned = [](uint32_t current, int64_t delta) -> uint32_t {
    int64_t expanded = int64_t(current) + delta;
    if (expanded < 0)
    {
      expanded = 0;
    }
    else if (expanded > int64_t(UINT32_MAX))
    {
      expanded = int64_t(UINT32_MAX);
    }

    return uint32_t(expanded);
  };

  if (applicationUsesSharedCPUs(config))
  {
    machine->sharedCPUMillisCommitted = saturatingAddUnsigned(
        machine->sharedCPUMillisCommitted,
        count * int64_t(applicationRequestedCPUMillis(config)));
  }
  else
  {
    machine->isolatedLogicalCoresCommitted = saturatingAddUnsigned(
        machine->isolatedLogicalCoresCommitted,
        count * int64_t(applicationRequiredIsolatedCores(config)));
  }

  prodigyRecomputeMachineCPUAvailability(machine, prodigyActiveSharedCPUOvercommitPermille());
}

static void prodigyApplyPlannedMachineScalarDelta(MachineResourcesDelta& deltas, const ApplicationConfig& config, int64_t count)
{
  if (count == 0)
  {
    return;
  }

  auto saturatingAddSigned32 = [](int32_t current, int64_t delta) -> int32_t {
    int64_t expanded = int64_t(current) + delta;
    if (expanded < int64_t(std::numeric_limits<int32_t>::min()))
    {
      expanded = int64_t(std::numeric_limits<int32_t>::min());
    }
    else if (expanded > int64_t(std::numeric_limits<int32_t>::max()))
    {
      expanded = int64_t(std::numeric_limits<int32_t>::max());
    }

    return int32_t(expanded);
  };

  if (applicationUsesSharedCPUs(config))
  {
    deltas.sharedCPUMillis = saturatingAddSigned32(
        deltas.sharedCPUMillis,
        -count * int64_t(applicationRequestedCPUMillis(config)));
  }
  else
  {
    deltas.nLogicalCores = saturatingAddSigned32(
        deltas.nLogicalCores,
        -count * int64_t(applicationRequiredIsolatedCores(config)));
  }

  deltas.nMemoryMB = saturatingAddSigned32(
      deltas.nMemoryMB,
      -count * int64_t(config.totalMemoryMB()));
  deltas.storageReserved.project(config, count);
  deltas.nStorageMB = saturatingAddSigned32(
      deltas.nStorageMB,
      -count * int64_t(config.totalStorageMB()));
}

static void prodigyComputeEffectiveMachineCPUAvailability(
    const Machine *machine,
    const MachineResourcesDelta *deltas,
    uint64_t& isolatedAvailableCores,
    uint64_t& sharedAvailableMillis)
{
  isolatedAvailableCores = 0;
  sharedAvailableMillis = 0;

  if (machine == nullptr)
  {
    return;
  }

  int64_t isolatedCommitted = int64_t(machine->isolatedLogicalCoresCommitted);
  int64_t sharedCommitted = int64_t(machine->sharedCPUMillisCommitted);
  if (deltas != nullptr)
  {
    isolatedCommitted -= int64_t(deltas->nLogicalCores);
    sharedCommitted -= int64_t(deltas->sharedCPUMillis);
  }

  if (isolatedCommitted < 0)
  {
    isolatedCommitted = 0;
  }
  if (sharedCommitted < 0)
  {
    sharedCommitted = 0;
  }

  uint16_t overcommitPermille = prodigyActiveSharedCPUOvercommitPermille();
  int64_t physicalFreeCores = int64_t(machine->ownedLogicalCores) - isolatedCommitted;
  if (physicalFreeCores < 0)
  {
    physicalFreeCores = 0;
  }

  int64_t sharedCapacityMillis = physicalFreeCores * int64_t(overcommitPermille);
  int64_t sharedAvailable = sharedCapacityMillis - sharedCommitted;
  if (sharedAvailable < 0)
  {
    sharedAvailable = 0;
  }

  int64_t isolatedAvailable = physicalFreeCores - int64_t(prodigyRoundUpDivideU64(uint64_t(sharedCommitted), overcommitPermille));
  if (isolatedAvailable < 0)
  {
    isolatedAvailable = 0;
  }

  isolatedAvailableCores = uint64_t(isolatedAvailable);
  sharedAvailableMillis = uint64_t(sharedAvailable);
}

static uint64_t prodigyEffectiveMachineScalarAvailability(
    int32_t available,
    const MachineResourcesDelta *deltas,
    int32_t MachineResourcesDelta::*member)
{
  int64_t effective = int64_t(available);
  if (deltas != nullptr)
  {
    effective += int64_t(deltas->*member);
  }

  if (effective < 0)
  {
    return 0;
  }

  return uint64_t(effective);
}

static bool prodigyMachineUsesCPUOvercommit(const Machine *machine, const MachineResourcesDelta *deltas = nullptr)
{
  if (machine == nullptr)
  {
    return false;
  }

  int64_t isolatedCommitted = int64_t(machine->isolatedLogicalCoresCommitted);
  int64_t sharedCommitted = int64_t(machine->sharedCPUMillisCommitted);
  if (deltas != nullptr)
  {
    isolatedCommitted -= int64_t(deltas->nLogicalCores);
    sharedCommitted -= int64_t(deltas->sharedCPUMillis);
  }

  if (isolatedCommitted < 0)
  {
    isolatedCommitted = 0;
  }
  if (sharedCommitted < 0)
  {
    sharedCommitted = 0;
  }

  int64_t physicalFreeCores = int64_t(machine->ownedLogicalCores) - isolatedCommitted;
  if (physicalFreeCores < 0)
  {
    physicalFreeCores = 0;
  }

  return sharedCommitted > (physicalFreeCores * int64_t(prodigyCPUUnitsPerCore));
}

static uint64_t prodigyMachineCPUOvercommitExcessMillis(const Machine *machine, const MachineResourcesDelta *deltas = nullptr)
{
  if (machine == nullptr)
  {
    return 0;
  }

  int64_t isolatedCommitted = int64_t(machine->isolatedLogicalCoresCommitted);
  int64_t sharedCommitted = int64_t(machine->sharedCPUMillisCommitted);
  if (deltas != nullptr)
  {
    isolatedCommitted -= int64_t(deltas->nLogicalCores);
    sharedCommitted -= int64_t(deltas->sharedCPUMillis);
  }

  if (isolatedCommitted < 0)
  {
    isolatedCommitted = 0;
  }
  if (sharedCommitted < 0)
  {
    sharedCommitted = 0;
  }

  int64_t physicalFreeCores = int64_t(machine->ownedLogicalCores) - isolatedCommitted;
  if (physicalFreeCores < 0)
  {
    physicalFreeCores = 0;
  }

  int64_t baselineSharedCapacity = physicalFreeCores * int64_t(prodigyCPUUnitsPerCore);
  if (sharedCommitted <= baselineSharedCapacity)
  {
    return 0;
  }

  return uint64_t(sharedCommitted - baselineSharedCapacity);
}

static bool prodigySharedCPUSchedulingMachineComesBefore(
    const Machine *lhs,
    const MachineResourcesDelta *lhsDeltas,
    const Machine *rhs,
    const MachineResourcesDelta *rhsDeltas)
{
  bool lhsOvercommitted = prodigyMachineUsesCPUOvercommit(lhs, lhsDeltas);
  bool rhsOvercommitted = prodigyMachineUsesCPUOvercommit(rhs, rhsDeltas);
  if (lhsOvercommitted != rhsOvercommitted)
  {
    return lhsOvercommitted == false;
  }

  uint64_t lhsIsolatedAvailable = 0;
  uint64_t lhsSharedAvailable = 0;
  prodigyComputeEffectiveMachineCPUAvailability(lhs, lhsDeltas, lhsIsolatedAvailable, lhsSharedAvailable);

  uint64_t rhsIsolatedAvailable = 0;
  uint64_t rhsSharedAvailable = 0;
  prodigyComputeEffectiveMachineCPUAvailability(rhs, rhsDeltas, rhsIsolatedAvailable, rhsSharedAvailable);

  if (lhsSharedAvailable != rhsSharedAvailable)
  {
    return lhsSharedAvailable > rhsSharedAvailable;
  }

  uint64_t lhsMemoryAvailable = prodigyEffectiveMachineScalarAvailability(lhs->memoryMB_available, lhsDeltas, &MachineResourcesDelta::nMemoryMB);
  uint64_t rhsMemoryAvailable = prodigyEffectiveMachineScalarAvailability(rhs->memoryMB_available, rhsDeltas, &MachineResourcesDelta::nMemoryMB);
  if (lhsMemoryAvailable != rhsMemoryAvailable)
  {
    return lhsMemoryAvailable > rhsMemoryAvailable;
  }

  uint64_t lhsStorageAvailable = prodigyEffectiveMachineScalarAvailability(lhs->storageMB_available, lhsDeltas, &MachineResourcesDelta::nStorageMB);
  uint64_t rhsStorageAvailable = prodigyEffectiveMachineScalarAvailability(rhs->storageMB_available, rhsDeltas, &MachineResourcesDelta::nStorageMB);
  if (lhsStorageAvailable != rhsStorageAvailable)
  {
    return lhsStorageAvailable > rhsStorageAvailable;
  }

  return prodigyMachineIdentityComesBefore(*lhs, *rhs);
}

static void prodigyAppendGPUMemoryMBs(Vector<uint32_t>& into, const Vector<uint32_t>& values)
{
  for (uint32_t value : values)
  {
    into.push_back(value);
  }
}

static void prodigyAppendAssignedGPUDevices(Vector<AssignedGPUDevice>& into, const Vector<AssignedGPUDevice>& values)
{
  for (const AssignedGPUDevice& value : values)
  {
    into.push_back(value);
  }
}

static AssignedGPUDevice prodigyAssignedGPUDeviceFromHardware(const MachineGpuHardwareProfile& gpu)
{
  AssignedGPUDevice assigned = {};
  assigned.vendor = gpu.vendor;
  assigned.model = gpu.model;
  assigned.busAddress = gpu.busAddress;
  assigned.memoryMB = gpu.memoryMB;
  return assigned;
}

static void prodigySortMachineAvailableGPUs(Machine *machine)
{
  if (machine == nullptr)
  {
    return;
  }

  std::sort(machine->availableGPUHardwareIndexes.begin(), machine->availableGPUHardwareIndexes.end(), [&](uint32_t lhs, uint32_t rhs) -> bool {
    const MachineGpuHardwareProfile& a = machine->hardware.gpus[lhs];
    const MachineGpuHardwareProfile& b = machine->hardware.gpus[rhs];
    if (a.memoryMB != b.memoryMB)
    {
      return a.memoryMB < b.memoryMB;
    }

    return std::lexicographical_compare(a.busAddress.data(), a.busAddress.data() + a.busAddress.size(),
                                        b.busAddress.data(), b.busAddress.data() + b.busAddress.size());
  });

  machine->availableGPUMemoryMBs.clear();
  for (uint32_t index : machine->availableGPUHardwareIndexes)
  {
    if (index < machine->hardware.gpus.size())
    {
      machine->availableGPUMemoryMBs.push_back(machine->hardware.gpus[index].memoryMB);
    }
  }
}

static bool prodigyAllocateWholeGPUSlots(
    Vector<uint32_t>& availableGPUMemoryMBs,
    Vector<uint32_t> *availableGPUHardwareIndexes,
    const Vector<MachineGpuHardwareProfile> *hardwareGPUs,
    uint32_t nGPUs,
    uint32_t minGPUMemoryMB,
    Vector<uint32_t>& assignedGPUMemoryMBs,
    Vector<AssignedGPUDevice> *assignedGPUDevices = nullptr)
{
  assignedGPUMemoryMBs.clear();
  if (assignedGPUDevices != nullptr)
  {
    assignedGPUDevices->clear();
  }

  if (nGPUs == 0)
  {
    return true;
  }

  Vector<uint32_t> selectedIndexes = {};
  for (uint32_t i = 0; i < availableGPUMemoryMBs.size(); ++i)
  {
    if (availableGPUMemoryMBs[i] < minGPUMemoryMB)
    {
      continue;
    }

    selectedIndexes.push_back(i);
    assignedGPUMemoryMBs.push_back(availableGPUMemoryMBs[i]);
    if (assignedGPUDevices != nullptr && availableGPUHardwareIndexes != nullptr && hardwareGPUs != nullptr && i < availableGPUHardwareIndexes->size())
    {
      uint32_t hardwareIndex = (*availableGPUHardwareIndexes)[i];
      if (hardwareIndex < hardwareGPUs->size())
      {
        assignedGPUDevices->push_back(prodigyAssignedGPUDeviceFromHardware((*hardwareGPUs)[hardwareIndex]));
      }
    }
    if (selectedIndexes.size() >= nGPUs)
    {
      break;
    }
  }

  if (selectedIndexes.size() < nGPUs)
  {
    assignedGPUMemoryMBs.clear();
    if (assignedGPUDevices != nullptr)
    {
      assignedGPUDevices->clear();
    }
    return false;
  }

  for (uint32_t cursor = selectedIndexes.size(); cursor > 0; --cursor)
  {
    uint32_t index = selectedIndexes[cursor - 1];
    availableGPUMemoryMBs.erase(availableGPUMemoryMBs.begin() + index);
    if (availableGPUHardwareIndexes != nullptr && index < availableGPUHardwareIndexes->size())
    {
      availableGPUHardwareIndexes->erase(availableGPUHardwareIndexes->begin() + index);
    }
  }

  return true;
}

static void prodigyReleaseWholeGPUSlots(Machine *machine, const Vector<uint32_t>& assignedGPUMemoryMBs, const Vector<AssignedGPUDevice> *assignedGPUDevices = nullptr)
{
  if (machine == nullptr || assignedGPUMemoryMBs.empty())
  {
    return;
  }

  bytell_hash_set<uint32_t> restoredIndexes = {};

  auto restoreIndex = [&](uint32_t index) -> void {
    if (restoredIndexes.contains(index) == false)
    {
      restoredIndexes.insert(index);
      machine->availableGPUHardwareIndexes.push_back(index);
    }
  };

  if (assignedGPUDevices != nullptr)
  {
    for (const AssignedGPUDevice& assigned : *assignedGPUDevices)
    {
      for (uint32_t index = 0; index < machine->hardware.gpus.size(); ++index)
      {
        if (machine->hardware.gpus[index].busAddress == assigned.busAddress)
        {
          restoreIndex(index);
          break;
        }
      }
    }
  }

  if (restoredIndexes.size() < assignedGPUMemoryMBs.size())
  {
    for (uint32_t memoryMB : assignedGPUMemoryMBs)
    {
      for (uint32_t index = 0; index < machine->hardware.gpus.size(); ++index)
      {
        if (restoredIndexes.contains(index))
        {
          continue;
        }

        bool alreadyAvailable = false;
        for (uint32_t availableIndex : machine->availableGPUHardwareIndexes)
        {
          if (availableIndex == index)
          {
            alreadyAvailable = true;
            break;
          }
        }

        if (alreadyAvailable == false && machine->hardware.gpus[index].memoryMB == memoryMB)
        {
          restoreIndex(index);
          break;
        }
      }
    }
  }

  if (machine->availableGPUHardwareIndexes.empty() == false)
  {
    prodigySortMachineAvailableGPUs(machine);
    return;
  }

  prodigyAppendGPUMemoryMBs(machine->availableGPUMemoryMBs, assignedGPUMemoryMBs);
  std::sort(machine->availableGPUMemoryMBs.begin(), machine->availableGPUMemoryMBs.end());
}

static uint32_t prodigyMachineMaxNicSpeedMbps(const Machine *machine)
{
  if (machine == nullptr)
  {
    return 0;
  }

  uint32_t speedMbps = 0;
  for (const MachineNicHardwareProfile& nic : machine->hardware.network.nics)
  {
    if (nic.linkSpeedMbps > speedMbps)
    {
      speedMbps = nic.linkSpeedMbps;
    }
  }

  return speedMbps;
}

static uint32_t prodigyMachineCountWholeGPUsMeetingMemory(const Machine *machine, uint32_t minimumMemoryMB)
{
  if (machine == nullptr)
  {
    return 0;
  }

  uint32_t count = 0;
  for (const MachineGpuHardwareProfile& gpu : machine->hardware.gpus)
  {
    if (gpu.memoryMB >= minimumMemoryMB)
    {
      count += 1;
    }
  }

  return count;
}

enum class ProdigyInternetBenchmarkVerdict : uint8_t {
  notRequired = 0,
  satisfied = 1,
  noInternetAccess = 2,
  // Never measured, or the last attempt failed. Unknown fails closed.
  unmeasured = 3,
  belowDownload = 4,
  belowUpload = 5,
  aboveLatency = 6
};

static bool prodigyApplicationRequiresInternetBenchmark(const ApplicationConfig& config)
{
  return config.minInternetDownloadMbps > 0 || config.minInternetUploadMbps > 0 || config.maxInternetLatencyMs > 0;
}

static ProdigyInternetBenchmarkVerdict prodigyEvaluateMachineInternetBenchmarkCriteria(const Machine *machine, const ApplicationConfig& config)
{
  if (prodigyApplicationRequiresInternetBenchmark(config) == false)
  {
    return ProdigyInternetBenchmarkVerdict::notRequired;
  }

  if (machine == nullptr)
  {
    return ProdigyInternetBenchmarkVerdict::unmeasured;
  }

  if (machine->hasInternetAccess == false)
  {
    return ProdigyInternetBenchmarkVerdict::noInternetAccess;
  }

  // A failed or missing measurement is unknown, not zero: its zero latency
  // must not satisfy maxInternetLatencyMs.
  const MachineInternetBenchmarkProfile& benchmark = machine->hardware.network.internet;
  if (prodigyMachineInternetBenchmarkMeasured(benchmark) == false)
  {
    return ProdigyInternetBenchmarkVerdict::unmeasured;
  }

  if (config.minInternetDownloadMbps > 0 && benchmark.downloadMbps < config.minInternetDownloadMbps)
  {
    return ProdigyInternetBenchmarkVerdict::belowDownload;
  }

  if (config.minInternetUploadMbps > 0 && benchmark.uploadMbps < config.minInternetUploadMbps)
  {
    return ProdigyInternetBenchmarkVerdict::belowUpload;
  }

  if (config.maxInternetLatencyMs > 0 && benchmark.latencyMs > config.maxInternetLatencyMs)
  {
    return ProdigyInternetBenchmarkVerdict::aboveLatency;
  }

  return ProdigyInternetBenchmarkVerdict::satisfied;
}

static bool prodigyMachineMeetsInternetBenchmarkCriteria(const Machine *machine, const ApplicationConfig& config)
{
  ProdigyInternetBenchmarkVerdict verdict = prodigyEvaluateMachineInternetBenchmarkCriteria(machine, config);
  return verdict == ProdigyInternetBenchmarkVerdict::notRequired || verdict == ProdigyInternetBenchmarkVerdict::satisfied;
}

// One operator-readable line naming why a machine fails the plan's Internet
// thresholds. Empty when it does not fail them.
static void prodigyDescribeInternetBenchmarkExclusion(const Machine *machine, const ApplicationConfig& config, ProdigyInternetBenchmarkVerdict verdict, String& text)
{
  text.clear();
  String machineText = {};
  if (machine != nullptr && machine->slug.size() > 0)
  {
    machineText.assign(machine->slug);
  }
  else if (machine != nullptr)
  {
    machineText.assignItoh(machine->uuid);
  }

  const MachineInternetBenchmarkProfile *benchmark = (machine != nullptr) ? &machine->hardware.network.internet : nullptr;
  switch (verdict)
  {
    case ProdigyInternetBenchmarkVerdict::notRequired:
    case ProdigyInternetBenchmarkVerdict::satisfied:
      return;
    case ProdigyInternetBenchmarkVerdict::noInternetAccess:
      text.snprintf<"machine {} excluded by Internet thresholds: no Internet access"_ctv>(machineText);
      return;
    case ProdigyInternetBenchmarkVerdict::unmeasured:
      if (benchmark != nullptr && benchmark->attempted && benchmark->failure.size() > 0)
      {
        text.snprintf<"machine {} excluded by Internet thresholds: Internet benchmark unknown, last attempt failed: {}"_ctv>(machineText, benchmark->failure);
      }
      else
      {
        text.snprintf<"machine {} excluded by Internet thresholds: Internet benchmark not measured yet"_ctv>(machineText);
      }
      return;
    case ProdigyInternetBenchmarkVerdict::belowDownload:
      text.snprintf<"machine {} excluded by Internet thresholds: measured download {itoa} Mbps below minInternetDownloadMbps {itoa}"_ctv>(machineText, benchmark->downloadMbps, config.minInternetDownloadMbps);
      return;
    case ProdigyInternetBenchmarkVerdict::belowUpload:
      text.snprintf<"machine {} excluded by Internet thresholds: measured upload {itoa} Mbps below minInternetUploadMbps {itoa}"_ctv>(machineText, benchmark->uploadMbps, config.minInternetUploadMbps);
      return;
    case ProdigyInternetBenchmarkVerdict::aboveLatency:
      text.snprintf<"machine {} excluded by Internet thresholds: measured latency {itoa} ms above maxInternetLatencyMs {itoa}"_ctv>(machineText, benchmark->latencyMs, config.maxInternetLatencyMs);
      return;
  }
}

static bool prodigyMachineMeetsApplicationResourceCriteria(const Machine *machine, const ApplicationConfig& config)
{
  if (machine == nullptr)
  {
    return false;
  }

  MachineCpuArchitecture machineArchitecture = machine->hardware.cpu.architecture;
  if (machineArchitecture == MachineCpuArchitecture::unknown && thisBrain != nullptr && thisBrain->brainConfig.runtimeEnvironment.test.enabled && prodigyMachineReadyResourcesAvailable(*machine))
  {
    machineArchitecture = thisBrain->brainConfig.architecture;
  }

  if (config.architecture != MachineCpuArchitecture::unknown && machineArchitecture != config.architecture)
  {
    return false;
  }

  if (config.requiredIsaFeatures.empty() == false && prodigyIsaFeaturesMeetRequirements(machine->hardware.cpu.isaFeatures, config.requiredIsaFeatures) == false)
  {
    return false;
  }

  uint32_t requiredGPUs = applicationRequiredWholeGPUs(config);
  if (requiredGPUs > 0 && prodigyMachineCountWholeGPUsMeetingMemory(machine, applicationRequiredGPUMemoryMB(config)) < requiredGPUs)
  {
    return false;
  }

  uint64_t requiredNICSpeedMbps = uint64_t(config.nicSpeedGbps) * 1000u;
  if (requiredNICSpeedMbps > 0 && uint64_t(prodigyMachineMaxNicSpeedMbps(machine)) < requiredNICSpeedMbps)
  {
    return false;
  }

  if (prodigyMachineMeetsInternetBenchmarkCriteria(machine, config) == false)
  {
    return false;
  }

  return true;
}

static void prodigyDebitMachineScalarResources(Machine *machine, const ApplicationConfig& config, uint32_t count)
{
  if (machine == nullptr || count == 0)
  {
    return;
  }

  prodigyAdjustMachineCPUCommitment(machine, config, int64_t(count));
  machine->memoryMB_available -= int32_t(uint64_t(count) * uint64_t(config.totalMemoryMB()));
  machine->storageMB_available -= int32_t(uint64_t(count) * uint64_t(config.totalStorageMB()));
  machine->storageReserved.adjust(config, count);
}

static void prodigyCreditMachineScalarResources(Machine *machine, const ApplicationConfig& config, uint32_t count)
{
  if (machine == nullptr || count == 0)
  {
    return;
  }

  prodigyAdjustMachineCPUCommitment(machine, config, -int64_t(count));
  machine->memoryMB_available += int32_t(uint64_t(count) * uint64_t(config.totalMemoryMB()));
  machine->storageMB_available += int32_t(uint64_t(count) * uint64_t(config.totalStorageMB()));
  machine->storageReserved.adjust(config, -int64_t(count));
}

static bool prodigyReserveMachineGPUsForInstance(Machine *machine, const ApplicationConfig& config, Vector<uint32_t>& assignedGPUMemoryMBs, Vector<AssignedGPUDevice> *assignedGPUDevices = nullptr)
{
  if (machine == nullptr)
  {
    assignedGPUMemoryMBs.clear();
    if (assignedGPUDevices != nullptr)
    {
      assignedGPUDevices->clear();
    }
    return false;
  }

  return prodigyAllocateWholeGPUSlots(
      machine->availableGPUMemoryMBs,
      &machine->availableGPUHardwareIndexes,
      &machine->hardware.gpus,
      applicationRequiredWholeGPUs(config),
      applicationRequiredGPUMemoryMB(config),
      assignedGPUMemoryMBs,
      assignedGPUDevices);
}

static bool prodigyReserveMachineGPUsForInstances(Machine *machine, const ApplicationConfig& config, uint32_t count, Vector<uint32_t>& assignedGPUMemoryMBs, Vector<AssignedGPUDevice> *assignedGPUDevices = nullptr)
{
  assignedGPUMemoryMBs.clear();
  if (assignedGPUDevices != nullptr)
  {
    assignedGPUDevices->clear();
  }
  if (count == 0)
  {
    return true;
  }

  for (uint32_t i = 0; i < count; ++i)
  {
    Vector<uint32_t> perInstance = {};
    Vector<AssignedGPUDevice> perInstanceDevices = {};
    if (prodigyReserveMachineGPUsForInstance(machine, config, perInstance, &perInstanceDevices) == false)
    {
      prodigyReleaseWholeGPUSlots(machine, assignedGPUMemoryMBs, assignedGPUDevices);
      assignedGPUMemoryMBs.clear();
      if (assignedGPUDevices != nullptr)
      {
        assignedGPUDevices->clear();
      }
      return false;
    }

    prodigyAppendGPUMemoryMBs(assignedGPUMemoryMBs, perInstance);
    if (assignedGPUDevices != nullptr)
    {
      prodigyAppendAssignedGPUDevices(*assignedGPUDevices, perInstanceDevices);
    }
  }

  return true;
}

static void prodigyReleaseContainerGPUs(ContainerView *container)
{
  if (container == nullptr || container->machine == nullptr)
  {
    return;
  }

  if (container->assignedGPUMemoryMBs.empty())
  {
    return;
  }

  prodigyReleaseWholeGPUSlots(container->machine, container->assignedGPUMemoryMBs, &container->assignedGPUDevices);
  container->assignedGPUMemoryMBs.clear();
  container->assignedGPUDevices.clear();
}

static void prodigyConsumeAssignedGPUsFromMachineAvailability(
    Machine *machine,
    const Vector<uint32_t>& assignedGPUMemoryMBs,
    const Vector<AssignedGPUDevice>& assignedGPUDevices)
{
  if (machine == nullptr || assignedGPUMemoryMBs.empty())
  {
    return;
  }

  auto eraseMemoryOnly = [&](uint32_t memoryMB) -> void {
    if (auto it = std::find(machine->availableGPUMemoryMBs.begin(), machine->availableGPUMemoryMBs.end(), memoryMB); it != machine->availableGPUMemoryMBs.end())
    {
      machine->availableGPUMemoryMBs.erase(it);
    }
  };

  if (assignedGPUDevices.empty())
  {
    for (uint32_t memoryMB : assignedGPUMemoryMBs)
    {
      eraseMemoryOnly(memoryMB);
    }
    return;
  }

  for (const AssignedGPUDevice& assigned : assignedGPUDevices)
  {
    bool removed = false;
    for (auto it = machine->availableGPUHardwareIndexes.begin(); it != machine->availableGPUHardwareIndexes.end(); ++it)
    {
      uint32_t index = *it;
      if (index >= machine->hardware.gpus.size())
      {
        continue;
      }

      const MachineGpuHardwareProfile& gpu = machine->hardware.gpus[index];
      if (gpu.busAddress.equals(assigned.busAddress) == false)
      {
        continue;
      }

      machine->availableGPUHardwareIndexes.erase(it);
      eraseMemoryOnly(gpu.memoryMB);
      removed = true;
      break;
    }

    if (removed == false && assigned.memoryMB > 0)
    {
      eraseMemoryOnly(assigned.memoryMB);
    }
  }
}

static NeuronContainerMetricPolicy deriveNeuronMetricPolicyForDeployment(const DeploymentPlan& plan)
{
  return prodigyNeuronMetricPolicyForDeployment(plan);
}

static const DistributableExternalSubnet *findWhiteholeRoutablePrefixForFamily(
    const BrainConfig& config,
    ExternalAddressFamily family,
    const Machine *machine = nullptr,
    uint128_t *requiredMachineUUID = nullptr)
{
  uint128_t required = 0;
  for (const DistributableExternalSubnet& subnet : config.distributableExternalSubnets)
  {
    if (distributableExternalSubnetMatchesFamily(subnet, family) == false)
    {
      continue;
    }

    if (distributableExternalSubnetAllowsWhiteholes(subnet) == false)
    {
      continue;
    }

    if (subnet.ingressScope == RoutableIngressScope::singleMachine)
    {
      if (subnet.machineUUID == 0)
      {
        continue;
      }
      if (machine != nullptr && subnet.machineUUID != machine->uuid)
      {
        if (required == 0)
        {
          required = subnet.machineUUID;
        }
        continue;
      }
      if (requiredMachineUUID)
      {
        *requiredMachineUUID = subnet.machineUUID;
      }
    }

    return &subnet;
  }

  if (requiredMachineUUID)
  {
    *requiredMachineUUID = required;
  }
  return nullptr;
}

enum class DeploymentTimeoutFlags : uint64_t {

  canariesMinimumLifetime,
  autoscale,
  shardGroupReady,
  statefulTopologyRollbackWindow,
  inPlaceUpdateOutcomeDeadline,
  inPlaceHealthDeadline,
  lateLaunchHealthDeadline,
  servedReplacementBackoff,
  statefulTopologyGreenBootstrapStall
};

enum class LifecycleOp {

  none = 0,
  construct,
  // stateful.allowUpdateInPlace: the member keeps its container (UUID,
  // network identity, cgroup and storage); only its binary and plan change.
  // The work names that one view as both container and oldContainer.
  updateInPlace,
  destruct,
  // Retained-storage recovery only: a new container on the same machine
  // inherits a predecessor's storage and the predecessor is retired.  Never
  // used for a routine version change.
  replaceOnMachine
};

// Only a member constructed from nothing may start with an empty store; a
// replacement, a retained-storage successor and an in-place update must
// recover what the member held.
static inline bool prodigyStatefulConstructionAuthorizesEmptyStore(LifecycleOp lifecycle, DataStrategy data)
{
  return lifecycle == LifecycleOp::construct && data == DataStrategy::genesis;
}

class CompactionTicket {
public:

  ApplicationDeployment *orchestrator = nullptr;
  bytell_hash_map<ApplicationDeployment *, uint32_t> pendingCompactions;
  bool waitingOnCompactions = false; // so deployments compacting for us know whether or not to wake us when final compaction completes
};

class DeploymentWork;

class WorkBase {
public:

  Machine *machine;
  ContainerView *oldContainer = 0; // destruct or update in place
  ContainerView *container = nullptr; // construct or update in place
  DeploymentWork *prev = nullptr;
  DeploymentWork *next = nullptr;

  LifecycleOp lifecycle;

  WorkBase() = default;
  WorkBase(LifecycleOp _lifecycle, Machine *_machine, ContainerView *_container, ContainerView *_oldContainer)
      : lifecycle(_lifecycle),
        machine(_machine),
        container(_container),
        oldContainer(_oldContainer)
  {}
  WorkBase(LifecycleOp _lifecycle, Machine *_machine, ContainerView *_container)
      : WorkBase(_lifecycle, _machine, _container, nullptr)
  {}
};

class StatelessWork : public WorkBase {
public:

  CompactionTicket *ticket = nullptr; // either a ticket for us to wait on compactions or a compaction

  StatelessWork(CompactionTicket *_ticket)
      : ticket(_ticket)
  {}

  StatelessWork(LifecycleOp _lifecycle, Machine *_machine, ContainerView *_container)
      : WorkBase(_lifecycle, _machine, _container)
  {
    // assert(lifecycle != LifecycleOp::construct, "StatelessWork() only LifecycleOp::construct valid for this constructor");
  }

  StatelessWork(LifecycleOp _lifecycle, ContainerView *_oldContainer)
      : WorkBase(_lifecycle, _oldContainer->machine, nullptr, _oldContainer)
  {
    // assert(lifecycle != LifecycleOp::destruct, "StatelessWork() only LifecycleOp::destruct valid for this constructor");
  }

  StatelessWork() = default; // needed so DeploymentWork has a default constructor
};

class StatefulWork : public WorkBase {
public:

  DataStrategy data = DataStrategy::none; // if construct
  // updateInPlace: the planner debited this deployment's resources and
  // counted the member as deployed.  Execution hands that reservation to the
  // adopted member; cancellation before execution returns it.
  bool inPlaceReservationHeld = false;
  uint128_t reservedUpgradeMachine = 0;

  StatefulWork(LifecycleOp _lifecycle, Machine *_machine, ContainerView *_container, DataStrategy _data)
      : WorkBase(_lifecycle, _machine, _container),
        data(_data)
  {
    // static_assert(lifecycle != LifecycleOp::construct, "StatefulWork() only LifecycleOp::construct valid for this constructor");
  }

  StatefulWork(LifecycleOp _lifecycle, ContainerView *_oldContainer)
      : WorkBase(_lifecycle, _oldContainer->machine, nullptr, _oldContainer)
  {
    // static_assert(lifecycle != LifecycleOp::destruct, "StatefulWork() only LifecycleOp::destruct valid for this constructor");
  }

  StatefulWork(LifecycleOp _lifecycle, ContainerView *_container, ContainerView *_oldContainer)
      : WorkBase(_lifecycle, _container->machine, _container, _oldContainer),
        data(DataStrategy::changelog)
  {
    // static_assert(lifecycle != LifecycleOp::updateInPlace, "StatefulWork() only LifecycleOp::updateInPlace valid for this constructor");
  }

  StatefulWork() = default; // needed so DeploymentWork has a default constructor
};

class DeploymentWork : public std::variant<StatelessWork, StatefulWork> {
public:

  WorkBase *getBase(void)
  {
    return std::get_if<StatelessWork>(this) ? static_cast<WorkBase *>(std::get_if<StatelessWork>(this)) : static_cast<WorkBase *>(std::get_if<StatefulWork>(this));
  }
};

class CompoundSuspension {
public:

  CoroutineStack *execution = nullptr;
  std::vector<CoroutineStack *> waiters;

  CompoundSuspension(CoroutineStack *_execution, CoroutineStack *_waiter)
      : execution(_execution),
        waiters {_waiter}
  {}
  CompoundSuspension(CoroutineStack *_execution)
      : execution(_execution)
  {}
  CompoundSuspension() = default;
};

class MachineTicket {
public:

  CoroutineStack *coro = nullptr;
  ApplicationDeployment *deployment = nullptr;
  ApplicationLifetime lifetime = ApplicationLifetime::base;
  uint32_t nMore = 0; // nMore instances
  Vector<uint32_t> shardGroups; // at the beginning this is used the feed shard group into claims... then when consuming this is filled with shard group to schedule on that machine now
  Vector<uint32_t> placementTopologyEpochs;
  Vector<uint32_t> reservedGPUMemoryMBs;
  Vector<AssignedGPUDevice> reservedGPUDevices;

  Machine *machineNow = nullptr; // we set this and wake the coro
  uint32_t nNow = 0; // schedule n stateless onto machineNow
  // Set while the requesting scheduler is suspended waiting for a machine.
  // A provider failure that leaves nothing outstanding wakes it with no
  // machine (Brain::failMachineTicket); otherwise the scheduler sees
  // nMore == 0 before suspending and stops asking.
  bool awaitingMachine = false;
};

static bool prodigyReservePlanningGPUsForInstance(
    Machine *machine,
    MachineResourcesDelta *deltas,
    const ApplicationConfig& config,
    Vector<uint32_t>& assignedGPUMemoryMBs,
    Vector<AssignedGPUDevice>& assignedGPUDevices)
{
  assignedGPUMemoryMBs.clear();
  assignedGPUDevices.clear();

  uint32_t requiredGPUs = applicationRequiredWholeGPUs(config);
  if (requiredGPUs == 0)
  {
    return true;
  }

  if (machine == nullptr)
  {
    return false;
  }

  struct Candidate {
    bool fromDelta = false;
    uint32_t index = 0;
    uint32_t memoryMB = 0;
    AssignedGPUDevice device = {};
  };

  Vector<Candidate> candidates = {};
  uint32_t minimumMemoryMB = applicationRequiredGPUMemoryMB(config);

  if (deltas != nullptr)
  {
    for (uint32_t i = 0; i < deltas->gpuMemoryMBs.size(); ++i)
    {
      uint32_t memoryMB = deltas->gpuMemoryMBs[i];
      if (memoryMB >= minimumMemoryMB)
      {
        AssignedGPUDevice device = {};
        if (i < deltas->gpuDevices.size())
        {
          device = deltas->gpuDevices[i];
        }
        candidates.push_back(Candidate {true, i, memoryMB, device});
      }
    }
  }

  for (uint32_t i = 0; i < machine->availableGPUMemoryMBs.size(); ++i)
  {
    uint32_t memoryMB = machine->availableGPUMemoryMBs[i];
    if (memoryMB >= minimumMemoryMB)
    {
      AssignedGPUDevice device = {};
      if (i < machine->availableGPUHardwareIndexes.size())
      {
        uint32_t hardwareIndex = machine->availableGPUHardwareIndexes[i];
        if (hardwareIndex < machine->hardware.gpus.size())
        {
          device = prodigyAssignedGPUDeviceFromHardware(machine->hardware.gpus[hardwareIndex]);
        }
      }

      candidates.push_back(Candidate {false, i, memoryMB, device});
    }
  }

  std::sort(candidates.begin(), candidates.end(), [](const Candidate& lhs, const Candidate& rhs) -> bool {
    if (lhs.memoryMB != rhs.memoryMB)
    {
      return lhs.memoryMB < rhs.memoryMB;
    }

    if (lhs.fromDelta != rhs.fromDelta)
    {
      return lhs.fromDelta;
    }

    return lhs.index < rhs.index;
  });

  if (candidates.size() < requiredGPUs)
  {
    return false;
  }

  Vector<uint32_t> deltaIndexes = {};
  Vector<uint32_t> machineIndexes = {};

  for (uint32_t i = 0; i < requiredGPUs; ++i)
  {
    const Candidate& candidate = candidates[i];
    assignedGPUMemoryMBs.push_back(candidate.memoryMB);
    assignedGPUDevices.push_back(candidate.device);
    if (candidate.fromDelta)
    {
      deltaIndexes.push_back(candidate.index);
    }
    else
    {
      machineIndexes.push_back(candidate.index);
    }
  }

  std::sort(deltaIndexes.begin(), deltaIndexes.end(), std::greater<uint32_t> {});
  std::sort(machineIndexes.begin(), machineIndexes.end(), std::greater<uint32_t> {});

  if (deltas != nullptr)
  {
    for (uint32_t index : deltaIndexes)
    {
      deltas->gpuMemoryMBs.erase(deltas->gpuMemoryMBs.begin() + index);
      if (index < deltas->gpuDevices.size())
      {
        deltas->gpuDevices.erase(deltas->gpuDevices.begin() + index);
      }
    }
  }

  for (uint32_t index : machineIndexes)
  {
    machine->availableGPUMemoryMBs.erase(machine->availableGPUMemoryMBs.begin() + index);
    if (index < machine->availableGPUHardwareIndexes.size())
    {
      machine->availableGPUHardwareIndexes.erase(machine->availableGPUHardwareIndexes.begin() + index);
    }
  }

  return true;
}

static bool prodigyConsumeReservedMachineGPUsForInstance(Vector<uint32_t>& reservedGPUMemoryMBs, Vector<AssignedGPUDevice>& reservedGPUDevices, const ApplicationConfig& config, Vector<uint32_t>& assignedGPUMemoryMBs, Vector<AssignedGPUDevice>& assignedGPUDevices)
{
  assignedGPUMemoryMBs.clear();
  assignedGPUDevices.clear();

  uint32_t requiredGPUs = applicationRequiredWholeGPUs(config);
  if (requiredGPUs == 0)
  {
    return true;
  }

  if (reservedGPUMemoryMBs.size() < requiredGPUs || reservedGPUDevices.size() < requiredGPUs)
  {
    return false;
  }

  for (uint32_t i = 0; i < requiredGPUs; ++i)
  {
    assignedGPUMemoryMBs.push_back(reservedGPUMemoryMBs[0]);
    assignedGPUDevices.push_back(reservedGPUDevices[0]);
    reservedGPUMemoryMBs.erase(reservedGPUMemoryMBs.begin());
    reservedGPUDevices.erase(reservedGPUDevices.begin());
  }

  return true;
}

static bool prodigyTakeAssignedGPUsForScheduling(
    Machine *machine,
    MachineTicket *ticket,
    MachineResourcesDelta *deltas,
    const ApplicationConfig& config,
    Vector<uint32_t>& assignedGPUMemoryMBs,
    Vector<AssignedGPUDevice>& assignedGPUDevices)
{
  if (ticket != nullptr)
  {
    return prodigyConsumeReservedMachineGPUsForInstance(ticket->reservedGPUMemoryMBs, ticket->reservedGPUDevices, config, assignedGPUMemoryMBs, assignedGPUDevices);
  }

  return prodigyReservePlanningGPUsForInstance(machine, deltas, config, assignedGPUMemoryMBs, assignedGPUDevices);
}

class ApplicationDeployment : public TimeoutDispatcher {
public:

  // Whether retiring this container drains its TCP flows first. The answer
  // depends only on the container's shape, never on which application it is:
  // a stateless container with a TCP wormhole that a successor deployment is
  // replacing.
  // Every planned stop of a stateless member with wormholes drains, whatever
  // their transport and whatever planned it: a rolling update, autoscale
  // scale-in, compaction relocation, a planned machine drain or a canary
  // rollback. TCP connections finish on the source, and UDP flows pass to
  // the successor without losing a datagram. Loss- and failure-driven kills
  // never reach this path and stay immediate.
  static bool statelessPlannedStopDrains(const ApplicationDeployment& owner, const ContainerView& container)
  {
    // Removing the whole deployment leaves no member to drain behind.
    if (owner.state == DeploymentState::decommissioning && owner.next == nullptr) return false;
    // A replica withdrawn from the new-flow rings was already closed on every
    // other router as at destroy, and no publication can reopen it to drain.
    if (container.switchboardAdmissionWithheld) return false;
    return owner.plan.config.type == ApplicationType::stateless &&
           std::any_of(container.wormholes.begin(), container.wormholes.end(),
               [](const Wormhole& w) { return w.layer4 == IPPROTO_TCP || w.layer4 == IPPROTO_UDP; });
  }

  // The deployment whose members succeed a stopped member: the next version
  // during a rolling update, otherwise the member's own deployment.
  static uint64_t plannedStopSuccessorDeploymentID(const ApplicationDeployment& owner)
  {
    if (owner.next != nullptr && owner.state == DeploymentState::decommissioning)
      return owner.next->plan.config.deploymentID();
    return owner.plan.config.deploymentID();
  }

  // Chooses how a planned stop of container ends, logs the choice and counts
  // it. Drain only behind a successor that already serves every endpoint: a
  // healthy, routes-applied, non-draining member of the same endpoints. A
  // planned stop never drains the last such member. Without one (an
  // application may never report runtime readiness, or a new version may
  // drop a port) waiting could hold the operation indefinitely, so it is
  // stopped at once and the reason is reported to Mothership.
  static bool choosePlannedStopDrain(ApplicationDeployment *owner, ContainerView *container)
  {
    if (!statelessPlannedStopDrains(*owner, *container)) return false;
    container->replacementTCPDrain = plannedStopSuccessorDeploymentID(*owner);
    if (thisBrain->replacementTCPHasSuccessor(container))
    {
      thisBrain->plannedStopDrains += 1;
      std::fprintf(stderr, "brain planned stop drains deploymentID=%llu containerUUID=%llu successorDeploymentID=%llu\n",
                   (unsigned long long)owner->plan.config.deploymentID(), (unsigned long long)container->uuid,
                   (unsigned long long)container->replacementTCPDrain);
      return true;
    }
    container->replacementTCPDrain = 0;
    thisBrain->plannedStopsWithoutDrain += 1;
    String message = {};
    message.snprintf<"planned stop of container {itoa} without a drain: no healthy member serves every one of its endpoints"_ctv>(
        uint64_t(container->generateContainerID()));
    std::fprintf(stderr, "brain planned stop without drain deploymentID=%llu containerUUID=%llu: %.*s\n",
                 (unsigned long long)owner->plan.config.deploymentID(), (unsigned long long)container->uuid,
                 int(message.size()), reinterpret_cast<const char *>(message.data()));
    thisBrain->pushSpinApplicationProgressToMothership(owner, message);
    return false;
  }

private:

  friend struct ProdigyDeploymentTargetTestAccess;

  // Scheduling work can outlive the caller that planned it while a coroutine
  // is suspended. Track outstanding entries so a cancellation/measure cleanup
  // cannot return the same record twice and later alias independent queued
  // construct/destruct operations.
  static inline Pool<DeploymentWork, true, true> workPool {1};

  static void relinquishDeploymentWork(DeploymentWork *work)
  {
    if (work == nullptr)
    {
      return;
    }
    if (workPool.contains(work) == false)
    {
      basics_log("deployment ignored duplicate work release work=%p\n", static_cast<void *>(work));
      return;
    }
    workPool.relinquish(work);
  }

  TimeoutPacket canaryTimer;
  TimeoutPacket shardTimer;
  TimeoutPacket autoscaleTimer;
  TimeoutPacket statefulWorkerTopologyRollbackTimer;
  TimeoutPacket statefulWorkerTopologyGreenBootstrapTimer;
  bool durableContainerLaunchPersistenceContinuationQueued = false;

  // A scheduled container already owns its placement reservation.  When the
  // shared persistence writer is temporarily at capacity, or the target
  // machine loses its attested identity before dispatch, retain only the
  // existing launch request and retry it from the corresponding Brain owner.
  // The request is discarded as soon as its scheduled owner is no longer
  // current; it never becomes a second deployment state machine.
  struct DeferredDurableContainerSpin {
    Machine *machine = nullptr;
    uint128_t containerUUID = 0;
    uint128_t replaceContainerUUID = 0;
    String bootstrap = {};
    ContainerPlan launchPlan = {};
    bool waitingForServingAuthority = false;
    bool waitingForMachineIdentity = false;
    bool persistenceInFlight = false;
    bool repersistAfterIdentityRebind = false;
    uint64_t initialOperationID = 0;
    uint64_t deploymentID = 0;
    uint64_t authorityEpoch = 0;
  };
  Vector<DeferredDurableContainerSpin> deferredDurableContainerSpins;
  // A failed stateful owner can be replaced on its same machine without
  // changing its externally authenticated source tuple.  The pending entry
  // keeps the predecessor alive through its close notification; the retained
  // entry tells the scheduler that the successor owns an already-resolved
  // binding and must never reallocate that binding.
  bytell_hash_map<ContainerView *, ContainerView *> pendingStatefulWhiteholeTransfers;
  bytell_hash_set<ContainerView *> retainedStatefulWhiteholeTransfers;
  bytell_hash_set<ContainerView *> rejectedStatefulWhiteholeTransfers;
  // Planned recovery successors are constructed after the scheduler has
  // charged their complete placement.  Keep that ownership explicit until
  // launch admission succeeds so a pre-launch rejection cannot either leak a
  // real reservation or credit resources which were never debited.
  bytell_hash_set<ContainerView *> reservedUnlaunchedStatefulWhiteholeTransfers;
  // Resolved from the durable master-authority placement registry at plan admission.
  // It is intentionally not part of DeploymentPlan wire/persistent bytes.
  Vector<uint128_t> committedEligibleMachineUUIDs;
  // Last Internet-threshold verdict reported per machine, so each exclusion
  // reaches the operator once instead of on every placement pass.
  bytell_hash_map<uint128_t, uint8_t> reportedInternetBenchmarkExclusions;

  // A plan with Internet thresholds excludes machines whose benchmark is
  // unknown or short. Say so, rather than leaving the deployment silently
  // unplaced while it waits for capacity.
  void noteInternetBenchmarkExclusion(const Machine *machine, const ApplicationConfig& config)
  {
    if (machine == nullptr)
    {
      return;
    }

    const ProdigyInternetBenchmarkVerdict verdict = prodigyEvaluateMachineInternetBenchmarkCriteria(machine, config);
    if (verdict == ProdigyInternetBenchmarkVerdict::notRequired || verdict == ProdigyInternetBenchmarkVerdict::satisfied)
    {
      return;
    }

    auto reported = reportedInternetBenchmarkExclusions.find(machine->uuid);
    if (reported != reportedInternetBenchmarkExclusions.end() && reported->second == uint8_t(verdict))
    {
      return;
    }
    reportedInternetBenchmarkExclusions[machine->uuid] = uint8_t(verdict);

    String message = {};
    prodigyDescribeInternetBenchmarkExclusion(machine, config, verdict, message);
    basics_log("deployment internet threshold exclusion deploymentID=%llu %s\n",
               (unsigned long long)plan.config.deploymentID(),
               message.c_str());
    if (thisBrain != nullptr)
    {
      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }
  }

  static void releaseDurableContainerSpinReplacementWaiter(
      BrainBase *brain,
      uint64_t deploymentID,
      uint128_t replaceContainerUUID)
  {
    if (brain == nullptr || replaceContainerUUID == 0)
    {
      return;
    }
    auto replacingIt = brain->containers.find(replaceContainerUUID);
    if (replacingIt != brain->containers.end() && replacingIt->second != nullptr &&
        replacingIt->second->destructionWaiterDeploymentID == deploymentID)
    {
      replacingIt->second->destructionWaiterDeploymentID = 0;
    }
  }

  ContainerView *currentDurableContainerSpin(
      BrainBase *brain,
      const DeferredDurableContainerSpin& deferred)
  {
    if (brain == nullptr || brain->canControlNeurons() == false ||
        brain->containerLaunchAuthorityEpoch() != deferred.authorityEpoch ||
        deferred.machine == nullptr || brain->machines.contains(deferred.machine) == false)
    {
      return nullptr;
    }
    auto deploymentIt = brain->deployments.find(deferred.deploymentID);
    if (deploymentIt == brain->deployments.end() || deploymentIt->second != this ||
        state == DeploymentState::failed || operatorCancellationOwnsTransition)
    {
      return nullptr;
    }
    auto containerIt = brain->containers.find(deferred.containerUUID);
    if (containerIt == brain->containers.end() || containerIt->second == nullptr ||
        containerIt->second->machine != deferred.machine ||
        containerIt->second->deploymentID != deferred.deploymentID ||
        containerIt->second->state != ContainerState::scheduled)
    {
      return nullptr;
    }
    return containerIt->second;
  }

  bool durableContainerSpinMachineIdentityCurrent(
      BrainBase *brain,
      const DeferredDurableContainerSpin& deferred) const
  {
    Machine *machine = deferred.machine;
    if (brain == nullptr || machine == nullptr ||
        brain->neuronControlStreamActive(machine) == false ||
        machine->state != MachineState::healthy ||
        machine->runtimeReady == false ||
        !machine->storageReservationsFit() ||
        machine->storageCapacity.artifactMB < deferred.launchPlan.config.filesystemMB ||
        machine->storageCapacity.dataMB < prodigyContainerStorageBackingMB(deferred.launchPlan.config.storageMB) ||
        machine->reportedDatacenterFragment != brain->brainConfig.datacenterFragment ||
        machine->reportedFragment != machine->fragment)
    {
      return false;
    }

    local_container_subnet6 reportedSubnet = {};
    reportedSubnet.dpfx = machine->reportedDatacenterFragment;
    reportedSubnet.mpfx[0] = uint8_t(machine->reportedFragment >> 16);
    reportedSubnet.mpfx[1] = uint8_t(machine->reportedFragment >> 8);
    reportedSubnet.mpfx[2] = uint8_t(machine->reportedFragment);
    return prodigyValidateContainerPlanMeshIdentity(
        deferred.launchPlan, reportedSubnet);
  }

  void failDurableContainerSpinPersistence(
      BrainBase *brain,
      const DeferredDurableContainerSpin& deferred,
      ContainerView *container,
      String reason = String("container launch record was not durably persisted"_ctv))
  {
    releaseDurableContainerSpinReplacementWaiter(brain, deferred.deploymentID, deferred.replaceContainerUUID);
    if (brain == nullptr || container == nullptr || state == DeploymentState::failed)
    {
      return;
    }
    std::fprintf(stderr, "Prodigy durable container launch failed for deployment %llu: %s\n",
                 static_cast<unsigned long long>(deferred.deploymentID), reason.c_str());
    state = DeploymentState::failed;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    waitingOnContainers.erase(container);
    // No spin frame was sent, so release this local reservation through the
    // ordinary owner instead of leaving the scheduler suspended on a process
    // that cannot exist.
    releaseContainerPlacementCounts(container);
    destructContainer(container, false);
    containerDestroyed(container);
    brain->deploymentFailed(
        this,
        plan.config.applicationID,
        deferred.deploymentID,
        reason,
        generateReport());
    if (waitingOnContainers.empty() && schedulingStack.execution)
    {
      consumeSchedulingExecution();
    }
  }

  void armDurableContainerLaunchPersistenceContinuation(void)
  {
    auto retryable = std::find_if(
        deferredDurableContainerSpins.begin(), deferredDurableContainerSpins.end(),
        [](const auto& pending) {
          return !pending.waitingForServingAuthority &&
                 !pending.waitingForMachineIdentity &&
                 !pending.persistenceInFlight;
        });
    if (durableContainerLaunchPersistenceContinuationQueued ||
        retryable == deferredDurableContainerSpins.end())
    {
      return;
    }
    BrainBase *brain = thisBrain;
    if (brain == nullptr)
    {
      return;
    }
    const uint64_t deploymentID = plan.config.deploymentID();
    const std::weak_ptr<uint8_t> lifetime = brain->persistenceLifetime;
    durableContainerLaunchPersistenceContinuationQueued = true;
    if (brain->deferPersistenceBackpressureContinuation(
            [brain, lifetime, deploymentID] {
              if (lifetime.expired())
              {
                return;
              }
              auto deploymentIt = brain->deployments.find(deploymentID);
              if (deploymentIt != brain->deployments.end() && deploymentIt->second != nullptr)
              {
                deploymentIt->second->retryDeferredDurableContainerSpins();
              }
    }) == false)
    {
      durableContainerLaunchPersistenceContinuationQueued = false;
      DeferredDurableContainerSpin rejected = std::move(*retryable);
      deferredDurableContainerSpins.erase(retryable);
      failDurableContainerSpinPersistence(brain, rejected, currentDurableContainerSpin(brain, rejected));
    }
  }

  void deferDurableContainerSpinForPersistence(DeferredDurableContainerSpin&& deferred)
  {
    for (const DeferredDurableContainerSpin& pending : deferredDurableContainerSpins)
    {
      if (pending.containerUUID == deferred.containerUUID)
      {
        return;
      }
    }
    deferredDurableContainerSpins.push_back(std::move(deferred));
    armDurableContainerLaunchPersistenceContinuation();
  }

  void retryDeferredDurableContainerSpins(void)
  {
    durableContainerLaunchPersistenceContinuationQueued = false;
    // A retry may still await a peer receipt. Process one bounded batch so a
    // requeued request cannot be consumed again by this same invocation.
    Vector<DeferredDurableContainerSpin> pending = std::move(deferredDurableContainerSpins);
    deferredDurableContainerSpins.clear();
    for (DeferredDurableContainerSpin& deferred : pending)
    {
      BrainBase *brain = thisBrain;
      ContainerView *container = currentDurableContainerSpin(brain, deferred);
      if (container == nullptr)
      {
        releaseDurableContainerSpinReplacementWaiter(brain, deferred.deploymentID, deferred.replaceContainerUUID);
        continue;
      }

      if (deferred.waitingForMachineIdentity &&
          durableContainerSpinMachineIdentityCurrent(brain, deferred) == false)
      {
        deferredDurableContainerSpins.push_back(std::move(deferred));
        continue;
      }
      if (deferred.persistenceInFlight)
      {
        deferredDurableContainerSpins.push_back(std::move(deferred));
        continue;
      }
      if (deferred.waitingForMachineIdentity &&
          hydrateDurableContainerSpinWhiteholes(deferred, container) == false)
      {
        // The returned host is attested but cannot yet supply every owned
        // source tuple. Keep this exact launch queued for its next accepted
        // inventory rather than dispatching an unbound stateful successor.
        deferredDurableContainerSpins.push_back(std::move(deferred));
        continue;
      }
      deferred.waitingForMachineIdentity = false;

      const BrainBase::UpdateSelfPersistenceAdmission admission = brain->updateSelfPersistenceAdmission();
      if (admission == BrainBase::UpdateSelfPersistenceAdmission::backpressured)
      {
        deferred.waitingForServingAuthority = false;
        deferredDurableContainerSpins.push_back(std::move(deferred));
        continue;
      }

      DeferredDurableContainerSpin retry = std::move(deferred);
      if (admission == BrainBase::UpdateSelfPersistenceAdmission::rejected)
      {
        failDurableContainerSpinPersistence(brain, retry, container);
        continue;
      }
      queueDurableContainerSpin(
          retry.machine,
          retry.containerUUID,
          retry.replaceContainerUUID,
          std::move(retry.bootstrap),
          std::move(retry.launchPlan), retry.initialOperationID);
    }
    armDurableContainerLaunchPersistenceContinuation();
  }

  // A stateful successor scheduled while its returning host was below healthy
  // can lack an owned Whitehole binding: the host's public source is unknown
  // until it re-registers. Its deferred bootstrap was serialized at scheduling,
  // so hydrate the canonical view and rebuild both launch representations
  // before the launch is persisted and dispatched. Partial hydration rolls
  // back every new lease and leaves both representations untouched.
  bool hydrateDurableContainerSpinWhiteholes(
      DeferredDurableContainerSpin& deferred,
      ContainerView *container)
  {
    if (container == nullptr || container->isStateful == false || container->whiteholes.empty())
    {
      return true;
    }

    NeuronContainerBootstrap bootstrap = {};
    if (BitseryEngine::deserializeSafe(deferred.bootstrap, bootstrap) == false ||
        bootstrap.plan.uuid != container->uuid)
    {
      return false;
    }
    const Vector<Whitehole> original = container->whiteholes;
    if (hydrateOwnedRecoveryWhiteholeBindings(deferred.machine, container) == false)
    {
      return false;
    }

    bootstrap.plan.whiteholes = container->whiteholes;
    String updatedBootstrap = {};
    if (BitseryEngine::serialize(updatedBootstrap, bootstrap) == false)
    {
      const RoutableResourceLeaseOwner owner = routableResourceLeaseOwner();
      for (uint32_t index = 0; index < container->whiteholes.size(); ++index)
      {
        if (whiteholeBindingResolved(original[index]) == false)
        {
          releaseWhiteholeAddressPortLease(container->whiteholes[index], owner);
        }
      }
      container->whiteholes = original;
      return false;
    }
    deferred.launchPlan.whiteholes = container->whiteholes;
    deferred.bootstrap = std::move(updatedBootstrap);
    return true;
  }

  bool rebindDurableContainerSpinMeshIdentity(
      DeferredDurableContainerSpin& deferred,
      uint128_t containerUUID,
      uint8_t datacenterFragment,
      uint32_t machineFragment,
      uint8_t containerFragment)
  {
    const uint128_t meshAddress = MeshNode::addressForFragment(
        container_network_subnet6, datacenterFragment, machineFragment, containerFragment);
    ContainerPlan updatedPlan = deferred.launchPlan;
    updatedPlan.addresses.erase(
        std::remove_if(updatedPlan.addresses.begin(), updatedPlan.addresses.end(),
                       [](const IPPrefix& address) {
                         return address.network.is6 && address.cidr == 128 &&
                                std::memcmp(address.network.v6,
                                            container_network_subnet6.value,
                                            sizeof(container_network_subnet6.value)) == 0;
                       }),
        updatedPlan.addresses.end());
    updatedPlan.addresses.emplace_back(meshAddress, uint8_t(128));

    NeuronContainerBootstrap bootstrap = {};
    if (BitseryEngine::deserializeSafe(deferred.bootstrap, bootstrap) == false ||
        bootstrap.plan.uuid != containerUUID)
    {
      return false;
    }
    bootstrap.plan = updatedPlan;
    String updatedBootstrap = {};
    if (BitseryEngine::serialize(updatedBootstrap, bootstrap) == false)
    {
      return false;
    }

    // Do not expose either representation until both replacements are valid.
    deferred.launchPlan = std::move(updatedPlan);
    deferred.bootstrap = std::move(updatedBootstrap);
    deferred.repersistAfterIdentityRebind |= deferred.persistenceInFlight;
    return true;
  }

public:
  bool ownsDeferredDurableContainerSpin(const Machine *machine, uint128_t containerUUID) const
  {
    return std::any_of(
        deferredDurableContainerSpins.begin(), deferredDurableContainerSpins.end(),
        [machine, containerUUID](const DeferredDurableContainerSpin& deferred) {
          return deferred.machine == machine && deferred.containerUUID == containerUUID;
        });
  }

  // A deferred launch retains both its decoded plan and its exact wire
  // bootstrap. An ordinary restored launch has no deferred wire record and
  // will regenerate its bootstrap from the re-attested container view.
  bool rebindDeferredDurableContainerSpinMeshIdentity(
      Machine *machine,
      uint128_t containerUUID,
      uint8_t datacenterFragment,
      uint32_t machineFragment,
      uint8_t containerFragment)
  {
    if (machine == nullptr || containerUUID == 0 || datacenterFragment == 0 ||
        machineFragment == 0 || containerFragment == 0)
    {
      return false;
    }

    for (DeferredDurableContainerSpin& deferred : deferredDurableContainerSpins)
    {
      if (deferred.machine == machine && deferred.containerUUID == containerUUID)
      {
        if (currentDurableContainerSpin(thisBrain, deferred) == nullptr)
        {
          return false;
        }
        return rebindDurableContainerSpinMeshIdentity(
            deferred, containerUUID, datacenterFragment, machineFragment, containerFragment);
      }
    }
    return true;
  }

  void resumeDurableContainerSpinsAfterMachineIdentity(Machine *machine)
  {
    if (machine == nullptr)
    {
      return;
    }
    const bool hasWaitingLaunch = std::any_of(
        deferredDurableContainerSpins.begin(), deferredDurableContainerSpins.end(),
        [machine](const DeferredDurableContainerSpin& deferred) {
          return deferred.waitingForMachineIdentity && deferred.machine == machine;
        });
    if (hasWaitingLaunch)
    {
      retryDeferredDurableContainerSpins();
    }
  }

private:
  uint64_t configuredAutoscalePeriodSeconds(void) const
  {
    const uint32_t configuredSeconds = thisBrain->brainConfig.autoscaleIntervalSeconds;
    if (configuredSeconds == 0 || configuredSeconds > 86'400)
    {
      return 180;
    }

    return configuredSeconds;
  }

  void setCanaryTimeout(void)
  {
    bool resetting = canaryTimer.isLive(); // a machine with canaries on it could've failed causing us to reschedule some or all of them

    // canary runtime is in minutes now
    canaryTimer.setTimeoutSeconds(plan.canariesMustLiveForMinutes * 60);

    if (resetting)
    {
      Ring::queueUpdateTimeout(&canaryTimer);
    }
    else
    {
      canaryTimer.dispatcher = this;
      canaryTimer.flags = uint64_t(DeploymentTimeoutFlags::canariesMinimumLifetime);
      Ring::queueTimeout(&canaryTimer);
    }
  }

  bool canaryCohortIsHealthy(void) const
  {
    return nTargetCanary != 0 && nHealthyCanary >= nTargetCanary;
  }

  void armCanaryTimeoutWhenCohortIsHealthy(void)
  {
    if (state != DeploymentState::canaries || canaryStack == nullptr ||
        canaryCohortIsHealthy() == false)
    {
      return;
    }
    setCanaryTimeout();
  }

  void canaryTimerExpired(void)
  {
    // The minimum lifetime begins only once the entire requested canary
    // cohort is healthy. A stale timeout must never promote a partial cohort.
    if (canaryStack && canaryCohortIsHealthy())
    {
      canaryStack->co_consume();
    }
  }

  // before calling this we check that if we move all stateless off machineA, that we could even fit any instanes of the desired
  CoroutineGenerator<Machine *> compactAtoBs(uint32_t nToFit, Machine *machineA, const bytell_hash_set<uint64_t>& excludeDeploymentIDs, Vector<Machine *>& machinesB, bytell_hash_map<Machine *, MachineResourcesDelta>& deltasByMachine, bool planCompactionWork)
  {
    struct PlannedMove {

      Machine *machineB;
      uint64_t deploymentID;
      uint32_t count;
      uint32_t nBase;
      uint32_t nSurge;
      Vector<ContainerView *> bases;
      Vector<ContainerView *> surges;

      PlannedMove(Machine *_machineB, uint64_t _deploymentID, uint32_t _count, uint32_t _nBase, uint32_t _nSurge)
          : machineB(_machineB),
            deploymentID(_deploymentID),
            count(_count),
            nBase(_nBase),
            nSurge(_nSurge)
      {}
    };

    // we can't schedule and account for moves until we're sure we can move enough to free up the requisite amount of space
    Vector<PlannedMove> plannedMoves;
    bytell_hash_map<Machine *, MachineResourcesDelta> planningDeltasByMachine = deltasByMachine;

    MachineResourcesDelta& donorInitialDeltas = deltasByMachine[machineA];
    uint64_t accumulated_nLogicalCores = 0;
    uint64_t accumulated_sharedCPUMillis = 0;
    prodigyComputeEffectiveMachineCPUAvailability(machineA, &donorInitialDeltas, accumulated_nLogicalCores, accumulated_sharedCPUMillis);
    uint64_t accumulated_memoryMB = prodigyEffectiveMachineScalarAvailability(machineA->memoryMB_available, &donorInitialDeltas, &MachineResourcesDelta::nMemoryMB);
    uint64_t accumulated_storageMB = prodigyEffectiveMachineScalarAvailability(machineA->storageMB_available, &donorInitialDeltas, &MachineResourcesDelta::nStorageMB);
    Vector<uint32_t> accumulatedGPUMemoryMBs = machineA->availableGPUMemoryMBs;
    prodigyAppendGPUMemoryMBs(accumulatedGPUMemoryMBs, donorInitialDeltas.gpuMemoryMBs);
    bool plannedMovesIncludeSharedCPU = false;

    // accumulate how many resources we could accumulate if we moved everything
    for (const auto& [deploymentID, containers] : machineA->containersByDeploymentID)
    {
      if (excludeDeploymentIDs.contains(deploymentID))
      {
        continue;
      }

      auto deploymentIterator = thisBrain->deployments.find(deploymentID);
      if (deploymentIterator == thisBrain->deployments.end() || deploymentIterator->second == nullptr)
      {
        continue;
      }
      ApplicationDeployment *thisDeployment = deploymentIterator->second;
      if (thisDeployment->statelessCompactionDonorIsQuiescent() == false)
      {
        continue;
      }

      DeploymentPlan& thisPlan = thisDeployment->plan;

      if (thisPlan.isStateful || thisPlan.stateless.moveableDuringCompaction == false)
      {
        continue;
      }

      uint32_t budget = 0;
      uint32_t nBase = 0;
      uint32_t nSurge = 0;

      for (ContainerView *container : containers)
      {
        if (statelessCompactionContainerIsEligible(container) == false)
        {
          continue;
        }

        budget += 1;

        // only base and surge possible because canary stage deployments are filtered out
        switch (container->lifetime)
        {
          case ApplicationLifetime::base:
            {
              nBase += 1;
              break;
            }
          case ApplicationLifetime::surge:
            {
              nSurge += 1;
              break;
            }
          case ApplicationLifetime::canary:
          default:
            break;
        }
      }

      // A donor's moves may span several recipients; each container may be
      // planned onto at most one of them.
      bytell_hash_set<ContainerView *> plannedDonorContainers;

      for (Machine *machineB : machinesB)
      {
        if (machineB == machineA)
        {
          continue;
        }

        uint32_t thisBudget = clampBudgetByRackAndMachine(thisDeployment, machineB, budget);

        if (uint32_t moveN = nFitOnMachine(thisDeployment, machineB, thisBudget, planningDeltasByMachine[machineB]); moveN > 0) // we could move this many
        {
          uint32_t nSurgeToMove = 0;
          uint32_t nBaseToMove = 0;

          if (nSurge >= moveN)
          {
            nSurgeToMove = moveN;
            nSurge -= moveN;
          }
          else
          {
            // move as many surge as we can
            nSurgeToMove = nSurge;
            nSurge = 0;

            if (machineB->lifetime != MachineLifetime::spot)
            {
              uint32_t nRemaining = moveN - nSurgeToMove;

              if (nBase >= nRemaining)
              {
                nBaseToMove = nRemaining;
                nBase -= nRemaining;
              }
              else
              {
                // move as many base as we can
                nBaseToMove = nBase;
                nBase = 0;
              }
            }
          }

          moveN = nBaseToMove + nSurgeToMove;

          if (moveN > 0)
          {
            budget -= moveN;

            PlannedMove& plan = plannedMoves.emplace_back(machineB, deploymentID, moveN, nBaseToMove, nSurgeToMove);
            prodigyApplyPlannedMachineScalarDelta(planningDeltasByMachine[machineB], thisPlan.config, int64_t(moveN));

            uint32_t nMoreBase = nBaseToMove;
            uint32_t nMoreSurge = nSurgeToMove;

            for (ContainerView *container : containers)
            {
              if (statelessCompactionContainerIsEligible(container) == false ||
                  plannedDonorContainers.contains(container))
              {
                continue;
              }

              // only base and surge possible because canary stage deployments are filtered out
              switch (container->lifetime)
              {
                case ApplicationLifetime::base:
                  {
                    if (nMoreBase > 0)
                    {
                      nMoreBase -= 1;
                      plan.bases.push_back(container);
                      plannedDonorContainers.insert(container);
                    }

                    break;
                  }
                case ApplicationLifetime::surge:
                  {
                    if (nMoreSurge > 0)
                    {
                      nMoreSurge -= 1;
                      plan.surges.push_back(container);
                      plannedDonorContainers.insert(container);
                    }

                    break;
                  }
                case ApplicationLifetime::canary:
                default:
                  break;
              }
            }

            if (applicationUsesSharedCPUs(thisPlan.config))
            {
              accumulated_sharedCPUMillis += (moveN * applicationRequestedCPUMillis(thisPlan.config));
              plannedMovesIncludeSharedCPU = true;
            }
            else
            {
              accumulated_nLogicalCores += (moveN * thisPlan.config.nLogicalCores);
            }
            accumulated_memoryMB += (moveN * thisPlan.config.totalMemoryMB());
            accumulated_storageMB += (moveN * thisPlan.config.totalStorageMB());
            for (ContainerView *container : plan.bases)
            {
              prodigyAppendGPUMemoryMBs(accumulatedGPUMemoryMBs, container->assignedGPUMemoryMBs);
            }
            for (ContainerView *container : plan.surges)
            {
              prodigyAppendGPUMemoryMBs(accumulatedGPUMemoryMBs, container->assignedGPUMemoryMBs);
            }

            if (budget == 0)
            {
              break; // we've now found places to move all of the instances of the container
            }
          }
        }
      }
    }

    if (plannedMoves.size() > 0) // we can move some containers, and we've accumulated all the resources we could free
    {
      // worst by assumed least effective moves first
      sorter(plannedMoves, [&](const PlannedMove& plannedMove) -> int64_t {
        ApplicationDeployment *thisDeployment = thisBrain->deployments.at(plannedMove.deploymentID);

        if (plan.config.storageMB > 0)
        {
          // sort by least storage
          return -thisDeployment->plan.config.totalStorageMB();
        }
        else if (isMemoryDominant(plan.config))
        {
          // sort by least memory
          return -thisDeployment->plan.config.totalMemoryMB();
        }
        else
        {
          // sort by logical cores
          if (applicationUsesSharedCPUs(thisDeployment->plan.config))
          {
            return -int64_t(applicationRequestedCPUMillis(thisDeployment->plan.config));
          }

          return -thisDeployment->plan.config.nLogicalCores;
        }
      });

      std::sort(accumulatedGPUMemoryMBs.begin(), accumulatedGPUMemoryMBs.end());
      uint32_t nFit = nFitOntoResources(this, accumulated_nLogicalCores, accumulated_sharedCPUMillis, accumulated_memoryMB, accumulated_storageMB, accumulatedGPUMemoryMBs, nToFit);

      // clamp nFit by how many we actually need room for....
      if (nToFit < nFit)
      {
        nFit = nToFit;
      }

      if (nFit > 0) // we can fit some
      {
        basics_log("compactAtoBs deploymentID=%llu donorPrivate4=%u nFit=%u plannedMoves=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(machineA->private4),
                   unsigned(nFit),
                   (unsigned long long)plannedMoves.size());

        if (applicationRequiredWholeGPUs(plan.config) == 0 && applicationUsesSharedCPUs(plan.config) == false && plannedMovesIncludeSharedCPU == false)
        {
          uint64_t nLogicalCoresSlack = accumulated_nLogicalCores - (uint64_t(nFit) * uint64_t(plan.config.nLogicalCores));
          uint64_t nMemoryMBSlack = accumulated_memoryMB - (uint64_t(nFit) * uint64_t(plan.config.totalMemoryMB()));
          uint64_t nStorageMBSlack = accumulated_storageMB - (uint64_t(nFit) * uint64_t(plan.config.totalStorageMB()));

          // now filter the accumulations by the resources we actually need... preferring to move as few instances as possible
          for (auto it = plannedMoves.begin(); it != plannedMoves.end();)
          {
            PlannedMove& plannedMove = *it;

            ApplicationDeployment *thisDeployment = thisBrain->deployments.at(plannedMove.deploymentID);

            uint64_t nByCores = nLogicalCoresSlack / thisDeployment->plan.config.nLogicalCores;

            if (nByCores > 0)
            {
              uint64_t nByMemory = nMemoryMBSlack / thisDeployment->plan.config.totalMemoryMB();

              if (nByMemory > 0)
              {
                uint64_t nByStorage = nStorageMBSlack / thisDeployment->plan.config.totalStorageMB();

                if (nByStorage > 0)
                {
                  uint64_t nToCull64 = nByCores;
                  if (nByMemory < nToCull64)
                  {
                    nToCull64 = nByMemory;
                  }
                  if (nByStorage < nToCull64)
                  {
                    nToCull64 = nByStorage;
                  }
                  if (plannedMove.count < nToCull64)
                  {
                    nToCull64 = plannedMove.count;
                  }
                  uint32_t nToCull = static_cast<uint32_t>(nToCull64);

                  // Culling consumes slack whether it trims or removes the move;
                  // later moves must be culled only against what remains.
                  nLogicalCoresSlack -= nToCull * thisDeployment->plan.config.nLogicalCores;
                  nMemoryMBSlack -= nToCull * thisDeployment->plan.config.totalMemoryMB();
                  nStorageMBSlack -= nToCull * thisDeployment->plan.config.totalStorageMB();

                  if (nToCull == plannedMove.count)
                  {
                    plannedMoves.erase(it);
                    continue;
                  }
                  else
                  {
                    plannedMove.count -= nToCull;

                    if (plannedMove.nBase >= nToCull)
                    {
                      plannedMove.nBase -= nToCull;
                      plannedMove.bases.erase(plannedMove.bases.end() - nToCull, plannedMove.bases.end());
                    }
                    else
                    {
                      nToCull -= plannedMove.nBase;
                      plannedMove.nBase = 0;
                      plannedMove.nSurge -= nToCull;

                      plannedMove.bases.clear();
                      plannedMove.surges.erase(plannedMove.surges.end() - nToCull, plannedMove.surges.end());
                    }
                  }
                }
              }
            }

            ++it;
          }
        }

        auto applyDonorDelta = [&](MachineResourcesDelta& donorDeltas, const PlannedMove& plannedMove) -> void {
          ApplicationDeployment *thisDeployment = thisBrain->deployments.at(plannedMove.deploymentID);
          DeploymentPlan& thisPlan = thisDeployment->plan;

          prodigyApplyPlannedMachineScalarDelta(donorDeltas, thisPlan.config, -int64_t(plannedMove.count));
          for (ContainerView *container : plannedMove.bases)
          {
            prodigyAppendGPUMemoryMBs(donorDeltas.gpuMemoryMBs, container->assignedGPUMemoryMBs);
            prodigyAppendAssignedGPUDevices(donorDeltas.gpuDevices, container->assignedGPUDevices);
          }
          for (ContainerView *container : plannedMove.surges)
          {
            prodigyAppendGPUMemoryMBs(donorDeltas.gpuMemoryMBs, container->assignedGPUMemoryMBs);
            prodigyAppendAssignedGPUDevices(donorDeltas.gpuDevices, container->assignedGPUDevices);
          }
        };

        MachineResourcesDelta simulatedDonorDeltas = deltasByMachine[machineA];
        for (const PlannedMove& plannedMove : plannedMoves)
        {
          applyDonorDelta(simulatedDonorDeltas, plannedMove);
        }

        uint32_t targetFit = nFitOnMachine(this, machineA, nFit, simulatedDonorDeltas);
        if (targetFit == 0)
        {
          co_return;
        }
        if (targetFit < nFit)
        {
          nFit = targetFit;
        }

        // now we're moving the minimum number of containers to still achieve nFit

        // generate a stateless work object that sees us WAIT for all of the followings compactions, then schedules n of our application on that machine

        bytell_hash_set<ApplicationDeployment *> compactedDeployments;

        if (planCompactionWork == false)
        {
          for (const PlannedMove& plannedMove : plannedMoves)
          {
            ApplicationDeployment *thisDeployment = thisBrain->deployments.at(plannedMove.deploymentID);
            applyDonorDelta(deltasByMachine[machineA], plannedMove);
            prodigyApplyPlannedMachineScalarDelta(deltasByMachine[plannedMove.machineB], thisDeployment->plan.config, int64_t(plannedMove.count));
          }

          co_yield machineA;
          co_return;
        }

        CompactionTicket *ticket = new CompactionTicket();
        ticket->orchestrator = this;

        for (PlannedMove& plannedMove : plannedMoves) // now schedule the moves
        {
          Machine *machineB = plannedMove.machineB;

          ApplicationDeployment *thisDeployment = thisBrain->deployments.at(plannedMove.deploymentID);
          DeploymentPlan& thisPlan = thisDeployment->plan;

          uint32_t moveN = plannedMove.count;

          applyDonorDelta(deltasByMachine[machineA], plannedMove);

          // moving moveN of deploymentID from machine A to machine B
          prodigyDebitMachineScalarResources(machineB, thisPlan.config, moveN);

          thisDeployment->countPerMachine[machineA] -= moveN;
          thisDeployment->countPerMachine[machineB] += moveN;

          thisDeployment->countPerRack[machineA->rack] -= moveN;
          thisDeployment->countPerRack[machineB->rack] += moveN;

          compactedDeployments.insert(thisDeployment);
          ticket->pendingCompactions[thisDeployment] += moveN * 2;

          auto scheduleMoves = [&](ApplicationLifetime lifetime, uint32_t nMoves) -> void {
            auto getContainerToDestroy = [&](ApplicationLifetime lifetime) -> ContainerView * {
              ContainerView *container = nullptr;

              switch (lifetime)
              {
                case ApplicationLifetime::base:
                  {
                    container = plannedMove.bases.back();
                    plannedMove.bases.pop_back();
                    break;
                  }
                case ApplicationLifetime::surge:
                  {
                    container = plannedMove.surges.back();
                    plannedMove.surges.pop_back();
                    break;
                  }
                default:
                  break;
              }

              return container;
            };

            do
            {
              ContainerView *containerToDestroy = getContainerToDestroy(lifetime);
              Vector<uint32_t> assignedGPUMemoryMBs = {};
              Vector<AssignedGPUDevice> assignedGPUDevices = {};
              bool reservedGPUs = prodigyReservePlanningGPUsForInstance(machineB, nullptr, thisPlan.config, assignedGPUMemoryMBs, assignedGPUDevices);
              assert(reservedGPUs && "planned compaction move must reserve machine GPUs");
              // The move rebuilds the donor's replica on machineB. Planning it
              // through the orchestrator would construct the orchestrator's
              // application there instead, and the donor would lose the slot.
              DeploymentWork *cwork = thisDeployment->planStatelessConstruction(machineB, lifetime, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));
              DeploymentWork *dwork = thisDeployment->planStatelessDestruction(containerToDestroy, "compaction");

              // Keep both halves of the planned move tied to the compaction ticket so the orchestrating deployment wakes after donor moves complete.
              std::get<StatelessWork>(*cwork).ticket = ticket;
              std::get<StatelessWork>(*dwork).ticket = ticket;

              if (thisPlan.moveConstructively)
              {
                std::get<StatelessWork>(*cwork).next = dwork;
                std::get<StatelessWork>(*dwork).prev = cwork;

                thisDeployment->toSchedule.push_back(cwork);
                thisDeployment->toSchedule.push_back(dwork);
              }
              else
              {
                std::get<StatelessWork>(*dwork).next = cwork;
                std::get<StatelessWork>(*cwork).prev = dwork;

                thisDeployment->toSchedule.push_back(dwork);
                thisDeployment->toSchedule.push_back(cwork);
              }

            } while (--nMoves > 0);
          };

          if (plannedMove.nBase > 0)
          {
            scheduleMoves(ApplicationLifetime::base, plannedMove.nBase);
          }
          if (plannedMove.nSurge > 0)
          {
            scheduleMoves(ApplicationLifetime::surge, plannedMove.nSurge);
          }
        }

        for (ApplicationDeployment *deployment : compactedDeployments)
        {
          deployment->schedule(nullptr);
        }

        scheduleCompactionWait(ticket);

        co_yield machineA;
      }
    }
  }

  CoroutineGenerator<Machine *> compact(bytell_hash_map<Machine *, MachineResourcesDelta>& deltasByMachine, bool planCompactionWork)
  {
    Vector<Machine *> recepientMachines;
    Vector<Machine *> donorMachines;

    bytell_hash_set<uint64_t> excludeDeploymentIDs;
    if (previous)
    {
      excludeDeploymentIDs.insert(previous->plan.config.deploymentID());
    }

    for (Machine *machine : thisBrain->machines)
    {
      if (prodigyMachineReadyForScheduling(machine) == false)
      {
        continue;
      }

      if (machine->lifetime == MachineLifetime::spot)
      {
        if (nDeployedSurge == nTargetSurge)
        {
          continue;
        }
      }

      donorMachines.push_back(machine);

      bool canReceive = applicationUsesSharedCPUs(plan.config)
                            ? (machine->sharedCPUMillis_available > 0)
                            : (machine->nLogicalCores_available > 0);
      if (canReceive)
      {
        recepientMachines.push_back(machine);
      }
    }

    if (recepientMachines.size() == 0)
    {
      co_return;
    }

    // negative value for descending
    sorter(donorMachines, [&](const Machine *machine) -> int64_t {
      if (plan.isStateful)
      {
        // we don't factor in the memory we'd have after all possible moves, because we want to discourage moves
        return -machine->memoryMB_available; // most memory available
      }
      else if (applicationUsesSharedCPUs(plan.config))
      {
        int64_t value = -machine->sharedCPUMillis_available;
        if (prodigyMachineUsesCPUOvercommit(machine))
        {
          value -= 1'000'000'000LL;
        }

        return value;
      }
      else
      {
        return -machine->nLogicalCores_available; // most cores available
      }
    });

    // negative value for descending
    sorter(recepientMachines, [&](const Machine *machine) -> int64_t {
      int64_t value = 0;

      if (plan.isStateful)
      {
        value = -machine->memoryMB_available;
      }
      else if (applicationUsesSharedCPUs(plan.config))
      {
        value = -machine->sharedCPUMillis_available;
        if (prodigyMachineUsesCPUOvercommit(machine) == false)
        {
          value -= 1'000'000'000LL;
        }
      }
      else
      {
        value = -machine->nLogicalCores_available;
      }

      // when we're moving containers from machineA to machineBs those containers could be base or surge...
      // so let's always sort spot machines first, such that surge instances will tend to be moved to
      // spot machines and not durable machines... even if this will means we'll have to iterate over
      // every spot machine (which will be many fewer than owned/reserved/ondemand) before getting to durable capacity
      if (machine->lifetime == MachineLifetime::spot)
      {
        value -= 50'000;
      }

      return value;
    });

    // what about two way compactions A <-> B ???
    // if 2 ways were necessary to create the required space, we'd be at such a redlining degree of occupancy
    // that it makes sense to just spin up more machines, rather than pay the insane computational cost to provide
    // such a further minuta of compaction... which would quickly become worthless anyway.
    // also if a machine is both a donor and a recepient... it is possible to for two way compactions to occur?

    for (Machine *donor : donorMachines)
    {
      if (machineSatisfiesExternalPlacementForDeployment(this, donor) == false)
      {
        continue;
      }

      uint32_t nToFit = nUnplaced();

      // enforce rack + machine concentration limits
      // theoreticaly have some rack and machine budget room to schedule onto this machine not taking into account moveable resources
      if (uint32_t budget = clampBudgetByRackAndMachine(this, donor, nToFit); budget > 0)
      {
        for (Machine *machine : compactAtoBs(budget, donor, excludeDeploymentIDs, recepientMachines, deltasByMachine, planCompactionWork))
        {
          co_yield machine;
        }
      }
    }
  }

  template <typename TicketSpecializer>
  MachineTicket *requestMoreMachines(CoroutineStack *coro, ApplicationLifetime lifetime, uint32_t nMore, TicketSpecializer&& ticketSpecializer)
  {
    MachineTicket *ticket = new MachineTicket();
    ticket->coro = coro;
    ticket->deployment = this;
    ticket->lifetime = lifetime;
    ticket->nMore = nMore;
    ticketSpecializer(ticket);

    thisBrain->requestMachines(ticket, this, lifetime, nMore);

    return ticket;
  }

  bool deploymentRequiresExistingMachinePlacement(void) const
  {
    if (thisBrain == nullptr)
    {
      return false;
    }

    for (const Wormhole& wormhole : plan.wormholes)
    {
      if (wormhole.source != ExternalAddressSource::registeredRoutablePrefix)
      {
        continue;
      }

      const DistributableExternalSubnet *registered = findRegisteredRoutablePrefix(
          thisBrain->brainConfig.distributableExternalSubnets,
          wormhole.routablePrefixUUID);
      if (registered != nullptr && registered->ingressScope == RoutableIngressScope::singleMachine && registered->machineUUID != 0)
      {
        return true;
      }
    }

    return false;
  }

  struct DefaultTicketSpecializer {
    void operator()(MachineTicket *) const {}
  };

  template <typename TicketSpecializer = DefaultTicketSpecializer, typename ExtraBin = std::vector<Machine *>>
  CoroutineGenerator<std::pair<Machine *, MachineTicket *>> gatherMachinesForScheduling(CoroutineStack *coro, bool& scheduleSurgeOnReserved, bytell_hash_map<Machine *, MachineResourcesDelta>& deltasByMachine, bool allowCompaction, bool allowNewMachines, TicketSpecializer ticketSpecializer = {}, ExtraBin extraBin = ExtraBin {}, bool planCompactionWork = true)
  {
    struct CleanupGuard {
      MachineTicket *ticket = nullptr;

      ~CleanupGuard()
      {
        if (ticket)
        {
          delete ticket;
        }
      }
    } cleanupGuard;

    scheduleSurgeOnReserved = false;
    if (coro == nullptr || deploymentRequiresExistingMachinePlacement())
    {
      allowNewMachines = false;
    }
    MachineTicket *ticket = nullptr;

  restart:

    Vector<Machine *> orderedMachines = {};
    for (const auto& [id, rack] : thisBrain->racks)
    {
      for (Machine *machine : rack->machines)
      {
        if (prodigyMachineReadyForScheduling(machine) == false)
        {
          continue;
        }
        orderedMachines.push_back(machine);
      }
    }

    if (applicationUsesSharedCPUs(plan.config))
    {
      std::stable_sort(orderedMachines.begin(), orderedMachines.end(), [&](Machine *lhs, Machine *rhs) -> bool {
        auto lhsIt = deltasByMachine.find(lhs);
        auto rhsIt = deltasByMachine.find(rhs);
        return prodigySharedCPUSchedulingMachineComesBefore(
            lhs,
            lhsIt == deltasByMachine.end() ? nullptr : &lhsIt->second,
            rhs,
            rhsIt == deltasByMachine.end() ? nullptr : &rhsIt->second);
      });
    }

    for (Machine *machine : orderedMachines)
    {
      co_yield std::make_pair(machine, ticket);
    }

    Vector<Machine *> extraMachines = {};
    for (auto it = extraBin.begin(); it != extraBin.end();) // extraBin will be consumed
    {
      Machine *machine = *it;

      if (prodigyMachineReadyForScheduling(machine) == false)
      {
        it = extraBin.erase(it);
        continue;
      }

      auto deltaIt = deltasByMachine.find(machine);
      const MachineResourcesDelta *deltas = (deltaIt == deltasByMachine.end()) ? nullptr : &deltaIt->second;
      uint64_t isolatedAvailable = 0;
      uint64_t sharedAvailable = 0;
      prodigyComputeEffectiveMachineCPUAvailability(machine, deltas, isolatedAvailable, sharedAvailable);

      bool canReceive = applicationUsesSharedCPUs(plan.config)
                            ? (sharedAvailable > 0)
                            : (isolatedAvailable > 0);
      if (canReceive == false)
      {
        it = extraBin.erase(it);
        continue;
      }
      else
      {
        it++;
      }

      extraMachines.push_back(machine);
    }

    if (applicationUsesSharedCPUs(plan.config))
    {
      std::stable_sort(extraMachines.begin(), extraMachines.end(), [&](Machine *lhs, Machine *rhs) -> bool {
        auto lhsIt = deltasByMachine.find(lhs);
        auto rhsIt = deltasByMachine.find(rhs);
        return prodigySharedCPUSchedulingMachineComesBefore(
            lhs,
            lhsIt == deltasByMachine.end() ? nullptr : &lhsIt->second,
            rhs,
            rhsIt == deltasByMachine.end() ? nullptr : &rhsIt->second);
      });
    }

    for (Machine *machine : extraMachines)
    {
      co_yield std::make_pair(machine, ticket);
    }

    if (nTargetSurge > nDeployedSurge)
    {
      if (scheduleSurgeOnReserved == false && (nTargetBase <= nDeployedBase)) // never canaries if surge
      {
        // we deployed all the base instances we needed to but there wasn't enough spot capacity
        // to schedule all surge instances, so try to schedule them on durable machines for now

        scheduleSurgeOnReserved = true;
        goto restart;
      }
    }

    if (allowCompaction)
    {
      for (Machine *machine : compact(deltasByMachine, planCompactionWork))
      {
        co_yield std::make_pair(machine, ticket);
      }
    }

    if (allowNewMachines)
    {
      if (nTargetSurge > nDeployedSurge)
      {
        basics_log("gatherMachines request surge machines deploymentID=%llu target=%u deployed=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nTargetSurge),
                   unsigned(nDeployedSurge));
        ticket = requestMoreMachines(coro, ApplicationLifetime::surge, nTargetSurge - nDeployedSurge, ticketSpecializer);
        cleanupGuard.ticket = ticket;

        // The Brain lowers nMore for machines its provider cannot supply, so
        // a failed request ends this wait instead of parking it forever.
        while (ticket->nMore > 0)
        {
          ticket->awaitingMachine = true;
          nSuspended += 1;
          co_await coro->suspend(); // we'll be woken once a new machine comes healthy, or the request fails
          nSuspended -= 1;
          ticket->awaitingMachine = false;

          // A failure wake-up carries no machine; nMore already excludes the
          // unavailable ones. Yield either way: the stack resumed this
          // generator, and only a yield hands control back to the scheduler
          // (which skips a null machine) without finishing under its feet.
          Machine *arrived = (ticket->nNow > 0) ? ticket->machineNow : nullptr;
          if (arrived != nullptr)
          {
            ticket->nMore -= std::min(ticket->nMore, ticket->nNow);
          }

          co_yield std::make_pair(arrived, ticket);
          ticket->machineNow = nullptr;
          ticket->nNow = 0;
        }

        delete ticket;
        cleanupGuard.ticket = nullptr;
      }

      if (nTargetCanary > nDeployedCanary)
      {
        basics_log("gatherMachines request canary machines deploymentID=%llu target=%u deployed=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nTargetCanary),
                   unsigned(nDeployedCanary));
        ticket = requestMoreMachines(coro, ApplicationLifetime::canary, nTargetCanary - nDeployedCanary, ticketSpecializer);
        cleanupGuard.ticket = ticket;

        // The Brain lowers nMore for machines its provider cannot supply, so
        // a failed request ends this wait instead of parking it forever.
        while (ticket->nMore > 0)
        {
          ticket->awaitingMachine = true;
          nSuspended += 1;
          co_await coro->suspend(); // we'll be woken once a new machine comes healthy, or the request fails
          nSuspended -= 1;
          ticket->awaitingMachine = false;

          // A failure wake-up carries no machine; nMore already excludes the
          // unavailable ones. Yield either way: the stack resumed this
          // generator, and only a yield hands control back to the scheduler
          // (which skips a null machine) without finishing under its feet.
          Machine *arrived = (ticket->nNow > 0) ? ticket->machineNow : nullptr;
          if (arrived != nullptr)
          {
            ticket->nMore -= std::min(ticket->nMore, ticket->nNow);
          }

          co_yield std::make_pair(arrived, ticket);
          ticket->machineNow = nullptr;
          ticket->nNow = 0;
        }

        delete ticket;
        cleanupGuard.ticket = nullptr;
      }

      if (nTargetBase > nDeployedBase)
      {
        basics_log("gatherMachines request base machines deploymentID=%llu target=%u deployed=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nTargetBase),
                   unsigned(nDeployedBase));
        ticket = requestMoreMachines(coro, ApplicationLifetime::base, nTargetBase - nDeployedBase, ticketSpecializer);
        cleanupGuard.ticket = ticket;

        // The Brain lowers nMore for machines its provider cannot supply, so
        // a failed request ends this wait instead of parking it forever.
        while (ticket->nMore > 0)
        {
          ticket->awaitingMachine = true;
          nSuspended += 1;
          co_await coro->suspend(); // we'll be woken once a new machine comes healthy, or the request fails
          nSuspended -= 1;
          ticket->awaitingMachine = false;

          // A failure wake-up carries no machine; nMore already excludes the
          // unavailable ones. Yield either way: the stack resumed this
          // generator, and only a yield hands control back to the scheduler
          // (which skips a null machine) without finishing under its feet.
          Machine *arrived = (ticket->nNow > 0) ? ticket->machineNow : nullptr;
          if (arrived != nullptr)
          {
            ticket->nMore -= std::min(ticket->nMore, ticket->nNow);
          }

          co_yield std::make_pair(arrived, ticket);
          ticket->machineNow = nullptr;
          ticket->nNow = 0;
        }

        delete ticket;
        cleanupGuard.ticket = nullptr;
      }
    }
  }

  template <typename ExtraBin = std::vector<Machine *>>
  CoroutineGenerator<std::pair<Machine *, MachineTicket *>> gatherMachinesForScheduling(CoroutineStack *coro, bytell_hash_map<Machine *, MachineResourcesDelta>& deltasByMachine, bool allowCompaction, bool allowNewMachines, ExtraBin extraBin = ExtraBin {})
  {
    bool scheduleSurgeOnReserved;

    for (auto&& pair : gatherMachinesForScheduling(coro, scheduleSurgeOnReserved, deltasByMachine, allowCompaction, allowNewMachines, [=](MachineTicket *ticket) -> void {
         },
                                                   std::move(extraBin)))
    {
      co_yield pair;
    }
  }

  bool isMemoryDominant(const ApplicationConfig& config)
  {
    return (float(config.totalMemoryMB()) / float(config.nLogicalCores)) > 8.0; // more than 8GB per logical core
  }

  // only called by stateless applications
  // whereas architectStateless maps a deployment + transition from old versions to the latest version, addInstances just maps n instances of this deployment
  // onto the cluster... either canaries of a new deployment or scaling an existing deployment in response to traffic surges
  void spinStateless(CoroutineStack *coro, Vector<ContainerView *>& containersToRedeploy, bool containersAreDead)
  {
    for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
    {
      ContainerView *container = *it;
      if (container == nullptr || containers.contains(container) == false || container->machine == nullptr)
      {
        it = containersToRedeploy.erase(it);
      }
      else
      {
        it++;
      }
    }

    for (ContainerView *container : containersToRedeploy)
    {
      uint32_t& machineCount = countPerMachine[container->machine];
      if (machineCount > 0)
      {
        machineCount -= 1;
      }

      uint32_t& rackCount = countPerRack[container->machine->rack];
      if (rackCount > 0)
      {
        rackCount -= 1;
      }
    }

    if (containersToRedeploy.size() > 0)
    {
      basics_log("spinStateless redeployCount=%llu dead=%d target=%u deployed=%u\n",
                 (unsigned long long)containersToRedeploy.size(),
                 int(containersAreDead),
                 unsigned(nTarget()),
                 unsigned(nDeployed()));
    }


    uint32_t maxPerRack = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerRackRatio);
    uint32_t maxPerMachine = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerMachineRatio);

    // if containersToRedeploy then we are draining a machine
    Machine *drainingMachine = nullptr;
    if (containersToRedeploy.size() > 0)
    {
      drainingMachine = containersToRedeploy.back()->machine;
    }

    bool scheduleSurgeOnReserved;
    // we don't need to bother with tracking deletion resources, because if there are even containers we are scheduling for destruction
    // either the machine failed or is not schedulable to... so we could never be considering it
    bytell_hash_map<Machine *, MachineResourcesDelta> deltasByMachine;

    auto machines = gatherMachinesForScheduling(coro, scheduleSurgeOnReserved, deltasByMachine, true, true);
    while (true)
    {
      if (machines.hasValue() == false)
      {
        if (machines.advance() == false)
        {
          if (machines.blocked())
          {
            if (coro == nullptr)
            {
              basics_log("spinStateless blocked without coroutine stack deploymentID=%llu\n",
                         (unsigned long long)plan.config.deploymentID());
              co_return;
            }

            uint32_t generatorSuspendIndex = coro->nextSuspendIndex();
            if (generatorSuspendIndex == 0)
            {
              basics_log("spinStateless invalid suspend ordering deploymentID=%llu\n",
                         (unsigned long long)plan.config.deploymentID());
              co_return;
            }

            nSuspended += 1;
            co_await coro->suspendAtIndex(generatorSuspendIndex - 1);
            nSuspended -= 1;
            continue;
          }

          break;
        }
      }

      auto yielded = machines.value();
      machines.clearValue();

      Machine *machine = yielded.first;
      MachineTicket *ticket = yielded.second;
      if (machine == nullptr)
      {
        continue;
      }
      if (prodigyMachineReadyForScheduling(machine) == false)
      {
        continue;
      }

      uint32_t nFit;

      if (ticket == nullptr)
      {
        uint32_t budget;

        switch (machine->lifetime)
        {
          case MachineLifetime::spot:
            {
              budget = lifetimeShortfall(nTargetSurge, nDeployedSurge);
              break;
            }
          case MachineLifetime::owned:
          case MachineLifetime::ondemand:
          case MachineLifetime::reserved:
            {
              // Each lifetime's shortfall saturates at zero: a lifetime with
              // more deployed than targeted (downscale, demotion) must not
              // wrap into a huge budget for the others.
              budget = lifetimeShortfall(nTargetBase, nDeployedBase) + lifetimeShortfall(nTargetCanary, nDeployedCanary);
              if (scheduleSurgeOnReserved)
              {
                budget += lifetimeShortfall(nTargetSurge, nDeployedSurge); // schedule base, canary or surge
              }

              break;
            }
        }

        if (uint32_t machineBudget = prodigyRemainingPlacementBudget(maxPerMachine, countPerMachine.getIf(machine)); machineBudget < budget)
        {
          budget = machineBudget;
        }

        if (drainingMachine == nullptr || machine->rack != drainingMachine->rack)
        {
          if (uint32_t rackBudget = prodigyRemainingPlacementBudget(maxPerRack, countPerRack.getIf(machine->rack)); rackBudget < budget)
          {
            budget = rackBudget;
          }
        }

        if (nFit = nFitOnMachine(this, machine, budget); nFit > 0)
        {
          countPerMachine[machine] += nFit;
          countPerRack[machine->rack] += nFit;

          prodigyDebitMachineScalarResources(machine, plan.config, nFit);
        }
        else
        {
          continue;
        }
      }
      else
      {
        nFit = ticket->nNow;
      }

      if (containersToRedeploy.size() > 0)
      {
        for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end() && nFit > 0;)
        {
          ContainerView *container = *it;
          if (container == nullptr || containers.contains(container) == false || container->machine == nullptr)
          {
            it = containersToRedeploy.erase(it);
            continue;
          }

          switch (machine->lifetime)
          {
            case MachineLifetime::spot:
              {
                if (container->lifetime != ApplicationLifetime::surge)
                {
                  it++;
                  continue;
                }

                break;
              }
            case MachineLifetime::owned:
            case MachineLifetime::ondemand:
            case MachineLifetime::reserved:
              {
                // When surge is not allowed on durable machines, only skip surge
                // containers. Base/canary redeploys must still be rescheduled.
                if (scheduleSurgeOnReserved == false && container->lifetime == ApplicationLifetime::surge)
                {
                  it++;
                  continue;
                }

                break;
              }
          }

          // this container can be schedule onto this machine
          it = containersToRedeploy.erase(it);

          switch (container->lifetime)
          {
            case ApplicationLifetime::base:
              {
                nDeployedBase += 1;
                break;
              }
            case ApplicationLifetime::canary:
              {
                nDeployedCanary += 1;
                break;
              }
            case ApplicationLifetime::surge:
              {
                nDeployedSurge += 1;
                break;
              }
          }

          switch (container->state)
          {
            case ContainerState::planned:
              {
                StatelessWork *work = std::get_if<StatelessWork>(container->plannedWork);
                Machine *previousMachine = container->machine;
                Vector<uint32_t> assignedGPUMemoryMBs = {};
                Vector<AssignedGPUDevice> assignedGPUDevices = {};
                bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
                assert(assignedGPUs && "planned stateless placement must reserve GPUs");
                if (container->machine != nullptr && container->machine != machine)
                {
                  prodigyReleaseContainerGPUs(container);
                }
                container->assignedGPUMemoryMBs = std::move(assignedGPUMemoryMBs);
                container->assignedGPUDevices = std::move(assignedGPUDevices);
                if (previousMachine != nullptr && previousMachine != machine)
                {
                  previousMachine->removeContainerIndexEntry(container->deploymentID, container);
                }
                work->machine = machine;
                work->container->machine = machine;
                machine->upsertContainerIndexEntry(container->deploymentID, container);

                if (plan.moveConstructively == false)
                {
                  if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
                  {
                    toSchedule.push_back(linkedMeta);
                  }
                }

                toSchedule.push_back(container->plannedWork);

                if (plan.moveConstructively)
                {
                  if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
                  {
                    toSchedule.push_back(linkedMeta);
                  }
                }

                break;
              }
            case ContainerState::scheduled:
            case ContainerState::healthy:
              {
                if (containersAreDead)
                {
                  basics_log("spinStateless replacement fromPrivate4=%u toPrivate4=%u lifetime=%u state=%u plannedWork=%p\n",
                             container->machine ? container->machine->private4 : 0,
                             machine->private4,
                             unsigned(container->lifetime),
                             unsigned(container->state),
                             (void *)container->plannedWork);
                  Vector<uint32_t> assignedGPUMemoryMBs = {};
                  Vector<AssignedGPUDevice> assignedGPUDevices = {};
                  bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
                  assert(assignedGPUs && "replacement stateless placement must reserve GPUs");
                  toSchedule.push_back(planStatelessConstruction(machine, container->lifetime, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
                  basics_log("spinStateless queuedReplacement deploymentID=%llu toPrivate4=%u toSchedule=%llu waitingOnContainers=%llu schedulingExecution=%p\n",
                             (unsigned long long)plan.config.deploymentID(),
                             machine->private4,
                             (unsigned long long)toSchedule.size(),
                             (unsigned long long)waitingOnContainers.size(),
                             (void *)schedulingStack.execution);
                  container->plannedWork = nullptr;
                  // Retire the UUID at its Neuron before dropping the view,
                  // as every other terminal path does.
                  queueSend(container->machine, NeuronTopic::killContainer, container->uuid);
                  destructContainer(container);
                  containerDestroyed(container);
                }
                else
                {
                  DeploymentWork *dwork = planStatelessDestruction(container, "spinStatelessReschedule");
                  Vector<uint32_t> assignedGPUMemoryMBs = {};
                  Vector<AssignedGPUDevice> assignedGPUDevices = {};
                  bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
                  assert(assignedGPUs && "constructive stateless placement must reserve GPUs");
                  DeploymentWork *cwork = planStatelessConstruction(machine, container->lifetime, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

                  scheduleConstructionDestruction(cwork, dwork);
                }

                break;
              }
            default:
              break; // others impossible here
          }
        }
      }
      else
      {
        // Base and canary never land on spot capacity. Surge lands on durable
        // capacity only once base is satisfied or when this machine was
        // provisioned for this deployment. Stop when nothing is short: a
        // satisfied deployment must never fall through to an extra surge.
        const bool spotMachine = (machine->lifetime == MachineLifetime::spot);
        const bool surgeAllowedHere = spotMachine || scheduleSurgeOnReserved || ticket != nullptr;
        do
        {
          if (spotMachine == false && nTargetBase > nDeployedBase)
          {
            nDeployedBase += 1;
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "stateless base placement must reserve GPUs");
            toSchedule.push_back(planStatelessConstruction(machine, ApplicationLifetime::base, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
          }
          else if (spotMachine == false && nTargetCanary > nDeployedCanary)
          {
            nDeployedCanary += 1;
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "stateless canary placement must reserve GPUs");
            toSchedule.push_back(planStatelessConstruction(machine, ApplicationLifetime::canary, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
          }
          else if (surgeAllowedHere && nTargetSurge > nDeployedSurge)
          {
            nDeployedSurge += 1;
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "stateless surge placement must reserve GPUs");
            toSchedule.push_back(planStatelessConstruction(machine, ApplicationLifetime::surge, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
          }
          else
          {
            if (ticket == nullptr)
            {
              // Return the debit for instances this machine no longer needs.
              prodigyCreditMachineScalarResources(machine, plan.config, nFit);
              countPerMachine[machine] -= nFit;
              countPerRack[machine->rack] -= nFit;
            }
            break;
          }

        } while (--nFit > 0);
      }

      if (nUnplaced() == 0)
      {
        break;
      }
    }

    if (containersAreDead)
    {
      // A dead instance whose lifetime is no longer short (the deployment
      // held a surplus, for example mid-downscale) needs no replacement.
      // Retire it the way a placed replacement retires its predecessor.
      for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
      {
        ContainerView *container = *it;
        if (container == nullptr || containers.contains(container) == false)
        {
          it = containersToRedeploy.erase(it);
          continue;
        }

        uint32_t shortfall = 0;
        switch (container->lifetime)
        {
          case ApplicationLifetime::base:   shortfall = lifetimeShortfall(nTargetBase, nDeployedBase); break;
          case ApplicationLifetime::canary: shortfall = lifetimeShortfall(nTargetCanary, nDeployedCanary); break;
          case ApplicationLifetime::surge:  shortfall = lifetimeShortfall(nTargetSurge, nDeployedSurge); break;
        }

        if (shortfall > 0 || container->plannedWork != nullptr ||
            (container->state != ContainerState::scheduled && container->state != ContainerState::healthy &&
             container->state != ContainerState::crashedRestarting))
        {
          ++it;
          continue;
        }

        it = containersToRedeploy.erase(it);
        basics_log("spinStateless retireDeadSurplus deploymentID=%llu uuid=%llu lifetime=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (unsigned long long)container->uuid,
                   unsigned(container->lifetime));
        queueSend(container->machine, NeuronTopic::killContainer, container->uuid);
        destructContainer(container);
        containerDestroyed(container);
      }
    }

    if (containersToRedeploy.size() > 0)
    {
      basics_log("spinStateless unscheduledRedeployCount=%llu target=%u deployed=%u\n",
                 (unsigned long long)containersToRedeploy.size(),
                 unsigned(nTarget()),
                 unsigned(nDeployed()));
    }
  }


  void chargeStatefulPlacement(Machine *machine, const ApplicationConfig& config, uint32_t shardGroup)
  {
    ++nDeployedBase;
    ++countPerMachine[machine];
    ++countPerRack[machine->rack];
    racksByShardGroup[shardGroup].insert(machine->rack);
    prodigyDebitMachineScalarResources(machine, config, 1);
  }

  // spinContainerForGroups is ONLY when we're adding new shard groups... as of now.. thus DataStrategy::sharding
  void spinStateful(CoroutineStack *coro, Vector<uint32_t>& spinContainerForGroups, Vector<ContainerView *>& containersToRedeploy, bool containersAreDead,
                    bool groupsAreReplacements = false)
  {
    for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
    {
      ContainerView *container = *it;
      if (container == nullptr || containers.contains(container) == false || container->machine == nullptr)
      {
        it = containersToRedeploy.erase(it);
      }
      else
      {
        it++;
      }
    }

    if (containersAreDead) holdGrowthReplacementsWithoutASource(containersToRedeploy);

    for (ContainerView *container : containersToRedeploy)
    {
      countPerMachine[container->machine] -= 1;
      countPerRack[container->machine->rack] -= 1;
      racksByShardGroup[container->shardGroup].erase(container->machine->rack);
    }

    auto rescheduleContainerOntoMachine = [&](Machine *machine, ContainerView *container, MachineTicket *ticket) -> void {
      switch (container->state)
      {
        case ContainerState::planned:
          {
            StatefulWork *work = std::get_if<StatefulWork>(container->plannedWork);
            Machine *previousMachine = container->machine;
            ApplicationConfig schedulingConfig = resourceConfigForContainer(container);
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "planned stateful placement must reserve GPUs");
            if (container->machine != nullptr && container->machine != machine)
            {
              prodigyReleaseContainerGPUs(container);
            }
            container->assignedGPUMemoryMBs = std::move(assignedGPUMemoryMBs);
            container->assignedGPUDevices = std::move(assignedGPUDevices);
            if (previousMachine != nullptr && previousMachine != machine)
            {
              previousMachine->removeContainerIndexEntry(container->deploymentID, container);
            }
            work->machine = machine;
            work->container->machine = machine;
            machine->upsertContainerIndexEntry(container->deploymentID, container);

            switch (work->lifecycle)
            {
              case LifecycleOp::construct:
                {
                  if (plan.moveConstructively == false)
                  {
                    if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
                    {
                      toSchedule.push_back(linkedMeta);
                    }
                  }

                  toSchedule.push_back(container->plannedWork);

                  if (plan.moveConstructively)
                  {
                    if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
                    {
                      toSchedule.push_back(linkedMeta);
                    }
                  }
                  break;
                }
              case LifecycleOp::replaceOnMachine:
                {
                  std::get_if<StatefulWork>(container->plannedWork)->data = DataStrategy::seeding;

                  if (containersAreDead)
                  {
                    // sever the destruction and reissue a creation

                    work->lifecycle = LifecycleOp::construct;
                    work->oldContainer = nullptr; // the oldContainer was marked aboutToDestroy so it was already destroyed

                    toSchedule.push_back(container->plannedWork);
                  }
                  else
                  {
                    // issue independent destruction and creation
                    DeploymentWork *dwork = planStatefulDestruction(work->oldContainer);

                    work->lifecycle = LifecycleOp::construct;
                    work->oldContainer = nullptr;

                    scheduleConstructionDestruction(container->plannedWork, dwork);
                  }

                  break;
                }
              // not possible: a same-container update never plans a new view
              case LifecycleOp::none:
              case LifecycleOp::updateInPlace:
              case LifecycleOp::destruct:
                break;
            }

            break;
          }
        case ContainerState::scheduled:
        case ContainerState::healthy:
        case ContainerState::crashedRestarting:
          {
            uint32_t topologyEpoch = container->explicitStatefulTopology.topologyEpoch;
            ApplicationConfig schedulingConfig = resourceConfigForContainer(container);
            if (containersAreDead)
            {
              basics_log("spinStateful replacement fromPrivate4=%u toPrivate4=%u shardGroup=%u state=%u plannedWork=%p\n",
                         container->machine ? container->machine->private4 : 0,
                         machine->private4,
                         container->shardGroup,
                         unsigned(container->state),
                         (void *)container->plannedWork);
              Vector<uint32_t> assignedGPUMemoryMBs = {};
              Vector<AssignedGPUDevice> assignedGPUDevices = {};
              bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
              assert(assignedGPUs && "replacement stateful placement must reserve GPUs");
              DeploymentWork *replacementWork = planStatefulConstruction(
                  machine,
                  container->shardGroup,
                  topologyEpoch,
                  DataStrategy::seeding,
                  std::move(assignedGPUMemoryMBs),
                  std::move(assignedGPUDevices));
              ContainerView *successor = replacementWork->getBase()->container;
              container->statefulRetirementReplacementUUID = successor ? successor->uuid : 0;
              if (prepareSameMachineStatefulWhiteholeTransfer(container, successor, true) == false)
              {
                // A resolved binding is admission material.  Do not silently
                // turn a failed handoff into a different externally visible
                // source tuple.
                rejectedStatefulWhiteholeTransfers.insert(successor);
              }
              toSchedule.push_back(replacementWork);
              container->plannedWork = nullptr;
              // The dead owner's healthy waiter can resume this scheduler.
              // Keep replacement work visible, but defer that wake until
              // old close signaling and the binding handoff are complete.
              destructContainer(container, true, /*deferWaitersUntilDestroyed=*/true);
              containerDestroyed(container);
            }
            else
            {
              DeploymentWork *dwork = planStatefulDestruction(container);
              Vector<uint32_t> assignedGPUMemoryMBs = {};
              Vector<AssignedGPUDevice> assignedGPUDevices = {};
              bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
              assert(assignedGPUs && "constructive stateful placement must reserve GPUs");
              DeploymentWork *cwork = planStatefulConstruction(machine, container->shardGroup, topologyEpoch, DataStrategy::seeding, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

              scheduleConstructionDestruction(cwork, dwork);
            }

            break;
          }
        default:
          break; // others impossible here
      }
    };

    // we don't need to bother with tracking deletion resources, because if there are even containers we are scheduling for destruction
    // either the machine failed or is not schedulable to... so we could never be considering it
    bytell_hash_map<Machine *, MachineResourcesDelta> deltasByMachine;
    bool scheduleSurgeOnReserved = false; // obviously false for stateful
    bool allowCompaction = true;
    const auto canRecoverOnOriginalHost = [&](ContainerView *container) {
      return container != nullptr && containers.contains(container) && container->isStateful &&
          container->lifetime == ApplicationLifetime::base && container->machine != nullptr &&
          thisBrain->machines.contains(container->machine) &&
          container->machine->state != MachineState::hardwareFailure &&
          container->machine->state != MachineState::decommissioning &&
          (container->state == ContainerState::healthy || container->state == ContainerState::scheduled ||
           container->state == ContainerState::crashedRestarting);
    };
    // A confirmed-dead replica on a registered, nonterminal host can recover
    // through the ordinary scheduled/bootstrap owner. Try ready capacity first,
    // but do not suspend its only owner on a new-machine ticket while its own
    // host is recovering. Terminal host failures retain normal provisioning.
    const bool recoverOnOriginalHosts = containersAreDead && !containersToRedeploy.empty() &&
        std::all_of(containersToRedeploy.begin(), containersToRedeploy.end(), canRecoverOnOriginalHost);
    bool allowNewMachines = !recoverOnOriginalHosts;

    auto machines = gatherMachinesForScheduling(coro, scheduleSurgeOnReserved, deltasByMachine, allowCompaction, allowNewMachines, [=, this](MachineTicket *ticket) -> void {
      if (containersToRedeploy.size() > 0)
      {
        for (ContainerView *container : containersToRedeploy)
        {
          ticket->shardGroups.push_back(container->shardGroup);
          ticket->placementTopologyEpochs.push_back(container->explicitStatefulTopology.topologyEpoch);
        }
      }
      else
      {
        ticket->shardGroups = spinContainerForGroups;
        buildPlacementTopologyEpochs(ticket->placementTopologyEpochs, spinContainerForGroups);
      }
    });
    while (true)
    {
      if (machines.hasValue() == false)
      {
        if (machines.advance() == false)
        {
          if (machines.blocked())
          {
            if (coro == nullptr)
            {
              basics_log("spinStateful blocked without coroutine stack deploymentID=%llu\n",
                         (unsigned long long)plan.config.deploymentID());
              co_return;
            }

            uint32_t generatorSuspendIndex = coro->nextSuspendIndex();
            if (generatorSuspendIndex == 0)
            {
              basics_log("spinStateful invalid suspend ordering deploymentID=%llu\n",
                         (unsigned long long)plan.config.deploymentID());
              co_return;
            }

            nSuspended += 1;
            co_await coro->suspendAtIndex(generatorSuspendIndex - 1);
            nSuspended -= 1;
            continue;
          }

          break;
        }
      }

      auto yielded = machines.value();
      machines.clearValue();

      Machine *machine = yielded.first;
      MachineTicket *ticket = yielded.second;
      if (machine == nullptr)
      {
        continue;
      }
      if (prodigyMachineReadyForScheduling(machine) == false)
      {
        continue;
      }
      if (machine->lifetime == MachineLifetime::spot)
      {
        continue;
      }

      if (ticket == nullptr)
      {
        if (spinContainerForGroups.size() > 0)
        {
          for (auto it = spinContainerForGroups.begin(); it != spinContainerForGroups.end();)
          {
            if (uint32_t shardGroup = *it; canPlaceReplicaForShardGroupOnRack(shardGroup, machine->rack) &&
                machineHostsLiveShardGroupMember(machine, shardGroup) == false)
            {
              ApplicationConfig schedulingConfig = statefulConstructionConfigForShardGroup(shardGroup);
              if (nFitOnMachine(this, machine, 1, noResourceDelta, &schedulingConfig) > 0)
              {
                chargeStatefulPlacement(machine, schedulingConfig, shardGroup);

                Vector<uint32_t> assignedGPUMemoryMBs = {};
                Vector<AssignedGPUDevice> assignedGPUDevices = {};
                bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, nullptr, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
                assert(assignedGPUs && "stateful scheduling must reserve GPUs");
                toSchedule.push_back(planStatefulConstruction(machine, shardGroup, statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) ? statefulWorkerTopologyUpgradeTargetEpoch : 0, groupsAreReplacements ? DataStrategy::seeding : topologyUpgradeConstructionDataStrategy(shardGroup), std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));

                it = spinContainerForGroups.erase(it);
              }
              else
              {
                break;
              }
            }
            else
            {
              it++;
            }
          }

          if (spinContainerForGroups.size() == 0)
          {
            break;
          }
        }
        else
        {
          for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
          {
            ContainerView *container = *it;
            if (container == nullptr || containers.contains(container) == false || container->machine == nullptr)
            {
              it = containersToRedeploy.erase(it);
              continue;
            }

            // A confirmed-dead member no longer runs; its own replacement may
            // take its host. A live member's replacement runs beside it first.
            if (canPlaceReplicaForShardGroupOnRack(container->shardGroup, machine->rack) &&
                machineHostsLiveShardGroupMember(machine, container->shardGroup, containersAreDead ? container : nullptr) == false)
            {
              ApplicationConfig schedulingConfig = resourceConfigForContainer(container);
              if (nFitOnMachine(this, machine, 1, noResourceDelta, &schedulingConfig) > 0)
              {
                chargeStatefulPlacement(machine, schedulingConfig, container->shardGroup);
                rescheduleContainerOntoMachine(machine, container, nullptr);
                it = containersToRedeploy.erase(it);
              }
              else
              {
                break;
              }
            }
            else
            {
              it++;
            }
          }

          if (containersToRedeploy.size() == 0)
          {
            break;
          }
        }
      }
      else // ticket != nullptr so this machine is a new machine which we claimed on
      {
        for (uint32_t index = 0; index < ticket->shardGroups.size(); ++index)
        {
          uint32_t shardGroup = ticket->shardGroups[index];
          uint32_t topologyEpoch = placementTopologyEpochForIndex(ticket, index);
          nDeployedBase += 1;

          if (spinContainerForGroups.size() > 0)
          {
            ApplicationConfig schedulingConfig = statefulPlacementConfig(topologyEpoch);
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "claimed stateful shard placement must consume reserved GPUs");
            toSchedule.push_back(planStatefulConstruction(machine, shardGroup, topologyEpoch, groupsAreReplacements ? DataStrategy::seeding : topologyUpgradeConstructionDataStrategy(shardGroup), std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
          }
          else // containersToRedeploy
          {
            for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
            {
              ContainerView *container = *it;
              if (container == nullptr || containers.contains(container) == false || container->machine == nullptr)
              {
                it = containersToRedeploy.erase(it);
                continue;
              }

              if (container->shardGroup == shardGroup && (topologyEpoch == 0 || container->explicitStatefulTopology.topologyEpoch == topologyEpoch))
              {
                rescheduleContainerOntoMachine(machine, container, ticket);
                it = containersToRedeploy.erase(it);
                break;
              }
            }
          }
        }
      }
    }

    // No ready capacity accepted these replicas. Their exact old reservations
    // fund seeding replacements on the original hosts; they stay unready until
    // Neuron acknowledges the new processes, regardless of ingress scope.
    if (recoverOnOriginalHosts)
    {
      for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
      {
        ContainerView *container = *it;
        if (!canRecoverOnOriginalHost(container) ||
            machineHostsLiveShardGroupMember(container->machine, container->shardGroup, container))
        {
          ++it;
          continue;
        }
        Machine *machine = container->machine;
        ApplicationConfig config = resourceConfigForContainer(container);
        ++nDeployedBase;
        ++countPerMachine[machine];
        ++countPerRack[machine->rack];
        racksByShardGroup[container->shardGroup].insert(machine->rack);
        // The old scalar debit is credited by destructContainer below. GPUs
        // must be available for the successor's reservation on this same host.
        prodigyDebitMachineScalarResources(machine, config, 1);
        prodigyReleaseContainerGPUs(container);
        rescheduleContainerOntoMachine(machine, container, nullptr);
        it = containersToRedeploy.erase(it);
      }
    }

    // A dead member that no machine took, on a host that cannot take it back
    // (retired, removed or failed), would otherwise stay scheduled there and
    // never start. Release its view; its group's slot waits for the next
    // machine that becomes ready for scheduling. A member whose host may still
    // return keeps waiting on that host (8f089f86f).
    if (containersAreDead)
    {
      for (ContainerView *container : containersToRedeploy)
      {
        if (container == nullptr || containers.contains(container) == false || canRecoverOnOriginalHost(container)) continue;
        basics_log("spinStateful replacement pending deploymentID=%llu uuid=%llu shardGroup=%u: no schedulable machine and its host cannot return\n",
                   (unsigned long long)plan.config.deploymentID(), (unsigned long long)container->uuid, unsigned(container->shardGroup));
        pendingReplacementGroups.push_back(container->shardGroup);
        container->plannedWork = nullptr;
        destructContainer(container);
        containerDestroyed(container);
      }
    }
    if (groupsAreReplacements)
      for (uint32_t shardGroup : spinContainerForGroups) pendingReplacementGroups.push_back(shardGroup);
  }

public:

  // Missing slots wait for both placement capacity and a seed source.
  // A never-served first rollout goes back through its ordinary planner.
  Vector<uint32_t> pendingReplacementGroups;

  // Set while recovery plans the members a group lacks; see
  // recordUnplacedReplacements.
  bool recordUnplacedReplacementSlots = false;

  // Keep the deficit even when the entire group is missing. A returning
  // member may be the only safe source for the other slots.
  void recordUnplacedReplacements(const Vector<uint32_t>& unplaced, const Vector<uint32_t>& placedFromClaims)
  {
    Vector<uint32_t> remaining = unplaced;
    for (uint32_t shardGroup : placedFromClaims)
      if (auto it = std::find(remaining.begin(), remaining.end(), shardGroup); it != remaining.end()) remaining.erase(it);
    pendingReplacementGroups = std::move(remaining);
    if (!pendingReplacementGroups.empty())
      basics_log("recovered pending replacements deploymentID=%llu slots=%u: waiting for capacity or a seed source\n",
                 (unsigned long long)plan.config.deploymentID(), unsigned(pendingReplacementGroups.size()));
    reportSeedlessPendingReplacements();
  }

  // Groups whose missing members wait on a seed source, each told to
  // Mothership once while it waits. A group that lost every member stays
  // here until one returns: nothing creates an empty store where data may
  // have been served.
  bytell_hash_map<uint32_t, int64_t> seedlessPendingGroupsReported;

  void reportSeedlessPendingReplacements(void)
  {
    bytell_hash_set<uint32_t> waiting;
    for (uint32_t group : pendingReplacementGroups)
      if (group < nShardGroups && !statefulSeedSourceAvailable(group) &&
          (!previous || !previous->statefulSeedSourceAvailable(group))) waiting.insert(group);
    bytell_hash_map<uint32_t, int64_t> reported;
    for (const auto& [group, sinceMs] : seedlessPendingGroupsReported)
      if (waiting.contains(group)) reported.insert_or_assign(group, sinceMs);
    seedlessPendingGroupsReported = std::move(reported);
    if (thisBrain == nullptr) return;
    for (uint32_t group : waiting)
    {
      if (seedlessPendingGroupsReported.contains(group)) continue;
      seedlessPendingGroupsReported.insert_or_assign(group, Time::now<TimeResolution::ms>());
      const uint32_t missing = uint32_t(std::count(pendingReplacementGroups.begin(), pendingReplacementGroups.end(), group));
      const uint32_t present = uint32_t(containersByShardGroup.countEntriesFor(group));
      String message;
      message.snprintf<"shard group {itoa} has {itoa} missing members and {itoa} present: they wait for a healthy member of the group to seed them, and none is created empty"_ctv>(
          group, missing, present);
      basics_log("placePendingReplacements seedless deploymentID=%llu shardGroup=%u missing=%u present=%u\n",
                 (unsigned long long)plan.config.deploymentID(), unsigned(group), unsigned(missing), unsigned(present));
      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }
  }

  // Each held group in the deployment report: fail-closed, named, and how
  // long it has waited.
  void reportSeedlessPendingGroups(DeploymentStatusReport& report, int64_t nowMs)
  {
    Vector<uint32_t> groups;
    for (const auto& [group, sinceMs] : seedlessPendingGroupsReported) { (void)sinceMs; groups.push_back(group); }
    std::sort(groups.begin(), groups.end());
    for (uint32_t group : groups)
    {
      const uint32_t missing = uint32_t(std::count(pendingReplacementGroups.begin(), pendingReplacementGroups.end(), group));
      const uint32_t present = uint32_t(containersByShardGroup.countEntriesFor(group));
      const int64_t sinceMs = seedlessPendingGroupsReported.find(group)->second;
      String line = {};
      line.snprintf<"shard group {itoa} held for {itoa} ms: {itoa} missing members, {itoa} present, no healthy member to seed them and none is created empty; operator action required"_ctv>(
          group, uint64_t(std::max<int64_t>(nowMs - sinceMs, 0)), missing, present);
      if (report.rolloutHold.size() + 2 + line.size() > 4096) return;
      if (report.rolloutHold.size()) report.rolloutHold.append("; "_ctv);
      report.rolloutHold.append(line);
    }
  }

  bool recoveryNeedsSeed() const
  {
    return state == DeploymentState::running || nShardGroups > 1 ||
        thisBrain->deploymentMayHaveServed(plan.config.deploymentID()) ||
        thisBrain->statefulServingDecisionExists(plan.config.deploymentID());
  }

  void placePendingReplacements(void)
  {
    if (pendingReplacementGroups.empty() || !plan.isStateful || !nShardGroups || thisBrain == nullptr ||
        state == DeploymentState::failed || state == DeploymentState::decommissioning ||
        !thisBrain->canControlNeurons() || thisBrain->deploymentLifecycleRecoveryPending() ||
        thisBrain->deploymentLaunchFenced(plan.config.deploymentID())) co_return;
    // The recovery planner owns promotion from none to deploying. It also
    // distinguishes a first rollout from a deployment that may have served.
    if (!previous && (state == DeploymentState::none || (containers.empty() && !recoveryNeedsSeed())))
    {
      recoverAfterReboot();
      co_return;
    }
    // Late inventory can fill some or all pending slots before capacity
    // arrives. Never recreate a returned member or seed from a different group.
    Vector<uint32_t> groups;
    Vector<uint32_t> remaining(nShardGroups, 0);
    for (uint32_t group = 0; group < nShardGroups; ++group)
    {
      const uint32_t desired = desiredReplicaCountForShardGroup(group);
      const auto present = containersByShardGroup.countEntriesFor(group);
      if (desired > present) remaining[group] = desired - present;
    }
    std::erase_if(pendingReplacementGroups, [&](uint32_t group) {
      if (group >= nShardGroups || remaining[group] == 0) return true;
      --remaining[group];
      if (!statefulSeedSourceAvailable(group) && (!previous || !previous->statefulSeedSourceAvailable(group))) return false;
      groups.push_back(group);
      return true;
    });
    reportSeedlessPendingReplacements();
    if (groups.empty()) co_return;
    basics_log("placePendingReplacements deploymentID=%llu slots=%u: ready to seed\n",
               (unsigned long long)plan.config.deploymentID(), unsigned(groups.size()));
    CoroutineStack *coro = new CoroutineStack();
    Vector<ContainerView *> none = {};
    if (uint32_t index = coro->nextSuspendIndex(); coro->didSuspend([&] { spinStateful(coro, groups, none, false, true); }))
    {
      ++nSuspended;
      co_await coro->suspendAtIndex(index);
      --nSuspended;
    }
    delete coro;
    if (!toSchedule.empty()) schedule(nullptr);
  }

private:

  // A replacement into the newest shard group while it grows seeds from that
  // group's healthy members. With none healthy it has no source: its slot is
  // held, and respun at the group's first healthy report.
  Vector<ContainerView *> heldGrowthReplacements;

  bool newestShardGroupHasHealthyMember(void)
  {
    if (!nShardGroups) return false;
    bool healthy = false;
    containersByShardGroup.forEntries(nShardGroups - 1, [&](ContainerView *member) {
      healthy = healthy || (member != nullptr && !member->processLost && member->state == ContainerState::healthy);
    });
    return healthy;
  }

  void holdGrowthReplacementsWithoutASource(Vector<ContainerView *>& containersToRedeploy)
  {
    if (!plan.isStateful || !deployingNewShardGroup || nShardGroups < 2 || newestShardGroupHasHealthyMember()) return;
    for (auto it = containersToRedeploy.begin(); it != containersToRedeploy.end();)
    {
      ContainerView *container = *it;
      if (container == nullptr || container->shardGroup != nShardGroups - 1)
      {
        ++it;
        continue;
      }
      if (std::find(heldGrowthReplacements.begin(), heldGrowthReplacements.end(), container) == heldGrowthReplacements.end())
        heldGrowthReplacements.push_back(container);
      basics_log("spinStateful holdGrowthReplacement deploymentID=%llu uuid=%llu shardGroup=%u: no member of the growing group is healthy\n",
                 (unsigned long long)plan.config.deploymentID(), (unsigned long long)container->uuid, unsigned(container->shardGroup));
      it = containersToRedeploy.erase(it);
    }
  }

  void releaseHeldGrowthReplacements(void)
  {
    if (heldGrowthReplacements.empty() || !newestShardGroupHasHealthyMember()) return;
    Vector<ContainerView *> release = {};
    for (ContainerView *container : heldGrowthReplacements)
      if (containers.contains(container)) release.push_back(container);
    heldGrowthReplacements.clear();
    if (!release.empty()) respinContainers(std::move(release), true);
  }

  void spinStateful(CoroutineStack *coro, Vector<uint32_t>& spinContainerForGroups)
  {
    Vector<ContainerView *> containersToRedeploy;
    spinStateful(coro, spinContainerForGroups, containersToRedeploy, false);
  }

  void spinStateful(CoroutineStack *coro, Vector<ContainerView *>& containersToRedeploy, bool containersAreDead)
  {
    Vector<uint32_t> spinContainerForGroups;
    spinStateful(coro, spinContainerForGroups, containersToRedeploy, containersAreDead);
  }

  void rollback(void) // if canaries fail... we rollback
  {
    bool preserveRoutableResourceLeases = false;
    if (previous && previous->plan.config.deploymentID() == plan.config.deploymentID())
    {
      // Vertical respins keep the same deployment identity and its routable resource leases.
      preserveRoutableResourceLeases = true;
    }

    thisBrain->deploymentFailed(
        this,
        plan.config.applicationID,
        plan.config.deploymentID(),
        "canaries failed"_ctv,
        generateReport(),
        preserveRoutableResourceLeases);
    thisBrain->spinApplicationFin(this);

    if (auto it = thisBrain->deployments.find(plan.config.deploymentID()); it != thisBrain->deployments.end())
    {
      if (it->second == this)
      {
        thisBrain->deployments.erase(it);
      }
    }

    if (next) // roll forward
    {
      if (previous)
      {
        previous->next = next;
      }
      next->previous = previous;

      next->deploy();
    }
    else if (previous)
    {
      // the fact that previous is now the head deployment via deploymentsByApp, it regains control
      // that is the real rollback
      thisBrain->deploymentsByApp.insert_or_assign(plan.config.applicationID, previous);

      previous->next = nullptr;
      if (previous->state != DeploymentState::running)
      {
        previous->setDeploymentRunning();
      }
    }
    else
    {
      thisBrain->deploymentsByApp.erase(plan.config.applicationID);
    }

    delete this;
  }

  void beginDecommissioningForRollForward(void)
  {
    state = DeploymentState::decommissioning;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    Ring::queueCancelTimeout(&autoscaleTimer);
  }

  // A stateless successor that fails before any of its containers became
  // healthy never took over from its predecessor. Return the predecessor to
  // running at once rather than leaving it decommissioning behind a
  // deployment that will never roll forward, so it autoscales and replaces
  // its own failed replicas again. The failed successor stays linked ahead of
  // it, reported as failed, until retention retires it
  // (retireFailedDeploymentAfterRetention); isDecommissioning() never treats
  // a failed successor as one to roll forward to.
  void restorePredecessorAfterFailedSuccessor(void)
  {
    if (plan.config.type != ApplicationType::stateless || state != DeploymentState::failed || previous == nullptr ||
        previous->next != this || previous->state != DeploymentState::decommissioning || nHealthy() != 0 ||
        previous->plan.config.deploymentID() == plan.config.deploymentID()) return;
    if (previous->setDeploymentRunning()) previous->replaceReplicasLostWhileDecommissioning();
  }

  // A decommissioning stateless deployment neither replaces a replica that
  // fails without restart nor releases its deployed count. Returned to
  // running (restorePredecessorAfterFailedSuccessor), it recounts its live
  // replicas and closes any shortfall through ordinary placement, as a
  // running deployment does when one of its replicas fails.
  void replaceReplicasLostWhileDecommissioning(void)
  {
    if (plan.isStateful || state != DeploymentState::running) return;
    uint32_t liveBase = 0, liveSurge = 0;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->deploymentID != plan.config.deploymentID()) continue;
      switch (container->state)
      {
        case ContainerState::none:
        case ContainerState::aboutToDestroy:
        case ContainerState::destroying:
        case ContainerState::destroyed: continue;
        default: break;
      }
      if (container->lifetime == ApplicationLifetime::base) liveBase += 1;
      else if (container->lifetime == ApplicationLifetime::surge) liveSurge += 1;
    }
    nDeployedBase = std::min(nDeployedBase, liveBase);
    nDeployedSurge = std::min(nDeployedSurge, liveSurge);
    if (nDeployed() >= nTarget()) return;
    basics_log("restored predecessor replaces replicas lost while decommissioning deploymentID=%llu deployed=%u target=%u\n",
               (unsigned long long)plan.config.deploymentID(), unsigned(nDeployed()), unsigned(nTarget()));
    architect(nullptr, false, false, false);
    if (toSchedule.size() > 0)
    {
      schedule(nullptr);
    }
  }

  bool setDeploymentRunning(void)
  {
    // A constructive stateful successor can be healthy while its predecessor
    // still owns live processes. Keep the old plan and view until normal
    // Neuron kill acknowledgements have drained.
    if (plan.isStateful && previous)
    {
      const uint64_t predecessorID = previous->plan.config.deploymentID();
      const bool waitingForPredecessor = std::any_of(
          waitingOnContainers.begin(), waitingOnContainers.end(),
          [predecessorID](const auto& wait) {
            return wait.first != nullptr && wait.first->deploymentID == predecessorID;
          });
      if (!previous->containers.empty() || waitingForPredecessor)
      {
        basics_log("stateful successor still owns predecessor containers successor=%llu predecessor=%llu live=%llu waiting=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (unsigned long long)predecessorID,
                   (unsigned long long)previous->containers.size(),
                   unsigned(waitingForPredecessor));
        return false;
      }
    }
    state = DeploymentState::running;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    if (plan.config.type == ApplicationType::task)
    {
      return true;
    }
    if (thisBrain != nullptr) thisBrain->noteDeploymentServed(plan.config.deploymentID());
    autoscaleTimer.setTimeoutSeconds(configuredAutoscalePeriodSeconds());
    autoscaleTimer.dispatcher = this;
    autoscaleTimer.flags = uint64_t(DeploymentTimeoutFlags::autoscale);
    Ring::queueTimeout(&autoscaleTimer);
    autoscaleTrace("autoscale arm deploymentID=%llu seconds=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (unsigned long long)configuredAutoscalePeriodSeconds());

    if (previous)
    {
      bool sameDeploymentID = (previous->plan.config.deploymentID() == plan.config.deploymentID());
      if (sameDeploymentID == false)
      {
        // A deferred resize held by the replaced version is not carried
        // over: the successor's own plan and scalers decide. Drop the record
        // so no persisted intent outlives its deployment.
        previous->clearDeferredStatefulScaleIntent();
        thisBrain->releaseRoutableResourceLeasesForDeployment(previous->plan.config.deploymentID());
        thisBrain->queueBrainReplication(BrainTopic::cullDeployment, previous->plan.config.deploymentID());
        ContainerStore::destroy(previous->plan.config.deploymentID());
      }

      delete previous;
      previous = nullptr;
    }

    dispatchDeferredStatefulScaleIntent();
    return true;
  }

  void consumeSchedulingExecution(void)
  {
    CoroutineStack *execution = schedulingStack.execution;
    if (execution == nullptr)
    {
      return;
    }

    consumingSchedulingExecution = true;
    execution->co_consume();
    consumingSchedulingExecution = false;

    if (schedulingStack.execution == nullptr && retiredSchedulingExecution == execution)
    {
      delete retiredSchedulingExecution;
      retiredSchedulingExecution = nullptr;
    }

    // A cancelled deployment can be unlinked only after the scheduler frame
    // which consumed this callback has retired.  Notify Brain at that point;
    // the callback itself may still be using this deployment.
    if (operatorCancellationOwnsTransition &&
        containers.empty() && waitingOnContainers.empty() &&
        schedulingStack.execution == nullptr && retiredSchedulingExecution == nullptr &&
        consumingSchedulingExecution == false)
    {
      thisBrain->operatorCancellationContainersTerminated(this);
    }
  }

  void completeCompactionTicketWork(CompactionTicket *ticket)
  {
    if (ticket == nullptr)
    {
      return;
    }

    auto it = ticket->pendingCompactions.find(this);
    if (it == ticket->pendingCompactions.end())
    {
      return;
    }

    if (--it->second > 0)
    {
      return;
    }

    ticket->pendingCompactions.erase(it);
    if (ticket->pendingCompactions.size() > 0)
    {
      return;
    }

    ApplicationDeployment *orchestrator = ticket->orchestrator;
    if (orchestrator == nullptr)
    {
      return;
    }

    if (orchestrator->schedulingStack.execution)
    {
      orchestrator->consumeSchedulingExecution();
    }
    else if (orchestrator->toSchedule.empty() == false)
    {
      orchestrator->schedule(nullptr);
    }
  }

 public:

  // A container is reported healthy before the Brain sends its wormhole
  // opening, so health alone does not make it reachable from outside. Its
  // external routes are applied once every target machine's Switchboard has
  // acknowledged the container's current wormhole revision.
  bool containerWormholeRoutesApplied(const ContainerView *container) const
  {
    if (container == nullptr) return false;
    if (container->switchboardAdmissionWithheld) return false;
    if (plan.wormholes.empty() && container->wormholes.empty()) return true;
    return container->wormholeRuntimeRevision.size() == 64 &&
        container->wormholeRuntimePendingMachines.empty() &&
        container->wormholeRuntimeFailedMachines.empty();
  }

  // Healthy members whose external routes are not yet applied.
  uint32_t nHealthyAwaitingWormholeRoutes(void) const
  {
    uint32_t awaiting = 0;
    for (ContainerView *container : containers)
    {
      if (container != nullptr && container->state == ContainerState::healthy &&
          containerWormholeRoutesApplied(container) == false) awaiting += 1;
    }
    return awaiting;
  }

  // A healthy member this deployment holds a rollout step or its completion
  // for until the member's external routes are applied.
  bool awaitsContainerWormholeRoutes(ContainerView *container) const
  {
    if (container == nullptr || container->state != ContainerState::healthy ||
        containerWormholeRoutesApplied(container)) return false;
    if (auto it = waitingOnContainers.find(container);
        it != waitingOnContainers.end() && it->second == ContainerState::healthy) return true;
    return container->deploymentID == plan.config.deploymentID() &&
        (state == DeploymentState::deploying || state == DeploymentState::canaries ||
         (state == DeploymentState::none && restoredRunningAwaitsWormholeRoutes));
  }

  // Restore running once every healthy member's routes are confirmed.
  void completeRestoredRunning(void)
  {
    if (!restoredRunningAwaitsWormholeRoutes || state != DeploymentState::none ||
        nHealthyAwaitingWormholeRoutes() > 0) return;
    restoredRunningAwaitsWormholeRoutes = false;
    setDeploymentRunning();
    if (isDecommissioning()) rollForward();
  }

  // A member whose routes never apply is failed while the restore waits on
  // it. The deployment had served, so it is restored as running first and
  // the member is then replaced like any running member that cannot return.
  bool releaseRestoredRunningForMemberFailure(void)
  {
    if (!restoredRunningAwaitsWormholeRoutes || state != DeploymentState::none) return false;
    restoredRunningAwaitsWormholeRoutes = false;
    setDeploymentRunning();
    return true;
  }

  void finishRestoredRunningAfterMemberFailure(void)
  {
    if (isDecommissioning()) rollForward();
  }

  void appendUnconfirmedWormholeRoutes(String& message) const
  {
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->state != ContainerState::healthy ||
          containerWormholeRoutesApplied(container)) continue;
      String member = {};
      member.snprintf<"; member {} unconfirmed on machine fragments"_ctv>(inPlaceMemberName(container));
      for (uint32_t fragment : container->wormholeRuntimePendingMachines)
      {
        String one = {};
        one.snprintf<" {itoa}"_ctv>(uint64_t(fragment));
        member.append(one);
      }
      for (uint32_t fragment : container->wormholeRuntimeFailedMachines)
      {
        String one = {};
        one.snprintf<" {itoa}"_ctv>(uint64_t(fragment));
        member.append(one);
      }
      message.append(member);
    }
  }

  // A new rollout cannot claim success without every route. End the
  // rollout, leaving the healthy member alive and its routes owed. A
  // reconnect may reset the router's retries but never this deadline.
  void expireRolloutRouteWait(int64_t nowMs, int64_t limitMs)
  {
    if ((state != DeploymentState::deploying && state != DeploymentState::canaries) ||
        operatorCancellationOwnsTransition || (previous == nullptr &&
        thisBrain->deploymentMayHaveServed(plan.config.deploymentID()))) return;
    for (ContainerView *container : containers)
    {
      if (!awaitsContainerWormholeRoutes(container) || container->wormholeRuntimeAwaitingSinceMs < 0 ||
          nowMs - container->wormholeRuntimeAwaitingSinceMs < limitMs) continue;
      String message = {};
      message.snprintf<"rollout failed after {itoa} ms without confirmed wormhole routes"_ctv>(
          uint64_t(nowMs - container->wormholeRuntimeAwaitingSinceMs));
      appendUnconfirmedWormholeRoutes(message);
      state = DeploymentState::failed;
      stateChangedAtMs = Time::now<TimeResolution::ms>();
      std::fprintf(stderr, "brain deployment %llu: %.*s\n", (unsigned long long)plan.config.deploymentID(),
                   int(message.size()), reinterpret_cast<const char *>(message.data()));
      // The member still owns its endpoints. Retain the leases until its
      // lifecycle owner retires it, even if the missing router reconnects.
      thisBrain->deploymentFailed(this, plan.config.applicationID, plan.config.deploymentID(), message,
                                  generateReport(), true);
      return;
    }
  }

  // A restored deployment has already served. Report any unconfirmed
  // routers and restore running while the missing routes remain owed.
  bool expireRestoredRunningRouteWait(int64_t nowMs, int64_t limitMs)
  {
    if (!restoredRunningAwaitsWormholeRoutes || state != DeploymentState::none ||
        nowMs - restoredRunningAwaitingSinceMs < limitMs) return false;
    String message = {};
    message.snprintf<"restored running after {itoa} ms without confirmed wormhole routes"_ctv>(
        uint64_t(nowMs - restoredRunningAwaitingSinceMs));
    appendUnconfirmedWormholeRoutes(message);
    // Always compiled: an operator-visible failure, not a diagnostic.
    std::fprintf(stderr, "brain deployment wormhole route wait expired deploymentID=%llu: %.*s\n",
                 (unsigned long long)plan.config.deploymentID(), int(message.size()),
                 reinterpret_cast<const char *>(message.data()));
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
    restoredRunningAwaitsWormholeRoutes = false;
    setDeploymentRunning();
    if (isDecommissioning()) rollForward();
    return true;
  }

  // Status for a deployment held on unapplied routes: the count, and each
  // member a machine failed with the machine named.
  void describeHealthyAwaitingWormholeRoutes(String& message) const
  {
    message.snprintf<"{itoa} healthy members await their wormhole routes; the deployment is not complete"_ctv>(
        uint64_t(nHealthyAwaitingWormholeRoutes()));
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->state != ContainerState::healthy ||
          containerWormholeRoutesApplied(container) || container->wormholeRuntimeFailure.empty()) continue;
      String member = {};
      member.snprintf<"; member {}: {}"_ctv>(inPlaceMemberName(container), container->wormholeRuntimeFailure);
      message.append(member);
    }
  }

  // The last wormhole receipt for a healthy container releases whatever was
  // waiting for it to become reachable: a rollout step that retires its
  // predecessor, and the deployment's completion.
  void containerWormholeRoutesSettled(ContainerView *container)
  {
    if (container == nullptr || container->state != ContainerState::healthy ||
        containerWormholeRoutesApplied(container) == false) return;
    handleContainerWaiters(container);
    clearEquivalentHealthyWaiters(container);
    completeDeploymentAwaitingHealth();
    completeRestoredRunning();
  }

 private:

  void handleContainerWaiters(ContainerView *container)
  {
    if (auto it = waitingOnContainers.find(container); it != waitingOnContainers.end())
    {
      if (it->second == ContainerState::healthy &&
          (container->state == ContainerState::destroying || container->state == ContainerState::destroyed) &&
          container->deploymentID == plan.config.deploymentID() &&
          (routineStatefulVersionChange() || inPlaceUpdatedMembers.contains(container->uuid)))
      {
        // A routine successor died before becoming healthy. Resume the
        // executor only so it can fail closed: the refusal now holds every
        // remaining predecessor in service.
        routineStatefulSuccessorFailed = true;
      }
      switch (it->second)
      {
        case ContainerState::healthy: // waiting for container to be healthy
          {
            // A healthy container is not yet serving external clients until
            // its wormhole routes are applied; a predecessor retired before
            // then leaves them with no route at all.
            if (container->state == ContainerState::healthy && containerWormholeRoutesApplied(container) == false)
            {
              break;
            }
            switch (container->state)
            {
              case ContainerState::healthy:
              case ContainerState::destroying:
              case ContainerState::destroyed:
                {
                  // fire
                  waitingOnContainers.erase(it);

                  if (waitingOnContainers.size() == 0)
                  {
                    if (schedulingStack.execution)
                    {
                      consumeSchedulingExecution();
                    }
                    dispatchDeferredStatefulScaleIntent();
                  }
                  break;
                }
              default:
                break; // else wait
            }

            break;
          }
        case ContainerState::destroyed: // waiting for container to be destroyed
          {
            if (container->state == ContainerState::destroyed)
            {
              // fire
              waitingOnContainers.erase(it);

              if (waitingOnContainers.size() == 0)
              {
                if (schedulingStack.execution)
                {
                  consumeSchedulingExecution();
                }
                dispatchDeferredStatefulScaleIntent();
              }
            }

            break;
          }
        default:
          break;
      }
    }
  }

  // A neverShard store keeps one shard group for its lifetime: it grows only
  // vertically, never by adding a group.
  bool statefulHorizontalGrowthRefused(void) const
  {
    return plan.isStateful && plan.stateful.neverShard;
  }

  // The mesh service encoding expresses at most maxStatefulShardGroups groups
  // (services/prodigy.h).  Growth past it is refused outright: the deployment
  // keeps its current groups and no partial or clamped target is recorded.
  bool statefulShardGroupGrowthAdmissible(uint64_t targetShardGroups, const char *path) const
  {
    if (targetShardGroups <= maxStatefulShardGroups) return true;
    basics_log("stateful shard growth refused deploymentID=%llu path=%s shardGroups=%u targetShardGroups=%llu maxShardGroups=%u\n",
               (unsigned long long)plan.config.deploymentID(), path, unsigned(nShardGroups),
               (unsigned long long)targetShardGroups, unsigned(maxStatefulShardGroups));
    return false;
  }

  void calculateTargets(void)
  {
    if (plan.isStateful)
    {
      if (previous)
      {
        nShardGroups = previous->nShardGroups;
        if (nShardGroups == 0)
        {
          // Cold reconstruction has not necessarily recovered the predecessor's
          // counters yet. Derive topology from either owner's materialized
          // runtime inventory; planner-only reservations supply no topology.
          nShardGroups = recoveredStatefulShardGroupCount();
          if (prodigyMaterializedStatefulRecoveryPlansAreCompatible(previous->plan, plan))
            nShardGroups = std::max(nShardGroups, previous->recoveredStatefulShardGroupCount());
        }
      }
      else
      {
        // A promoted head has no predecessor, but it can already own an
        // authenticated horizontally scaled inventory.  Recover that topology
        // before falling back to the one-shard target for a genuinely fresh
        // deployment.
        nShardGroups = recoveredStatefulShardGroupCount();
        if (nShardGroups == 0)
        {
          nShardGroups = 1;
        }
      }

      uint32_t authoritativeGroups = 0;
      if (thisBrain) {
        authoritativeGroups = thisBrain->desiredStatefulShardGroupCount(plan.config.deploymentID());
        if (authoritativeGroups == UINT32_MAX) {
          nShardGroups = nTargetBase = 0;
          state = DeploymentState::failed;
          return;
        }
        nShardGroups = std::max(nShardGroups, authoritativeGroups);
      }
      const uint32_t previousGroups = previous ? std::max(previous->nShardGroups, previous->recoveredStatefulShardGroupCount()) : 0;
      if (!recoveredShardCardinalityValid(std::max(nShardGroups, previousGroups))) {
        nShardGroups = nTargetBase = 0;
        state = DeploymentState::failed;
        return;
      }
      // A fresh stateful application starts at one shard group; a deployed
      // one keeps its existing groups.  Scalers then grow it one group at a
      // time.
      if (!statefulShardGroupGrowthAdmissible(nShardGroups, "calculateTargets")) {
        nShardGroups = nTargetBase = 0;
        state = DeploymentState::failed;
        return;
      }
      nTargetBase = 0;
      for (uint32_t shardGroup = 0; shardGroup < nShardGroups; ++shardGroup)
      {
        nTargetBase += desiredReplicaCountForShardGroup(shardGroup);
      }
    }
    else
    {
      if (previous)
      {
        nTargetBase = previous->nTargetBase;
        nTargetSurge = previous->nTargetSurge;
        adoptStatelessAutoscaleClocks(*previous);
      }
      else
      {
        // A promoted or restarted Brain resumes the replicated autoscaled
        // targets instead of collapsing to the plan's floor.
        (void)restorePersistedStatelessAutoscaleState();
      }

      // this works if no previous also because nTargetBase will be 0
      if (nTargetBase < plan.stateless.nBase)
      {
        uint32_t nDiff = (plan.stateless.nBase - nTargetBase);
        nTargetBase = plan.stateless.nBase;

        if (nTargetSurge > 0)
        {
          if (nTargetSurge < nDiff)
          {
            nTargetSurge = 0;
          }
          else
          {
            nTargetSurge -= nDiff;
          }
        }
      }
    }
  }

public:

  uint32_t recoveredStatefulShardGroupCount(void) const
  {
    uint32_t recovered = 0;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr ||
          container->deploymentID != plan.config.deploymentID() ||
          container->isStateful == false ||
          (container->state != ContainerState::scheduled && container->state != ContainerState::healthy &&
           container->state != ContainerState::crashedRestarting) ||
          container->shardGroup == UINT32_MAX)
      {
        continue;
      }
      recovered = std::max(recovered, container->shardGroup + 1);
    }
    return recovered;
  }

  // A neverShard store that has (or is asked to have) more than one shard
  // group fails closed instead of silently dropping a group.
  bool recoveredShardCardinalityValid(uint32_t proposedGroups) const
  {
    const uint32_t groups = std::max(proposedGroups, recoveredStatefulShardGroupCount());
    if (!statefulShardGroupGrowthAdmissible(groups, "recovery")) return false;
    if (!statefulHorizontalGrowthRefused()) return true;
    return groups <= 1;
  }

  using StatefulWorkerTopologyUpgradePhase = ::StatefulWorkerTopologyUpgradePhase;
  constexpr static uint64_t statefulWorkerTopologyRollbackWindowMs = uint64_t(prodigyBrainStatefulTopologyRollbackWindowSeconds) * 1000ull;

  // Runtime inventory is allowed to be copied only from a stable deployment.
  // In particular, a cold master may briefly have no indexed containers before
  // the authenticated inventory barrier restores them.  Only a neverShard
  // all-master plan fixes its cardinality (one group) as immutable plan
  // authority; use it only to avoid serializing a zero cardinality while there
  // is no topology transition or deferred scale intent.
  uint32_t stableAllMastersRuntimePlanShardGroupFloor(void) const
  {
    if (!plan.isStateful || plan.stateful.writerMode != StatefulWriterMode::allMasters ||
        nShardGroups != 0 || previous != nullptr || next != nullptr ||
        statefulWorkerTopologyUpgradePending ||
        statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::none ||
        statefulDeferredScaleIntentPending())
    {
      return 0;
    }
    // neverShard is itself the immutable one-group declaration.  It is not a
    // missing topology and does not use horizontal scalers to decide its
    // cardinality; preserve it for fixed all-master databases.  Global writers take their separate membership path above.
    if (plan.stateful.neverShard)
    {
      return 1;
    }
    // Scalers have no bounds, so a sharded plan names no fixed cardinality: an
    // elastic base is not a safe replacement for a durable serving decision.
    return 0;
  }

  void applyCommittedPlacementPolicy(const ProdigyDeploymentPlacementPolicy& policy)
  {
    committedEligibleMachineUUIDs = policy.eligibleMachineUUIDs;
  }

  bool hasCommittedPlacementPolicy(void) const
  {
    return committedEligibleMachineUUIDs.empty() == false;
  }

#if PRODIGY_DEBUG
  void debugRollbackForTest(void)
  {
    rollback();
  }
#endif

  bool statefulWorkerTopologyUpgradePendingForAnyShardGroup(void) const
  {
    return (statefulWorkerTopologyUpgradePending && statefulWorkerTopologyLockedShardGroups.empty() == false);
  }

  bool statefulWorkerTopologyUpgradeLocksShardGroup(uint32_t shardGroup) const
  {
    return (statefulWorkerTopologyUpgradePendingForAnyShardGroup() && statefulWorkerTopologyLockedShardGroups.contains(shardGroup));
  }

  int64_t statefulWorkerTopologyUpgradeRollbackDeadlineMs(void) const
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining || statefulWorkerTopologyUpgradePhaseChangedAtMs <= 0)
    {
      return 0;
    }

    const uint64_t phaseChangedAtMs = uint64_t(statefulWorkerTopologyUpgradePhaseChangedAtMs);
    const uint64_t maxInt64 = uint64_t(std::numeric_limits<int64_t>::max());
    const uint64_t rollbackWindowMs = statefulWorkerTopologyUpgradeRollbackWindowMsConfigured();
    if (phaseChangedAtMs > (maxInt64 - rollbackWindowMs))
    {
      return std::numeric_limits<int64_t>::max();
    }

    return int64_t(phaseChangedAtMs + rollbackWindowMs);
  }

  bool statefulWorkerTopologyUpgradeRollbackEligibleAt(int64_t nowMs) const
  {
    if (thisBrain != nullptr && thisBrain->statefulTopologyRetirementStarted(
          plan.config.deploymentID(), statefulWorkerTopologyUpgradeOperationID)) return false;
    const int64_t deadlineMs = statefulWorkerTopologyUpgradeRollbackDeadlineMs();
    return (deadlineMs != 0 && nowMs < deadlineMs);
  }

  bool statefulWorkerTopologyUpgradeRollbackEligible(void) const
  {
    return statefulWorkerTopologyUpgradeRollbackEligibleAt(Time::now<TimeResolution::ms>());
  }

  uint64_t statefulWorkerTopologyUpgradeRollbackWindowMsConfigured(void) const
  {
    const char *value = std::getenv("PRODIGY_STATEFUL_TOPOLOGY_ROLLBACK_WINDOW_SECONDS");
    if (value == nullptr || value[0] == '\0')
    {
      return statefulWorkerTopologyRollbackWindowMs;
    }

    char *end = nullptr;
    unsigned long long seconds = std::strtoull(value, &end, 10);
    if (end == value || *end != '\0')
    {
      return statefulWorkerTopologyRollbackWindowMs;
    }

    constexpr uint64_t maxSeconds = uint64_t(std::numeric_limits<int64_t>::max()) / 1000ull;
    if (uint64_t(seconds) > maxSeconds)
    {
      return uint64_t(std::numeric_limits<int64_t>::max());
    }

    return uint64_t(seconds) * 1000ull;
  }

  void recomputeStatefulBaseTargetFromShardGroups(void)
  {
    nTargetBase = 0;
    for (uint32_t shardGroup = 0; shardGroup < nShardGroups; ++shardGroup)
    {
      nTargetBase += desiredReplicaCountForShardGroup(shardGroup);
    }
  }

  // Only a vertical resize is ever deferred. Horizontal growth is never
  // stored: a held grow step is decided again by the scaler on the tick
  // after its hold clears, so no stored target outlives the decision that
  // produced it.
  bool statefulDeferredScaleIntentPending(void) const
  {
    if (plan.isStateful == false)
    {
      return false;
    }

    // A completed operation can already exceed a deferred growth request.
    return deferredStatefulTargetLogicalCores > 0 &&
           (deferredStatefulTargetLogicalCores > plan.config.nLogicalCores ||
            deferredStatefulTargetMemoryMB > plan.config.memoryMB ||
            deferredStatefulTargetStorageMB > plan.config.storageMB);
  }

  void seedStatefulDeferredScaleIntentFromCurrentState(void)
  {
    if (deferredStatefulTargetLogicalCores == 0)
    {
      deferredStatefulTargetLogicalCores = plan.config.nLogicalCores;
    }

    if (deferredStatefulTargetMemoryMB == 0)
    {
      deferredStatefulTargetMemoryMB = plan.config.memoryMB;
    }

    if (deferredStatefulTargetStorageMB == 0)
    {
      deferredStatefulTargetStorageMB = plan.config.storageMB;
    }
  }

  void requestDeferredStatefulTopologyTarget(uint16_t targetLogicalCores,
                                             uint32_t targetMemoryMB,
                                             uint32_t targetStorageMB)
  {
    if (plan.isStateful == false || targetLogicalCores == 0)
    {
      return;
    }

    // Repeated pressure during bootstrap must not create a second intent
    // for the same bundle or replace a larger one already waiting.
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() &&
        targetLogicalCores <= statefulWorkerTopologyUpgradeTargetLogicalCores &&
        targetMemoryMB <= statefulWorkerTopologyUpgradeTargetMemoryMB &&
        targetStorageMB <= statefulWorkerTopologyUpgradeTargetStorageMB) return;
    seedStatefulDeferredScaleIntentFromCurrentState();
    // An unchanged metric sample must leave the pending authority revision available for peer ACKs.
    if (deferredStatefulTargetLogicalCores == targetLogicalCores &&
        deferredStatefulTargetMemoryMB == targetMemoryMB &&
        deferredStatefulTargetStorageMB == targetStorageMB) return;
    deferredStatefulTargetLogicalCores = targetLogicalCores;
    deferredStatefulTargetMemoryMB = targetMemoryMB;
    deferredStatefulTargetStorageMB = targetStorageMB;
    statefulDeferredScaleIntentUpdatedAtMs = Time::now<TimeResolution::ms>();
    persistDeferredStatefulScaleIntent();
  }

  void applyStatefulWorkerTopologyUpgradeTargetResources(ApplicationConfig& config) const
  {
    if (statefulWorkerTopologyUpgradeTargetLogicalCores == 0)
    {
      return;
    }

    // A shared grant's millicores move with its core count.
    applicationApplyCPUCoreTarget(config, statefulWorkerTopologyUpgradeTargetLogicalCores);
    config.memoryMB = statefulWorkerTopologyUpgradeTargetMemoryMB;
    config.storageMB = statefulWorkerTopologyUpgradeTargetStorageMB;
  }

  ApplicationConfig statefulWorkerTopologyUpgradeTargetConfig(void) const
  {
    ApplicationConfig config = plan.config;
    applyStatefulWorkerTopologyUpgradeTargetResources(config);
    return config;
  }

  ApplicationConfig statefulPlacementConfig(uint32_t topologyEpoch) const
  {
    ApplicationConfig config = plan.config;
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() && topologyEpoch != 0 && topologyEpoch == statefulWorkerTopologyUpgradeTargetEpoch)
    {
      applyStatefulWorkerTopologyUpgradeTargetResources(config);
    }

    return config;
  }

  ApplicationConfig statefulConstructionConfigForShardGroup(uint32_t shardGroup) const
  {
    ApplicationConfig config = plan.config;
    if (statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup))
    {
      applyStatefulWorkerTopologyUpgradeTargetResources(config);
    }

    return config;
  }

  ApplicationConfig resourceConfigForContainer(const ContainerView *container) const
  {
    if (container == nullptr)
    {
      return plan.config;
    }

    if (container->isStateful)
    {
      if (const auto *move = thisBrain ? thisBrain->memberRelocation(container->deploymentID) : nullptr)
      {
        if (container->uuid == move->replacementContainerUUID) return move->targetConfig;
      }
      return statefulPlacementConfig(container->explicitStatefulTopology.topologyEpoch);
    }

    return plan.config;
  }

  void buildPlacementTopologyEpochs(Vector<uint32_t>& placementTopologyEpochs, const Vector<uint32_t>& shardGroups) const
  {
    placementTopologyEpochs.clear();
    placementTopologyEpochs.reserve(shardGroups.size());

    for (uint32_t shardGroup : shardGroups)
    {
      placementTopologyEpochs.push_back(statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) ? statefulWorkerTopologyUpgradeTargetEpoch : 0);
    }
  }

  uint32_t placementTopologyEpochForIndex(const MachineTicket *ticket, uint32_t index) const
  {
    if (ticket == nullptr || index >= ticket->placementTopologyEpochs.size())
    {
      return 0;
    }

    return ticket->placementTopologyEpochs[index];
  }

  uint32_t desiredReplicaCountForShardGroup(uint32_t shardGroup) const
  {
    uint32_t replicas = 0;
    if (thisBrain && thisBrain->desiredStatefulReplicaCount(plan.config.deploymentID(), shardGroup, replicas)) return replicas;
    bool keepBlueAndGreen = (statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) && statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::greenBootstrap);
    return statefulShardGroupReplicaCount * (keepBlueAndGreen ? 2u : 1u);
  }

  uint32_t maxReplicasPerRackForShardGroup(uint32_t shardGroup, bool greenBootstrap = false) const
  {
    return uint32_t(greenBootstrap || statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) ? 2 : 1);
  }

  uint32_t replicaCountForShardGroupOnRack(uint32_t shardGroup, Rack *rack)
  {
    if (rack == nullptr)
    {
      return 0;
    }

    uint32_t count = 0;
    containersByShardGroup.forEntries(shardGroup, [&](ContainerView *container) {
      if (container && container->machine && container->state != ContainerState::destroyed &&
          container->machine->rack == rack) ++count;
    });
    if (count == 0 && racksByShardGroup.hasEntryFor(shardGroup, rack)) return 1;

    return count;
  }

  bool canPlaceReplicaForShardGroupOnRack(uint32_t shardGroup, Rack *rack)
  {
    return (replicaCountForShardGroupOnRack(shardGroup, rack) < maxReplicasPerRackForShardGroup(shardGroup));
  }

  // Never two members of one (application, shard group) on one machine. Every
  // stateful placement decision asks this before it takes a machine. A member
  // counts while it is not destroyed, whichever live version owns it:
  //   - any version's container indexed on the machine, which covers
  //     predecessors, successors, in-place members before and after adoption,
  //     blue and green topology members, and planned placements;
  //   - any version's container that still names the machine but has left its
  //     index, such as a held member of a missing or drained machine;
  //   - a machine claim of any version that has not arrived yet, including a
  //     claim detached while its batch is being consumed, and the claim the
  //     caller is still building (pendingClaim).
  // `excluding` is only ever the member being replaced, and only once that
  // member can no longer run beside its replacement.
  bool machineHostsLiveShardGroupMember(Machine *machine, uint32_t shardGroup,
                                        const ContainerView *excluding = nullptr,
                                        const Machine::Claim *pendingClaim = nullptr) const
  {
    if (machine == nullptr)
    {
      return false;
    }

    const uint16_t applicationID = plan.config.applicationID;
    auto liveMember = [&](const ContainerView *container) -> bool {
      return container != nullptr && container != excluding && container->shardGroup == shardGroup &&
          container->state != ContainerState::destroyed;
    };

    for (const auto& [deploymentID, indexed] : machine->containersByDeploymentID)
    {
      if (uint16_t(deploymentID >> 48) != applicationID)
      {
        continue;
      }

      for (const ContainerView *container : indexed)
      {
        if (liveMember(container))
        {
          return true;
        }
      }
    }

    auto versionHostsMember = [&](const ApplicationDeployment *version) -> bool {
      if (version == nullptr || version->plan.config.applicationID != applicationID)
      {
        return false;
      }

      for (const ContainerView *container : version->containers)
      {
        if (liveMember(container) && container->machine == machine)
        {
          return true;
        }
      }

      return false;
    };

    for (const ApplicationDeployment *version = this; version != nullptr; version = version->previous)
    {
      if (versionHostsMember(version)) return true;
    }
    for (const ApplicationDeployment *version = next; version != nullptr; version = version->next)
    {
      if (versionHostsMember(version)) return true;
    }
    if (thisBrain != nullptr)
    {
      for (const auto& [deploymentID, version] : thisBrain->deployments)
      {
        if (uint16_t(deploymentID >> 48) == applicationID && versionHostsMember(version)) return true;
      }
    }

    auto claimHoldsGroup = [&](const Machine::Claim& claim) -> bool {
      return std::find(claim.shardGroups.begin(), claim.shardGroups.end(), shardGroup) != claim.shardGroups.end();
    };

    auto claimOfApplicationHoldsGroup = [&](const Machine::Claim& claim) -> bool {
      return claim.ticket != nullptr && claim.ticket->deployment != nullptr &&
          claim.ticket->deployment->plan.config.applicationID == applicationID && claimHoldsGroup(claim);
    };

    for (const Machine::Claim& claim : machine->claims)
    {
      if (claimOfApplicationHoldsGroup(claim))
      {
        return true;
      }
    }

    // Claims detached for consumption have not all placed their members yet.
    if (thisBrain != nullptr)
    {
      for (const ResumingMachineClaims *resuming : thisBrain->resumingMachineClaims)
      {
        if (resuming->machine != machine)
        {
          continue;
        }

        for (uint32_t index = resuming->next; index < resuming->claims->size(); ++index)
        {
          if (claimOfApplicationHoldsGroup((*resuming->claims)[index]))
          {
            return true;
          }
        }
      }
    }

    return pendingClaim != nullptr && claimHoldsGroup(*pendingClaim);
  }

  DataStrategy topologyUpgradeConstructionDataStrategy(uint32_t shardGroup) const
  {
    if (plan.stateful.writerMode == StatefulWriterMode::allMasters && prodigyGraphDeploymentPlanCanonical(plan, false))
    {
      return architectedStatefulConstructionDataStrategy(shardGroup);
    }
    return statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) ? DataStrategy::seeding : DataStrategy::sharding;
  }

  bool statefulSeedSourceAvailable(uint32_t shardGroup) const
  {
    return std::any_of(containers.begin(), containers.end(), [&](const ContainerView *container) {
      return container && !container->processLost && !container->recoveryHeld &&
          container->deploymentID == plan.config.deploymentID() && container->isStateful &&
          container->shardGroup == shardGroup && container->lifetime == ApplicationLifetime::base &&
          container->state == ContainerState::healthy && container->runtimeReady;
    });
  }

  bool canonicalGraphSeedSourceAvailable(uint32_t shardGroup) const
  {
    return plan.stateful.writerMode == StatefulWriterMode::allMasters &&
        prodigyGraphDeploymentPlanCanonical(plan, false) && statefulSeedSourceAvailable(shardGroup);
  }

  DataStrategy architectedStatefulConstructionDataStrategy(uint32_t shardGroup) const
  {
    if (statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup))
    {
      return DataStrategy::seeding;
    }

    if (previous)
    {
      return DataStrategy::seeding;
    }

    // All-masters graphs have no single holder. A missing slot in an
    // established graph must subscribe to its surviving same-deployment
    // seeders before receiving the ordinary client role at health.
    if (plan.stateful.writerMode == StatefulWriterMode::allMasters &&
        prodigyGraphDeploymentPlanCanonical(plan, false) &&
        (state == DeploymentState::running || canonicalGraphSeedSourceAvailable(shardGroup)))
    {
      return DataStrategy::seeding;
    }

    // Every live base member can seed, even before a durable single
    // holder is chosen. A stale holder alone cannot authorize a seed.
    if (statefulSeedSourceAvailable(shardGroup))
    {
      return DataStrategy::seeding;
    }
    return DataStrategy::genesis;
  }

  // topologyEpoch is the cohort generation Prodigy owns. Only a green cohort
  // takes a new one; a core step in place never changes it. The epoch the
  // live serving members share, or 0 when none records one.
  uint32_t statefulServingEpoch(void) const
  {
    for (const ContainerView *container : containers)
    {
      if (container == nullptr || !container->isStateful || container->state == ContainerState::destroyed) continue;
      const StatefulTopology& topology = container->explicitStatefulTopology;
      if (topology.operationID == 0 && topology.topologyEpoch != 0 && prodigyStatefulTopologyServesClients(topology))
        return topology.topologyEpoch;
    }
    return 0;
  }

  // A launch records the member's topology, so a later core step leaves it as
  // launched. A member joining a store (replacement, reseed target, new
  // group) takes the epoch its serving members share; a store's first launch
  // takes the default. The worker count is filled from the member's own
  // grant only because the launch frame carries the field: the database
  // decides its workers, and Prodigy never reads the field back.
  void pinStatefulLaunchTopology(ContainerView *container, const ApplicationConfig& config)
  {
    if (container == nullptr || !container->isStateful || container->explicitStatefulTopology.configured()) return;
    StatefulTopology topology = {};
    if (const uint32_t epoch = statefulServingEpoch())
    {
      topology.topologyEpoch = epoch;
      topology.sourceEpoch = epoch;
      topology.targetEpoch = epoch;
    }
    prodigyPopulateDefaultStatefulTopology(topology, container->shardGroup, config);
    container->explicitStatefulTopology = topology;
  }

  // Before a core step changes plan.config, record each live member's
  // topology as launched; the default would otherwise follow the new cores.
  void pinStatefulTopologies(void)
  {
    for (ContainerView *container : containers)
    {
      if (container == nullptr || !container->isStateful || container->state == ContainerState::destroyed ||
          container->explicitStatefulTopology.configured()) continue;
      container->explicitStatefulTopology = container->effectiveStatefulTopology(plan);
    }
  }

  // The source epoch is the cohort generation the locked groups' serving
  // members share. A member's worker count is the database's own and may
  // have grown live, so it does not select the epoch. fallbackEpoch is the
  // default a launch assigns when no serving member records one.
  uint32_t currentServingStatefulTopologyEpochForLockedShardGroups(uint32_t fallbackEpoch) const
  {
    uint32_t sourceEpoch = 0;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->isStateful == false || container->state == ContainerState::destroyed || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false)
      {
        continue;
      }

      StatefulTopology topology = container->effectiveStatefulTopology(plan);
      if (topology.topologyEpoch == 0 || prodigyStatefulTopologyServesClients(topology) == false)
      {
        continue;
      }

      if (sourceEpoch == 0)
      {
        sourceEpoch = topology.topologyEpoch;
      }
      else if (sourceEpoch != topology.topologyEpoch)
      {
        return fallbackEpoch;
      }
    }

    return (sourceEpoch == 0) ? fallbackEpoch : sourceEpoch;
  }

  enum class TopologyFit { ready, pending, shortfall };

  static bool currentPlacementInventory(Machine *machine)
  {
    if (!machine || !machine->uuid || !machine->rack || !machine->rack->uuid ||
        !machine->rack->machines.contains(machine) || !machine->hasCurrentStorageInventory()) return false;
    auto rack = thisBrain->racks.find(machine->rack->uuid);
    return rack != thisBrain->racks.end() && rack->second == machine->rack;
  }

  bool completePlacementInventory() const
  {
    if (thisBrain->machines.empty()) return false;
    bytell_hash_set<uint128_t> observed;
    for (Machine *machine : thisBrain->machines)
    {
      if (!machine || !machine->uuid) return false;
      if (!committedEligibleMachineUUIDs.empty() &&
          !std::binary_search(committedEligibleMachineUUIDs.begin(), committedEligibleMachineUUIDs.end(), machine->uuid)) continue;
      if (!observed.insert(machine->uuid).second) return false;
      if (machine->lifetime != MachineLifetime::spot &&
          (!currentPlacementInventory(machine) || !prodigyMachineReadyForScheduling(machine))) return false;
    }
    return committedEligibleMachineUUIDs.empty() || observed.size() == committedEligibleMachineUUIDs.size();
  }

  struct StatefulPlacement { Machine *machine; uint32_t group; };

  struct PlacementHost {
    Machine *machine;
    uint32_t slots, eligibleGroups;
    Vector<uint32_t> retained = {};
  };

  // Count complete green members, never just the delta from blue. The same
  // machine can serve other groups, but its free slots and pools are shared.
  TopologyFit selectTopologyPlacements(const ApplicationConfig& target, const Vector<uint32_t>& groups,
                                       Vector<StatefulPlacement>& selected, String *reason = nullptr)
  {
    auto pending = [&](std::string_view why) {
      if (reason)
      {
        String text = {};
        text.assign(why);
        reason->snprintf<"pending: {}"_ctv>(text);
      }
      return TopologyFit::pending;
    };
    if (!thisBrain || !thisBrain->statefulServingRecoveryReady()) return pending("stateful serving recovery is not ready");
    if (thisBrain->deploymentLaunchFenced(plan.config.deploymentID())) return pending("the deployment's launches are fenced");
    if (thisBrain->memberRelocation(plan.config.deploymentID())) return pending("a member relocation is in flight");
    if (!completePlacementInventory()) return pending("the machines' placement inventory is incomplete");

    Vector<PlacementHost> hosts;
    bytell_hash_set<Machine *> visited;
    bytell_hash_map<Machine *, MachineResourcesDelta> deltas;
    bool surge = false;
    auto available = gatherMachinesForScheduling(nullptr, surge, deltas, false, false);
    while (available.hasValue() || available.advance())
    {
      auto [machine, ticket] = available.value();
      available.clearValue();
      if (ticket || !machine || machine->lifetime == MachineLifetime::spot ||
          !thisBrain->machines.contains(machine) || !currentPlacementInventory(machine)) continue;
      if (!visited.insert(machine).second) return pending("the machine scan revisited a machine");
      const uint32_t slots = nFitOnMachine(this, machine, nShardGroups, noResourceDelta, &target, false, false);
      if (!slots) continue;
      hosts.push_back({machine, slots, 0});
    }
    if (available.blocked()) return pending("the machine scan is blocked");

    const TopologyFit fit = matchStatefulPlacements(hosts, groups, selected, true, 0, 0, reason);
    if (fit == TopologyFit::shortfall && reason)
    {
      String detail = {};
      detail.snprintf<"{}; {itoa} of {itoa} schedulable machines have room for a member at the target size"_ctv>(
          *reason, uint64_t(hosts.size()), uint64_t(visited.size()));
      reason->assign(detail);
    }
    return fit;
  }

  // A green member may share a machine with a blue member of its group only
  // when the machine holds exactly that one member, and it is blue: never two
  // green or two blue of one group on a machine.
  bool machineHoldsExactlyOneBlueOfShardGroup(Machine *machine, uint32_t shardGroup)
  {
    if (machine == nullptr) return false;
    const uint16_t applicationID = plan.config.applicationID;
    bytell_hash_set<const ContainerView *> members;
    auto take = [&](const ContainerView *container, bool checkMachine) {
      if (container != nullptr && container->shardGroup == shardGroup && container->state != ContainerState::destroyed &&
          (!checkMachine || container->machine == machine)) members.insert(container);
    };
    for (const auto& [deploymentID, indexed] : machine->containersByDeploymentID)
      if (uint16_t(deploymentID >> 48) == applicationID)
        for (const ContainerView *container : indexed) take(container, false);
    auto takeVersion = [&](const ApplicationDeployment *version) {
      if (version == nullptr || version->plan.config.applicationID != applicationID) return;
      for (const ContainerView *container : version->containers) take(container, true);
    };
    for (const ApplicationDeployment *version = this; version != nullptr; version = version->previous) takeVersion(version);
    for (const ApplicationDeployment *version = next; version != nullptr; version = version->next) takeVersion(version);
    if (thisBrain != nullptr)
      for (const auto& [deploymentID, version] : thisBrain->deployments)
        if (uint16_t(deploymentID >> 48) == applicationID) takeVersion(version);
    if (members.size() != 1) return false;
    // Before an upgrade is armed every member is blue.
    return statefulWorkerTopologyUpgradeOperationID == 0 ||
        !containerUsesStatefulWorkerTopologyUpgradeTarget(*members.begin());
  }

  ContainerView *memberOnMachineForGroup(Machine *machine, uint32_t group)
  {
    ContainerView *found = nullptr;
    containersByShardGroup.forEntries(group, [&](ContainerView *member) {
      if (member && member->machine == machine) found = member;
    });
    return found;
  }

  TopologyFit matchStatefulPlacements(Vector<PlacementHost>& hosts, const Vector<uint32_t>& groups,
                                       Vector<StatefulPlacement>& result, bool greenBootstrap,
                                       uint32_t freshMachines = 0, uint32_t membersPerMachine = 0,
                                       String *reason = nullptr)
  {
    using Host = PlacementHost;
    struct Assignment { Host *host; uint32_t group; };
    Vector<Assignment> selected;
    auto complete = [&] {
      for (auto [host, group] : selected) result.push_back({host->machine, group});
      return TopologyFit::ready;
    };
    const uint64_t freshSlots = uint64_t(freshMachines) * membersPerMachine;
    struct Need { uint32_t group, count; Vector<Host *> choices; uint32_t residual = 0; };
    Vector<Need> needs;
    for (uint32_t group : groups)
    {
      if (needs.empty() || needs.back().group != group) needs.push_back({group, 0, {}});
      ++needs.back().count;
    }
    // A retained slot can only be exchanged for another live member
    // of its own machine. It never contributes fresh capacity.
    for (auto& host : hosts)
    {
      // Pricing can choose survivors freely. An unused local slot can
      // always keep one more of its own originals instead of moving it.
      if (freshMachines && !host.retained.empty()) host.slots = host.retained.size();
      else for (uint32_t group : host.retained) selected.push_back({&host, group});
    }
    for (auto& need : needs)
    {
      uint32_t hostingLiveMember = 0, atRackCap = 0;
      Vector<Host *> besideBlue = {};
      Vector<Rack *> freeSlots = {};
      for (auto& host : hosts)
      {
        if (!host.retained.empty())
        {
          if (!memberOnMachineForGroup(host.machine, need.group)) continue;
          if (!freshMachines && std::binary_search(host.retained.begin(), host.retained.end(), need.group))
            --need.count;
        }
        else if (machineHostsLiveShardGroupMember(host.machine, need.group))
        {
          ++hostingLiveMember;
          if (greenBootstrap && machineHoldsExactlyOneBlueOfShardGroup(host.machine, need.group) &&
              replicaCountForShardGroupOnRack(need.group, host.machine->rack) <
                  maxReplicasPerRackForShardGroup(need.group, greenBootstrap))
            besideBlue.push_back(&host);
          continue;
        }
        else
        {
          Rack *rack = host.machine->rack;
          const uint32_t used = replicaCountForShardGroupOnRack(need.group, rack);
          const uint32_t limit = maxReplicasPerRackForShardGroup(need.group, greenBootstrap);
          if (used >= limit)
          {
            ++atRackCap;
            continue;
          }
          // Keep every free choice for reassignment, but count only as many
          // as this rack can actually accept when deciding whether to share.
          if (greenBootstrap && freeSlots.size() < need.count &&
              used + std::count(freeSlots.begin(), freeSlots.end(), rack) < limit)
            freeSlots.push_back(rack);
        }
        need.choices.push_back(&host);
        ++host.eligibleGroups;
      }
      // A green member goes beside a blue one only for the members the free
      // machines cannot take. Free machines come first in the choice order,
      // so each placement prefers one; the rack cap still applies below.
      uint32_t sharing = 0;
      if (freeSlots.size() < need.count)
        for (Host *host : besideBlue)
        {
          need.choices.push_back(host);
          ++host->eligibleGroups;
          ++sharing;
        }
      // In a sizing probe, fresh machines have distinct racks and a
      // common shape. First satisfy every group that cannot fit on them
      // alone. No fresh slot is returned as a physical placement.
      need.residual = std::min(need.count, freshMachines);
      need.count -= need.residual;
      if (need.choices.size() < need.count)
      {
        if (reason)
          reason->snprintf<"shortfall: shard group {itoa} has {itoa} eligible machines for {itoa} members; {itoa} host a live member of the group ({itoa} could take one beside a single blue member) and {itoa} are at the group's rack cap"_ctv>(
              need.group, uint64_t(need.choices.size()), need.count, hostingLiveMember, sharing, atRackCap);
        return TopologyFit::shortfall;
      }
    }
    uint64_t capacity = selected.size();
    for (auto& host : hosts) capacity += std::min(host.slots, host.eligibleGroups);
    if (capacity + freshSlots < groups.size())
    {
      if (reason)
        reason->snprintf<"shortfall: the eligible machines have {itoa} slots for {itoa} members"_ctv>(
            uint64_t(capacity + freshSlots), uint64_t(groups.size()));
      return TopologyFit::shortfall;
    }

    // Keep the scheduler's order for groups with equal slack.
    std::stable_sort(needs.begin(), needs.end(), [](const Need& a, const Need& b) {
      return a.choices.size() - a.count < b.choices.size() - b.count;
    });
    for (auto& need : needs)
    {
      if (!need.count) continue;
      bool contested = false;
      size_t first = selected.size();
      for (Host *host : need.choices)
      {
        if (!host->slots) { contested = true; continue; }
        Rack *rack = host->machine->rack;
        const auto staged = std::count_if(selected.begin() + first, selected.end(),
                                         [rack](auto p) { return p.host->retained.empty() && p.host->machine->rack == rack; });
        if (host->retained.empty() && replicaCountForShardGroupOnRack(need.group, rack) + staged >=
            maxReplicasPerRackForShardGroup(need.group, greenBootstrap)) continue;
        selected.push_back({host, need.group});
        --host->slots;
        if (!--need.count) break;
      }
      if (need.count && !contested)
      {
        if (reason)
          reason->snprintf<"shortfall: shard group {itoa} cannot place {itoa} members within its rack cap"_ctv>(need.group, need.count);
        return TopologyFit::shortfall;
      }
    }
    if (selected.size() == groups.size()) return complete();

    // A full host can lend a slot if one of its tentative occupants can
    // move. Search only the residual choices of this proposal. Never move
    // live members, retained targets or claims.
    bytell_hash_map<uint32_t, const Need *> byGroup;
    bytell_hash_map<uint32_t, Vector<size_t>> placed;
    for (const Need& need : needs) byGroup.emplace(need.group, &need);
    for (size_t i = 0; i < selected.size(); ++i) placed[selected[i].group].push_back(i);

    auto augment = [&](uint32_t group) {
      const size_t root = selected.size();
      bytell_hash_map<Host *, Vector<size_t>> occupants;
      for (size_t i = 0; i < root; ++i) occupants[selected[i].host].push_back(i);
      Vector<size_t> previous(root);
      Vector<size_t> queue = {root};
      bytell_hash_set<Host *> visited;
      for (size_t head = 0; head < queue.size(); ++head)
      {
        const size_t from = queue[head];
        const uint32_t moving = from == root ? group : selected[from].group;
        for (Host *host : byGroup.at(moving)->choices)
        {
          Machine *machine = host->machine;
          if (visited.contains(host)) continue;
          // Contract the group-to-rack step: replacing 'from' can reuse
          // its own rack slot, or enter another rack with spare capacity.
          uint32_t used = replicaCountForShardGroupOnRack(moving, machine->rack);
          bool duplicate = false;
          for (const size_t index : placed[moving])
          {
            if (index == from) continue;
            Host *other = selected[index].host;
            duplicate |= other == host;
            if (other->retained.empty() && other->machine->rack == machine->rack) ++used;
          }
          if (duplicate || (host->retained.empty() &&
              used >= maxReplicasPerRackForShardGroup(moving, greenBootstrap))) continue;
          visited.insert(host);
          if (host->slots)
          {
            // A shortest path uses at most one free rack slot per group.
            // Any later such entry would have been reachable directly.
            --host->slots;
            for (size_t i = from; i != root; i = previous[i])
              std::swap(host, selected[i].host);
            placed[group].push_back(root);
            selected.push_back({host, group});
            return true;
          }
          for (const size_t index : occupants[host])
          {
            previous[index] = from;
            queue.push_back(index);
          }
        }
      }
      return false;
    };
    for (const Need& need : needs)
      for (uint32_t i = 0; i < need.count; ++i)
        if (!augment(need.group))
        {
          if (reason)
            reason->snprintf<"shortfall: no reassignment frees a slot for shard group {itoa}"_ctv>(need.group);
          return TopologyFit::shortfall;
        }
    if (!freshMachines) return complete();

    // Reduce the total deficit without decreasing any group's matched
    // count. The rest fit by cyclic assignment across fresh machines:
    // at most one per group per machine, and at most the priced width.
    for (const Need& need : needs)
    {
      if (selected.size() + freshSlots >= groups.size()) return TopologyFit::ready;
      for (uint32_t i = 0; i < need.residual; ++i)
        if (!augment(need.group)) break;
    }
    return selected.size() + freshSlots >= groups.size() ? TopologyFit::ready : TopologyFit::shortfall;
  }

  TopologyFit tryArmStatefulTopology(const ApplicationConfig& target, String *reason = nullptr)
  {
    auto pending = [&](std::string_view why) {
      if (reason)
      {
        String text = {};
        text.assign(why);
        reason->snprintf<"pending: {}"_ctv>(text);
      }
      return TopologyFit::pending;
    };
    if (!thisBrain) return pending("no Brain");
    if (!thisBrain->statefulTopologyRetirementActivationEnabled())
      return pending(thisBrain->statefulTopologyRetirementActivationBlocker());
    if (!thisBrain->statefulServingRecoveryReady()) return pending("stateful serving recovery is not ready");
    if (!nShardGroups || nShardGroups > maxStatefulShardGroups) return pending("the shard group count is unknown or out of range");
    if (statefulScaleIntentOwnedBySuccessor()) return pending("a successor deployment owns the scale intent");
    String growth = {};
    if (!statefulShardGroupGrowthReady(&growth)) return pending(std::string_view(reinterpret_cast<const char *>(growth.data()), growth.size()));
    if (!verticalResizeUnobservedMembers.empty()) return pending("a vertical resize is waiting for members to report");
    if (const ContainerView *held = recoveryHeldMember())
    {
      (void)heldMemberBlocks(std::string_view("topology arming"));
      String uuid = {};
      uuid.assignItoh(held->uuid);
      String why = {};
      why.snprintf<"held member {}: {}"_ctv>(uuid, held->recoveryHeldReason);
      return pending(std::string_view(reinterpret_cast<const char *>(why.data()), why.size()));
    }
    Vector<uint32_t> groups;
    for (uint32_t group = 0; group < nShardGroups; ++group)
      for (uint32_t i = 0; i < statefulShardGroupReplicaCount; ++i) groups.push_back(group);
    Vector<StatefulPlacement> selected;
    const auto fit = selectTopologyPlacements(target, groups, selected, reason);
    if (fit == TopologyFit::ready)
      armStatefulWorkerTopologyUpgrade(prodigyStatefulWorkerCountForLogicalCores(plan.config.nLogicalCores),
          prodigyStatefulWorkerCountForLogicalCores(target.nLogicalCores), uint16_t(target.nLogicalCores),
          target.memoryMB, target.storageMB);
    return fit;
  }

  void armStatefulWorkerTopologyUpgrade(uint32_t sourceWorkerCount,
                                        uint32_t targetWorkerCount,
                                        uint16_t targetLogicalCores,
                                        uint32_t targetMemoryMB,
                                        uint32_t targetStorageMB)
  {
    statefulWorkerTopologyUpgradePending = true;
    statefulWorkerTopologyUpgradePhase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
    statefulWorkerTopologyUpgradePhaseChangedAtMs = Time::now<TimeResolution::ms>();
    statefulWorkerTopologyUpgradeOperationID = generateTopologyUpgradeOperationID();
    statefulWorkerTopologyUpgradeSourceWorkerCount = sourceWorkerCount;
    statefulWorkerTopologyUpgradeTargetWorkerCount = targetWorkerCount;
    statefulWorkerTopologyUpgradeTargetLogicalCores = targetLogicalCores;
    statefulWorkerTopologyUpgradeTargetMemoryMB = targetMemoryMB;
    statefulWorkerTopologyUpgradeTargetStorageMB = targetStorageMB;
    statefulWorkerTopologyLockedShardGroups.clear();
    cancelStatefulWorkerTopologyUpgradeRollbackTimer();

    for (uint32_t shardGroup = 0; shardGroup < nShardGroups; ++shardGroup)
    {
      statefulWorkerTopologyLockedShardGroups.insert(shardGroup);
    }

    statefulWorkerTopologyUpgradeSourceEpoch = currentServingStatefulTopologyEpochForLockedShardGroups(sourceWorkerCount);
    statefulWorkerTopologyUpgradeTargetEpoch = generateDistinctTopologyUpgradeEpoch(statefulWorkerTopologyUpgradeSourceEpoch);

    autoscaleTrace("stateful topology upgrade arm deploymentID=%llu cores=%u->%u workers=%u->%u sourceEpoch=%u targetEpoch=%u lockedGroups=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.config.nLogicalCores),
                   unsigned(targetLogicalCores),
                   unsigned(sourceWorkerCount),
                   unsigned(targetWorkerCount),
                   unsigned(statefulWorkerTopologyUpgradeSourceEpoch),
                   unsigned(statefulWorkerTopologyUpgradeTargetEpoch),
                   unsigned(statefulWorkerTopologyLockedShardGroups.size()));

    persistStatefulWorkerTopologyUpgradeOperation();
    restartStatefulWorkerTopologyGreenBootstrapWatch(statefulWorkerTopologyUpgradePhaseChangedAtMs);
    resumeStatefulTopologyRetirement();
  }

  void startStatefulWorkerTopologyUpgradeTargets(void)
  {
    if (statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::greenBootstrap ||
        thisBrain == nullptr || !thisBrain->statefulServingRecoveryReady() || !toSchedule.empty()) return;
    Vector<uint32_t> shardGroups = {};
    shardGroups.reserve(statefulWorkerTopologyLockedShardGroups.size() * statefulShardGroupReplicaCount);
    for (uint32_t shardGroup : statefulWorkerTopologyLockedShardGroups)
    {
      bytell_hash_set<uint128_t> targets;
      for (const ContainerView *container : containers)
      {
        if (container == nullptr || container->uuid == 0 || container->shardGroup != shardGroup ||
            container->deploymentID != plan.config.deploymentID() ||
            !containerUsesStatefulWorkerTopologyUpgradeTarget(container) ||
            container->explicitStatefulTopology.sourceEpoch != statefulWorkerTopologyUpgradeSourceEpoch ||
            container->explicitStatefulTopology.targetEpoch != statefulWorkerTopologyUpgradeTargetEpoch ||
            container->state == ContainerState::aboutToDestroy || container->state == ContainerState::destroying ||
            container->state == ContainerState::destroyed) continue;
        targets.insert(container->uuid);
      }
      // A cold restart can retain only the target whose launch was admitted.
      // Refill its missing peers without replacing that exact live identity.
      // That admitted target may still await health from its missing siblings;
      // waitingOnContainers must not suppress the deficit calculation.
      if (targets.size() > statefulShardGroupReplicaCount) return;
      for (size_t count = targets.size(); count < statefulShardGroupReplicaCount; ++count) shardGroups.push_back(shardGroup);
    }

    if (shardGroups.empty()) return;
    const auto config = statefulWorkerTopologyUpgradeTargetConfig();
    Vector<StatefulPlacement> selected;
    if (selectTopologyPlacements(config, shardGroups, selected) == TopologyFit::ready &&
        stageStatefulPlacements(selected, config, statefulWorkerTopologyUpgradeTargetEpoch))
      schedule(nullptr);
  }

private:

  void deployCanaries(CoroutineStack *coro, uint32_t nCanaries)
  {
    state = DeploymentState::canaries;
    stateChangedAtMs = Time::now<TimeResolution::ms>();

    uint32_t deferredTargetBase = nTargetBase;
    uint32_t deferredTargetSurge = nTargetSurge;
    nTargetBase = 0;
    nTargetSurge = 0;
    nTargetCanary = nCanaries;

    // start canaries and once they run succesfully for some period of time and none fail, we can continue

    // spinStateless keeps a reference to this list across a machine request's
    // suspension, so it lives in this coroutine's frame.
    Vector<ContainerView *> noRedeploys;
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          spinStateless(coro, noRedeploys, false);
        }))
    {

      nSuspended += 1;
      co_await coro->suspendAtIndex(suspendIndex);
      nSuspended -= 1;
    }

    co_await coro->suspendUsRunThis([&](void) -> void {
      nSuspended += 1;
      schedule(coro);
      nSuspended -= 1;
    });

    if (state == DeploymentState::failed)
    {
      rollbackFailedCanaries();
      co_return;
    }

    canaryStack = coro;
    // Scheduling can synchronously observe a recovered healthy canary. Arm
    // here as well as from containerIsHealthy so that case cannot miss the
    // cohort transition.
    armCanaryTimeoutWhenCohortIsHealthy();

    nSuspended += 1;
    co_await coro->suspend();
    nSuspended -= 1;

    if (state == DeploymentState::failed) // one or more canaries failed
    {
      rollbackFailedCanaries();
      co_return;
    }
    else
    {
      thisBrain->pushSpinApplicationProgressToMothership(this, "canaries succeeded"_ctv);

      uint32_t promotedHealthy = nHealthyCanary;
      nTargetBase = deferredTargetBase;
      nTargetSurge = deferredTargetSurge;
      nDeployedBase += nDeployedCanary;
      nDeployedCanary = 0;
      nHealthyBase += promotedHealthy;
      nTargetCanary = 0;
      nHealthyCanary = 0;

      if (previous && previous->state == DeploymentState::running)
      {
        previous->beginDecommissioningForRollForward();
      }

      // upgrade canaries
      for (ContainerView *container : containers)
      {
        if (container->lifetime == ApplicationLifetime::canary)
        {
          container->lifetime = ApplicationLifetime::base;
          container->proxySend(NeuronTopic::changeContainerLifetime, container->uuid, ApplicationLifetime::base);
        }
      }

      canaryStack = nullptr;
    }
  }

  void rollbackFailedCanaries(void)
  {
    canaryStack = nullptr;
    nTargetCanary = 0;
    nHealthyCanary = 0;

    // cancel canaries lifetime timeout
    Ring::queueCancelTimeout(&canaryTimer);

    auto copiedCanaries = containers;
    // kill the other canaries
    for (ContainerView *container : copiedCanaries)
    {
      if (container == nullptr || containers.contains(container) == false)
      {
        continue;
      }

      queueSend(container->machine, NeuronTopic::killContainer, container->uuid); // by the time these return... the deployment will have been destroyed....

      destructContainer(container);
      containerDestroyed(container);
    }

    rollback();
  }

  ContainerView *constructOnMachine(Machine *machine, ApplicationLifetime lifetime,
                                    Vector<uint32_t> assignedGPUMemoryMBs = {},
                                    Vector<AssignedGPUDevice> assignedGPUDevices = {},
                                    uint128_t fixedUUID = 0)
  {
    // Fixed UUIDs are durable recovery/global-membership identities.  Unlike a
    // random collision, they cannot be adjusted: replacing a live view would
    // silently transfer its machine and readiness ownership to another
    // deployment in release builds.  Callers must treat rejection as a
    // preflight failure and retain the existing owner.
    if (machine == nullptr || thisBrain == nullptr) return nullptr;
    const uint128_t uuid = thisBrain->allocateContainerUUID(fixedUUID);
    if (!uuid) return nullptr;
    return indexAllocatedContainer(machine, lifetime, uuid, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));
  }

  ContainerView *indexAllocatedContainer(Machine *machine, ApplicationLifetime lifetime, uint128_t uuid,
                                         Vector<uint32_t> assignedGPUMemoryMBs, Vector<AssignedGPUDevice> assignedGPUDevices)
  {
    ContainerView *container = new ContainerView();
    container->createdAtMs = Time::now<TimeResolution::ms>();
    container->uuid = uuid;
    container->state = ContainerState::planned;
    container->deploymentID = plan.config.deploymentID();
    container->applicationID = plan.config.applicationID;
    container->lifetime = lifetime;
    container->machine = machine;
    container->isStateful = plan.isStateful;
    if (plan.config.type == ApplicationType::task)
    {
      container->taskAttemptNumber = thisBrain->nextTaskAttemptNumber(plan);
    }
    container->assignedGPUMemoryMBs = std::move(assignedGPUMemoryMBs);
    container->assignedGPUDevices = std::move(assignedGPUDevices);

    thisBrain->containers.insert_or_assign(container->uuid, container);
    machine->upsertContainerIndexEntry(container->deploymentID, container);
    containers.insert(container);

    return container;
  }

  static uint64_t generateTopologyUpgradeOperationID(void)
  {
    uint64_t operationID = 0;
    while (operationID == 0)
    {
      operationID = Random::generateNumberWithNBits<64, uint64_t>();
    }

    return operationID;
  }

  static uint32_t generateDistinctTopologyUpgradeEpoch(uint32_t avoid)
  {
    uint32_t epoch = 0;
    while (epoch == 0 || epoch == avoid)
    {
      epoch = Random::generateNumberWithNBits<32, uint32_t>();
    }

    return epoch;
  }

public:

  // The durable single holder of a shard group (writerMode not allMasters),
  // or null.  Only the single-holder controller in Brain assigns it.
  ContainerView *singleHolderForShardGroup(uint32_t shardGroup) const
  {
    if (thisBrain == nullptr || prodigyPlanHasSingleHolder(plan) == false)
    {
      return nullptr;
    }
    const uint64_t service = statefulMeshRolesForShardGroup(shardGroup).client;
    if (service == 0 || thisBrain->singleHolderUndurable.contains(service))
    {
      return nullptr;
    }
    const ProdigySingleHolderRecord *record = prodigyFindSingleHolderRecord(thisBrain->singleHolderRuntimeState, service);
    if (record == nullptr || record->holderUUID == 0)
    {
      return nullptr;
    }
    auto it = thisBrain->containers.find(record->holderUUID);
    return it == thisBrain->containers.end() ? nullptr : it->second;
  }

private:

  // A member that declared its group's client role is leaving.  While a
  // durable serving decision owns the group's projection, that decision
  // selects the next declaring member; the single holder then moves onto it.
  void noteStatefulClientMemberLeaving(ContainerView *container)
  {
    if (thisBrain == nullptr || container == nullptr || prodigyPlanHasSingleHolder(plan) == false ||
        thisBrain->statefulServingDecisionExists(plan.config.deploymentID()) == false)
    {
      return;
    }
    const uint64_t clientService = statefulMeshRolesForShardGroup(container->shardGroup).client;
    if (clientService != 0 && container->advertisements.contains(clientService))
    {
      (void)thisBrain->prepareStatefulClientChange(this, container->shardGroup, container->uuid);
    }
  }

  StatefulMeshRoles statefulMeshRolesForShardGroup(uint32_t shardGroup) const
  {
    return StatefulMeshRoles::forShardGroup(plan.stateful, plan.config.applicationID, shardGroup);
  }

  StatefulTopology statefulWorkerTopologyUpgradeSourceTopology(uint32_t shardGroup) const
  {
    StatefulTopology topology = {};
    topology.operationID = statefulWorkerTopologyUpgradeOperationID;
    topology.shardGroup = shardGroup;
    topology.topologyEpoch = statefulWorkerTopologyUpgradeSourceEpoch;
    topology.workerCount = statefulWorkerTopologyUpgradeSourceWorkerCount;
    topology.servingMode = (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining)
                               ? StatefulTopologyServingMode::drainOnly
                               : StatefulTopologyServingMode::serve;
    topology.sourceEpoch = statefulWorkerTopologyUpgradeSourceEpoch;
    topology.targetEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.bridgeMode = (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining)
                              ? StatefulTopologyBridgeMode::targetToSource
                              : StatefulTopologyBridgeMode::sourceToTarget;
    return topology;
  }

  StatefulTopology statefulWorkerTopologyUpgradeTargetTopology(uint32_t shardGroup) const
  {
    StatefulTopology topology = {};
    topology.operationID = statefulWorkerTopologyUpgradeOperationID;
    topology.shardGroup = shardGroup;
    topology.topologyEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.workerCount = statefulWorkerTopologyUpgradeTargetWorkerCount;
    topology.servingMode = (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining)
                               ? StatefulTopologyServingMode::serve
                               : StatefulTopologyServingMode::catchupOnly;
    topology.sourceEpoch = statefulWorkerTopologyUpgradeSourceEpoch;
    topology.targetEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.bridgeMode = (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining)
                              ? StatefulTopologyBridgeMode::targetToSource
                              : StatefulTopologyBridgeMode::sourceToTarget;
    return topology;
  }

  void configureStatefulWorkerTopologyUpgradeSource(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    container->explicitStatefulMeshRoles = statefulMeshRolesForShardGroup(container->shardGroup);
    auto topology = statefulWorkerTopologyUpgradeSourceTopology(container->shardGroup);
    prodigyPreserveConditionalSlot(topology, container->explicitStatefulTopology, true);
    container->explicitStatefulTopology = topology;
  }

  void configureStatefulWorkerTopologyUpgradeTarget(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    container->explicitStatefulMeshRoles = statefulMeshRolesForShardGroup(container->shardGroup);
    auto topology = statefulWorkerTopologyUpgradeTargetTopology(container->shardGroup);
    prodigyPreserveConditionalSlot(topology, container->explicitStatefulTopology, true);
    container->explicitStatefulTopology = topology;
  }

public:

  // Calculate declarations on detached views. Preparing authority must not
  // publish pairings, change the live master map, or mutate runtime state.
  bool projectStatefulServingPlans(StatefulWorkerTopologyUpgradePhase phase,
                                  Vector<BrainReplicatedContainerRuntimeState>& states)
  {
    if (!statefulWorkerTopologyUpgradePendingForAnyShardGroup() || states.empty()) return false;
    const auto previousPhase = statefulWorkerTopologyUpgradePhase;
    statefulWorkerTopologyUpgradePhase = phase;
    for (auto& state : states)
    {
      ContainerPlan& candidate = state.plan;
      const bool source = candidate.statefulTopology.topologyEpoch == statefulWorkerTopologyUpgradeSourceEpoch;
      if ((candidate.statefulTopology.operationID != statefulWorkerTopologyUpgradeOperationID &&
           !(source && phase == StatefulWorkerTopologyUpgradePhase::greenBootstrap)) ||
          (!source && candidate.statefulTopology.topologyEpoch != statefulWorkerTopologyUpgradeTargetEpoch) ||
          !statefulWorkerTopologyLockedShardGroups.contains(candidate.shardGroup) ||
          (phase == StatefulWorkerTopologyUpgradePhase::none && source))
      {
        statefulWorkerTopologyUpgradePhase = previousPhase;
        return false;
      }
      candidate.statefulMeshRoles = statefulMeshRolesForShardGroup(candidate.shardGroup);
      // Never invent a port at cutover for a process that launched without it.
      if (!source && plan.stateful.writerMode == StatefulWriterMode::allMasters &&
          candidate.statefulTopology.servingMode == StatefulTopologyServingMode::catchupOnly &&
          !prodigyStatefulGreenClientReserved(candidate))
      {
        statefulWorkerTopologyUpgradePhase = previousPhase;
        return false;
      }
      auto topology = phase == StatefulWorkerTopologyUpgradePhase::none
          ? statefulWorkerTopologyUpgradeSteadyTargetTopology(candidate.shardGroup)
          : (source ? statefulWorkerTopologyUpgradeSourceTopology(candidate.shardGroup)
                    : statefulWorkerTopologyUpgradeTargetTopology(candidate.shardGroup));
      prodigyPreserveConditionalSlot(topology, candidate.statefulTopology, true);
      candidate.statefulTopology = topology;
      if (!source) candidate.config = statefulWorkerTopologyUpgradeTargetConfig();
    }
    statefulWorkerTopologyUpgradePhase = previousPhase;

    bytell_hash_map<uint32_t, uint128_t> clients;
    for (const auto& state : states)
    {
      const auto& candidate = state.plan;
      if (!prodigyStatefulTopologyServesClients(candidate.statefulTopology)) continue;
      const ContainerView *holder = singleHolderForShardGroup(candidate.shardGroup);
      const bool selected = holder != nullptr && holder->uuid == candidate.uuid;
      auto choice = clients.find(candidate.shardGroup);
      if (selected || choice == clients.end()) clients[candidate.shardGroup] = candidate.uuid;
      else
      {
        const bool preserve = holder != nullptr && holder->uuid == choice->second;
        if (!preserve && candidate.uuid < choice->second) choice->second = candidate.uuid;
      }
    }
    for (auto& state : states)
    {
      ContainerPlan& candidate = state.plan;
      ContainerView detached = {};
      detached.uuid = candidate.uuid;
      detached.isStateful = true;
      detached.shardGroup = candidate.shardGroup;
      detached.state = candidate.state;
      detached.explicitStatefulMeshRoles = candidate.statefulMeshRoles;
      detached.explicitStatefulTopology = candidate.statefulTopology;
      detached.advertisements = candidate.advertisements;
      detached.subscriptions = candidate.subscriptions;
      for (const auto& [service, advertisement] : detached.advertisements)
        detached.advertisingOnPorts.insert(advertisement.port);
      const bool client = prodigyStatefulTopologyServesClients(candidate.statefulTopology) &&
                          ((plan.stateful.writerMode == StatefulWriterMode::allMasters) || clients[candidate.shardGroup] == candidate.uuid);
      reconcileLiveStatefulTopologyServices(&detached, false, client ? 1 : 0);
      candidate.advertisements = std::move(detached.advertisements);
      candidate.subscriptions = std::move(detached.subscriptions);
      // Pairings in the captured plan are historical. Revocation of live
      // routes follows publication of the new durable serving decision.
      if (prodigyStatefulGreenClientReservation(plan.stateful.writerMode == StatefulWriterMode::allMasters,
                                                 candidate.statefulTopology))
        candidate.advertisementPairings.map.erase(candidate.statefulMeshRoles.client);
      const uint64_t bridge = candidate.statefulMeshRoles.topologyBridge;
      if (bridge != 0 && !candidate.advertisements.contains(bridge))
        candidate.advertisementPairings.map.erase(bridge);
      if (bridge != 0 && !candidate.subscriptions.contains(bridge))
        candidate.subscriptionPairings.map.erase(bridge);
    }
    return true;
  }

  bool applyStatefulServingPlans(const ProdigyStatefulServingAuthority& authority,
                                const Vector<BrainReplicatedContainerRuntimeState>& states)
  {
    if (thisBrain == nullptr || thisBrain->mesh == nullptr ||
        authority.deploymentID != plan.config.deploymentID() ||
        authority.applicationID != plan.config.applicationID || authority.allMasters != (plan.stateful.writerMode == StatefulWriterMode::allMasters))
      return false;
    // A retained steady record cannot cancel a newer admitted topology change.
    if (statefulWorkerTopologyUpgradePending && statefulWorkerTopologyUpgradeOperationID != authority.operationID)
      return false;
    for (const auto& member : authority.members)
    {
      auto live = std::find_if(containers.begin(), containers.end(), [&](ContainerView *container) {
        return container != nullptr && container->uuid == member.containerUUID;
      });
      if (live != containers.end() && ((*live)->machine == nullptr ||
          (*live)->machine->uuid != member.machineUUID || (*live)->shardGroup != member.shardGroup)) return false;
    }
    const bool memberRepair = authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap ||
                              prodigyMemberRelocationPhase(authority.phase);
    const bool phaseChanged = !memberRepair && statefulWorkerTopologyUpgradePhase != authority.phase;
    if (authority.phase == StatefulWorkerTopologyUpgradePhase::none)
    {
      const ApplicationConfig previous = plan.config;
      pinStatefulTopologies();
      plan.config = authority.targetConfig;
      const int64_t observedAtMs = statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining
          ? statefulWorkerTopologyUpgradePhaseChangedAtMs : Time::now<TimeResolution::ms>();
      awaitVerticalResizeObservation(previous, observedAtMs);
      updateVerticalAdjustmentForStatefulWorkerTopologyTarget(plan.config);
    }
    else if (phaseChanged)
    {
      statefulWorkerTopologyUpgradePhase = authority.phase;
      statefulWorkerTopologyUpgradePhaseChangedAtMs = Time::now<TimeResolution::ms>();
      restartStatefulWorkerTopologyGreenBootstrapWatch(statefulWorkerTopologyUpgradePhaseChangedAtMs);
    }
    for (const auto& desired : states)
    {
      if (desired.plan.config.deploymentID() != authority.deploymentID) continue;
      if (!prodigyStatefulServingAuthorityCoversLaunch(authority, authority.deploymentID, desired.plan.shardGroup, desired.plan.uuid)) continue;
      auto live = std::find_if(containers.begin(), containers.end(), [&](ContainerView *container) {
        return container != nullptr && container->uuid == desired.plan.uuid;
      });
      if (live == containers.end()) continue;
      ContainerView *container = *live;
      ContainerPlan candidate = desired.plan;
      // Remove obsolete mesh declarations while the previous ports are known.
      for (const auto& [service, advertisement] : container->advertisements)
      {
        auto wanted = candidate.advertisements.find(service);
        if (wanted == candidate.advertisements.end() || wanted->second.port != advertisement.port ||
            (service == candidate.statefulMeshRoles.client && advertisement.startAt != ContainerState::none &&
             prodigyStatefulGreenClientReservation(authority.allMasters, candidate.statefulTopology)))
          thisBrain->mesh->stopAdvertisement(service, container, service == candidate.statefulMeshRoles.client);
      }
      for (const auto& [service, subscription] : container->subscriptions)
        if (!candidate.subscriptions.contains(service))
          thisBrain->mesh->stopSubscription(service, container, subscription.nature, false);
      container->explicitStatefulMeshRoles = candidate.statefulMeshRoles;
      container->explicitStatefulTopology = candidate.statefulTopology;
      container->advertisements = candidate.advertisements;
      container->subscriptions = candidate.subscriptions;
      container->advertisingOnPorts.clear();
      for (const auto& [service, advertisement] : container->advertisements)
        container->advertisingOnPorts.insert(advertisement.port);
      const bool client = candidate.advertisements.contains(candidate.statefulMeshRoles.client);
      reconcileLiveStatefulTopologyServices(container, true, client ? 1 : 0);
      // Complete the ordinary all-feeder subscription after the confirmed
      // activation. Existing edges remain paired through repeated projection.
      if (authority.conditionalHandoff.phase == ProdigyConditionalHandoffPhase::activateReplacement &&
          authority.conditionalHandoff.successorUUID == container->uuid)
      {
        const auto seeding = candidate.statefulMeshRoles.seeding;
        auto subscription = container->subscriptions.find(seeding);
        if (subscription != container->subscriptions.end() &&
            serviceBlueprintActiveAtContainerState(subscription->second, container->state))
          thisBrain->mesh->subscribe(seeding, container, subscription->second.nature, true);
      }
      if (phaseChanged) clearStatefulWorkerTopologyCutoverBarrier(container);
    }
    if (authority.phase == StatefulWorkerTopologyUpgradePhase::none && statefulWorkerTopologyUpgradePending)
    {
      clearStatefulWorkerTopologyUpgradeOperation();
      recomputeStatefulBaseTargetFromShardGroups();
      recountStatefulDeploymentCountersFromLiveContainers();
    }
    else if (phaseChanged)
    {
      persistStatefulWorkerTopologyUpgradeOperation();
      armStatefulWorkerTopologyUpgradeRollbackTimer();
    }
    if (phaseChanged && authority.phase == StatefulWorkerTopologyUpgradePhase::blueDraining)
      autoscaleTrace("autoscale topologyCutover deploymentID=%llu operationID=%llu authorityRevision=%llu sourceEpoch=%u targetEpoch=%u\n",
                     (unsigned long long)authority.deploymentID,
                     (unsigned long long)authority.operationID,
                     (unsigned long long)authority.revision,
                     unsigned(authority.sourceEpoch), unsigned(authority.targetEpoch));
    return true;
  }

  void observeVerticalResize(ContainerView *container, uint16_t cores, uint32_t memoryMB, uint32_t totalStorageMB,
                             int64_t observedAtMs)
  {
    if (container == nullptr || !verticalResizeUnobservedMembers.contains(container->uuid) ||
        cores != applicationSharedCPUCoreHint(plan.config) || memoryMB != plan.config.totalMemoryMB() ||
        totalStorageMB != plan.config.totalStorageMB())
      return;
    verticalResizeUnobservedMembers.erase(container->uuid);
    std::erase_if(statefulResizeRefusals, [&](const StatefulResizeRefusal& refusal) {
      return refusal.containerUUID == container->uuid;
    });
    if (verticalResizeUnobservedMembers.empty()) finishVerticalResizeObservation(observedAtMs);
  }

  // A member's Neuron could not apply the grant (for example, an isolated
  // range not free contiguously from its low CPU, or a dedicated partition
  // the kernel reports invalid) and reported the grant its cgroup still has.
  // The member is not resized: record that grant, return the step's capacity
  // on its machine when this deployment holds it, and stop waiting for the
  // member, so growth is not blocked while it lives. Each refused grant of
  // each member is reported once. A plan that moves constructively then
  // moves the member to a machine where the grant fits.
  struct StatefulResizeRefusal {
    uint128_t containerUUID = 0;
    // The plan grant the Neuron refused.
    uint32_t grantLogicalCores = 0, grantMemoryMB = 0, grantStorageMB = 0;
    // What the member's cgroup and backing still hold.
    uint16_t cores = 0;
    uint32_t memoryMB = 0, storageMB = 0;
    bool releasedCapacity = false;
    bool relocationPrepared = false;
    bool shortfallRequested = false;
  };
  Vector<StatefulResizeRefusal> statefulResizeRefusals;
  uint32_t statefulResizeRefusalReports = 0;

  bool statefulResizeRefusalCurrent(const StatefulResizeRefusal& refusal) const
  {
    return refusal.grantLogicalCores == plan.config.nLogicalCores && refusal.grantMemoryMB == plan.config.memoryMB &&
        refusal.grantStorageMB == plan.config.storageMB;
  }

  StatefulResizeRefusal *currentStatefulResizeRefusal(uint128_t containerUUID)
  {
    for (auto& refusal : statefulResizeRefusals)
      if (refusal.containerUUID == containerUUID && statefulResizeRefusalCurrent(refusal)) return &refusal;
    return nullptr;
  }

  // The machine capacity rebuild charges a member whose refused step this
  // deployment returned for the grant its cgroup still has.
  bool refusedResizeReservation(const ContainerView *container, ApplicationConfig& reserved) const
  {
    if (container == nullptr) return false;
    for (const auto& refusal : statefulResizeRefusals)
      if (refusal.containerUUID == container->uuid && refusal.releasedCapacity && statefulResizeRefusalCurrent(refusal))
        return refusedResizeReservationFor(refusal, reserved);
    return false;
  }

  // A new step sends every member the next grant, a refused one included:
  // its machine is charged the current grant again before the step is priced,
  // so the step's delta applies to it like to every other member.
  void restoreRefusedResizeReservations(void)
  {
    for (auto& refusal : statefulResizeRefusals)
    {
      if (!refusal.releasedCapacity || !statefulResizeRefusalCurrent(refusal)) continue;
      refusal.releasedCapacity = false;
      ContainerView *member = nullptr;
      for (ContainerView *candidate : containers)
        if (candidate && candidate->uuid == refusal.containerUUID) member = candidate;
      if (member == nullptr || member->machine == nullptr) continue;
      ApplicationConfig held = {};
      (void)refusedResizeReservationFor(refusal, held);
      Machine *machine = member->machine;
      prodigyAdjustMachineCPUCommitment(machine, held, -1);
      prodigyAdjustMachineCPUCommitment(machine, plan.config, 1);
      machine->memoryMB_available -= int32_t(int64_t(plan.config.totalMemoryMB()) - int64_t(held.totalMemoryMB()));
      machine->storageMB_available -= int32_t(int64_t(plan.config.totalStorageMB()) - int64_t(held.totalStorageMB()));
      machine->storageReserved.adjust(held, -1);
      machine->storageReserved.adjust(plan.config, 1);
    }
  }

  bool refusedResizeReservationFor(const StatefulResizeRefusal& refusal, ApplicationConfig& held) const
  {
    held = plan.config;
    applicationApplyCPUCoreTarget(held, refusal.cores);
    held.memoryMB = refusal.memoryMB;
    held.storageMB = refusal.storageMB;
    return true;
  }

  bool statefulRefusalMovesMember(void) const
  {
    return plan.moveConstructively && plan.stateful.writerMode == StatefulWriterMode::allMasters &&
        !applicationRequiredWholeGPUs(plan.config);
  }

  void refuseVerticalResize(ContainerView *container, uint16_t cores, uint32_t memoryMB, uint32_t storageMB,
                            bool releaseCapacity, int64_t observedAtMs)
  {
    if (container == nullptr || !verticalResizeUnobservedMembers.contains(container->uuid)) return;
    ApplicationConfig actual = plan.config;
    applicationApplyCPUCoreTarget(actual, cores);
    actual.memoryMB = memoryMB;
    actual.storageMB = storageMB;
    if (releaseCapacity && container->machine != nullptr)
    {
      Machine *machine = container->machine;
      prodigyAdjustMachineCPUCommitment(machine, plan.config, -1);
      prodigyAdjustMachineCPUCommitment(machine, actual, 1);
      machine->memoryMB_available += int32_t(int64_t(plan.config.totalMemoryMB()) - int64_t(actual.totalMemoryMB()));
      machine->storageMB_available += int32_t(int64_t(plan.config.totalStorageMB()) - int64_t(actual.totalStorageMB()));
      machine->storageReserved.adjust(plan.config, -1);
      machine->storageReserved.adjust(actual, 1);
    }
    container->runtime_nLogicalCores = cores;
    container->runtime_memoryMB = actual.totalMemoryMB();
    container->runtime_storageMB = actual.totalStorageMB();
    verticalResizeUnobservedMembers.erase(container->uuid);

    // A member has at most one refusal: the one for the plan's current grant.
    std::erase_if(statefulResizeRefusals, [&](const StatefulResizeRefusal& refusal) {
      return refusal.containerUUID == container->uuid;
    });
    StatefulResizeRefusal refusal = {};
    refusal.containerUUID = container->uuid;
    refusal.grantLogicalCores = plan.config.nLogicalCores;
    refusal.grantMemoryMB = plan.config.memoryMB;
    refusal.grantStorageMB = plan.config.storageMB;
    refusal.cores = cores;
    refusal.memoryMB = memoryMB;
    refusal.storageMB = storageMB;
    refusal.releasedCapacity = releaseCapacity;
    statefulResizeRefusals.push_back(refusal);

    ++statefulResizeRefusalReports;
    String outcome, message;
    if (statefulRefusalMovesMember()) outcome.assign("it moves to a machine where the grant fits"_ctv);
    else outcome.assign("the plan does not move members, so it stays on that grant"_ctv);
    message.snprintf<"a member's Neuron could not apply the grant ({itoa} cores, {itoa} MB memory, {itoa} MB storage); it keeps {itoa} cores, {itoa} MB, {itoa} MB; {}"_ctv>(
        uint64_t(applicationSharedCPUCoreHint(plan.config)), uint64_t(plan.config.memoryMB), uint64_t(plan.config.storageMB),
        uint64_t(cores), uint64_t(memoryMB), uint64_t(storageMB), outcome);
    if (thisBrain) thisBrain->pushSpinApplicationProgressToMothership(this, message);
    if (verticalResizeUnobservedMembers.empty()) finishVerticalResizeObservation(observedAtMs);
  }

  // Move one member whose in-place step was refused to a machine where the
  // plan's grant fits, through the constructive member relocation: its
  // replacement seeds before it retires. One member at a time and one move
  // per refused grant; when no machine fits, request one once.
  // Returns true while a refused member is waiting to move or moving, so
  // growth waits for it.
  bool relocateRefusedStatefulMember(void)
  {
    std::erase_if(statefulResizeRefusals, [&](const StatefulResizeRefusal& refusal) {
      if (!statefulResizeRefusalCurrent(refusal)) return true;
      for (ContainerView *member : containers)
        if (member && member->uuid == refusal.containerUUID && member->state != ContainerState::destroyed) return false;
      return true;
    });
    if (statefulResizeRefusals.empty() || !statefulRefusalMovesMember() || thisBrain == nullptr) return false;
    if (thisBrain->memberRelocation(plan.config.deploymentID())) return true;
    std::sort(statefulResizeRefusals.begin(), statefulResizeRefusals.end(), [](const auto& a, const auto& b) {
      return a.containerUUID < b.containerUUID;
    });
    StatefulResizeRefusal *next = nullptr;
    for (auto& refusal : statefulResizeRefusals)
      if (!refusal.relocationPrepared) { next = &refusal; break; }
    // Every refused member was moved once for this grant; a second refusal
    // of the same grant stays where it is until the plan changes.
    if (next == nullptr) return false;
    ContainerView *source = nullptr;
    for (ContainerView *member : containers)
      if (member && member->uuid == next->containerUUID) source = member;
    if (source == nullptr || !verticalResizeUnobservedMembers.empty()) return true;

    Vector<Machine *> machines;
    for (Machine *machine : thisBrain->machines)
      if (machine && machine != source->machine) machines.push_back(machine);
    std::sort(machines.begin(), machines.end(), [](auto a, auto b) { return a->uuid < b->uuid; });
    for (Machine *destination : machines)
    {
      if (!memberRelocationFits(source, destination, plan.config)) continue;
      if (thisBrain->prepareMemberRelocations(this, source, destination, plan.config, {}))
      {
        next->relocationPrepared = true;
        autoscaleTrace("autoscale refusedMemberMove deploymentID=%llu\n", (unsigned long long)plan.config.deploymentID());
      }
      return true;
    }
    if (!next->shortfallRequested)
    {
      next->shortfallRequested = true;
      thisBrain->requestStatefulScaleCapacity(this, plan.config, 1);
    }
    return true;
  }

  void recoverScalerEvaluationTime(int64_t observedAtMs)
  {
    // The old leader's evaluation clocks are not durable. Every plan needs
    // fresh samples after takeover before any growth decision.
    verticalLastEffectiveResizeMs = observedAtMs;
    lastShardGrowthObservationMs = observedAtMs;
    statefulShardGrowthHeldSinceMs = 0;
    lastHorizontalScalerEvaluationsMs.clear();
    lastVerticalScalerEvaluationsMs.clear();
    for (size_t i = 0; i < plan.horizontalScalers.size(); ++i)
      lastHorizontalScalerEvaluationsMs.emplace_back(observedAtMs);
    for (size_t i = 0; i < plan.verticalScalers.size(); ++i)
      lastVerticalScalerEvaluationsMs.emplace_back(observedAtMs);
  }

  // An uncovered stateful resize sends every member its grant in the same
  // tick as the plan's fire-and-forget replication, so a promoted master may
  // hold the older plan, and members may hold either grant. A stateful store
  // only grows: the largest of the plan and the members' reported grants is
  // the newest resize. Finish it forward: adopt it and send it only to the
  // members that lack it, so no member applies it twice.
  bool convergeRecoveredStatefulResize(int64_t observedAtMs)
  {
    if (!plan.isStateful || thisBrain == nullptr || thisBrain->statefulServingDecisionExists(plan.config.deploymentID()))
      return false;
    const bool sharedCPUs = applicationUsesSharedCPUs(plan.config);
    uint32_t cores = plan.config.nLogicalCores, memoryMB = plan.config.memoryMB, storageMB = plan.config.storageMB;
    bytell_hash_map<Machine *, uint32_t> containersPerMachine;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || container->state == ContainerState::destroyed) continue;
      containersPerMachine[container->machine] += 1;
      // Only a shared grant moves the core count in place; any other core
      // change is a topology upgrade, which the serving authority covers.
      if (sharedCPUs) cores = std::max<uint32_t>(cores, container->runtime_nLogicalCores);
      memoryMB = std::max(memoryMB, container->runtime_memoryMB);
      // Runtime storage is the backing, max(grant, 128 MB). Only above the
      // plan's backing does it name a larger grant.
      if (container->runtime_storageMB > plan.config.filesystemMB &&
          container->runtime_storageMB - plan.config.filesystemMB > prodigyContainerStorageBackingMB(plan.config.storageMB))
        storageMB = std::max(storageMB, container->runtime_storageMB - plan.config.filesystemMB);
    }
    ApplicationConfig target = plan.config;
    applicationApplyCPUCoreTarget(target, cores);
    target.memoryMB = memoryMB;
    target.storageMB = storageMB;
    if (prodigyStatefulCPUStepRequiresTopologyUpgrade(plan.config, target.nLogicalCores, plan.stateful.allowUpdateInPlace))
      applicationApplyCPUCoreTarget(target, plan.config.nLogicalCores);

    uint64_t lagging = 0;
    verticalResizeUnobservedMembers.clear();
    for (const ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || container->state == ContainerState::destroyed) continue;
      uint64_t missing = 0;
      if (container->runtime_nLogicalCores != applicationSharedCPUCoreHint(target))
        missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu);
      if (container->runtime_memoryMB != target.totalMemoryMB())
        missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::memory);
      if (container->runtime_storageMB != target.totalStorageMB())
        missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage);
      if (missing == 0) continue;
      verticalResizeUnobservedMembers.insert(container->uuid);
      lagging |= missing;
    }
    if (lagging == 0 && target.nLogicalCores == plan.config.nLogicalCores && target.memoryMB == plan.config.memoryMB &&
        target.storageMB == plan.config.storageMB) return false;
    verticalResizeUnobservedResources |= lagging;
    autoscaleTrace("autoscale recovered resize deploymentID=%llu cores=%u->%u memMB=%u->%u storMB=%u->%u lagging=%u\n",
               (unsigned long long)plan.config.deploymentID(), unsigned(plan.config.nLogicalCores), unsigned(target.nLogicalCores),
               unsigned(plan.config.memoryMB), unsigned(target.memoryMB), unsigned(plan.config.storageMB),
               unsigned(target.storageMB), unsigned(verticalResizeUnobservedMembers.size()));
    // A changed plan recomputes the same lagging set; an unchanged one keeps it.
    commitVerticalInPlace(target, containersPerMachine, observedAtMs);
    return true;
  }

  void confirmRecoveredScalerResources(int64_t observedAtMs)
  {
    if (plan.verticalScalers.empty()) return;
    if (convergeRecoveredStatefulResize(observedAtMs)) return;
    for (const ContainerView *container : containers)
    {
      if (container != nullptr && container->machine != nullptr && container->state != ContainerState::destroyed)
        expectVerticalResizeObservation(container);
    }
    if (verticalResizeUnobservedMembers.empty())
    {
      for (const VerticalScaler& scaler : plan.verticalScalers)
        verticalResizeUnobservedResources |= ProdigyMetrics::maskForScalingDimension(scaler.resource);
      finishVerticalResizeObservation(observedAtMs);
    }
  }

  void applyStatefulServingResourceTargets(const ProdigyStatefulServingAuthority& authority,
                                           const Vector<BrainReplicatedContainerRuntimeState>& states)
  {
    if (thisBrain == nullptr || !thisBrain->canControlNeurons() ||
        (authority.phase != StatefulWorkerTopologyUpgradePhase::none && !prodigyMemberRelocationPhase(authority.phase)) ||
        authority.deploymentID != plan.config.deploymentID()) return;
    struct Target {
      ContainerView *container = nullptr;
      uint16_t cores = 0;
      uint32_t baseMemoryMB = 0;
      uint32_t baseStorageMB = 0;
      bool downscale = false;
      uint32_t graceSeconds = 0;
    };
    Vector<Target> targets;
    Vector<Machine *> affected;
    for (const auto& desired : states)
    {
      if (desired.plan.config.deploymentID() != authority.deploymentID ||
          desired.plan.uuid == authority.relocationSourceUUID || authority.pendingRelocation(desired.plan.uuid) ||
          (authority.phase == StatefulWorkerTopologyUpgradePhase::relocatingMember &&
           desired.plan.uuid == authority.replacementContainerUUID)) continue;
      auto live = std::find_if(containers.begin(), containers.end(), [&](ContainerView *container) {
        return container != nullptr && container->uuid == desired.plan.uuid;
      });
      if (live == containers.end() || (*live)->machine == nullptr ||
          (*live)->machine->uuid != desired.machineUUID || (*live)->state != ContainerState::healthy ||
          !(*live)->runtimeReady || !prodigyMachineReadyForScheduling((*live)->machine) ||
          !thisBrain->statefulServingResourceObservationSupported((*live)->machine)) continue;
      ContainerView *container = *live;
      const uint16_t cores = uint16_t(applicationSharedCPUCoreHint(desired.plan.config));
      affected.push_back(container->machine);
      const uint32_t memoryMB = desired.plan.config.totalMemoryMB();
      const uint32_t storageMB = desired.plan.config.totalStorageMB();
      if (container->runtime_nLogicalCores == cores && container->runtime_memoryMB == memoryMB &&
          container->runtime_storageMB == storageMB) continue;
      targets.push_back({container, cores,
          desired.plan.config.memoryMB, desired.plan.config.storageMB,
          cores < container->runtime_nLogicalCores || memoryMB < container->runtime_memoryMB ||
              storageMB < container->runtime_storageMB,
          desired.plan.config.sTilKillable});
    }
    // Rebuild even when the fresh inventory already matches the target: that
    // observation is what releases capacity held during a pending downscale.
    if (!thisBrain->refreshStatefulServingMachineCapacity(affected)) return;
    for (const Target& target : targets)
    {
      if (authority.phase == StatefulWorkerTopologyUpgradePhase::relocatingMember &&
          (target.container->machine->memoryMB_available < 0 || !target.container->machine->storageReservationsFit()))
        continue;
      if (authority.phase == StatefulWorkerTopologyUpgradePhase::none)
        expectVerticalResizeObservation(target.container);
      sendResizeGrant(target.container, target.cores, target.baseMemoryMB, target.baseStorageMB,
                      target.downscale, target.graceSeconds, true);
    }
  }

  bool captureStatefulTopologyRetirementSources(Vector<ContainerView *>& sources) const
  {
    sources.clear();
    if (!statefulWorkerTopologyUpgradePendingForAnyShardGroup() ||
        statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining)
      return false;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || !statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) ||
          !containerUsesStatefulWorkerTopologyUpgradeSource(container)) continue;
      if (container->machine == nullptr || container->uuid == 0 || container->machine->uuid == 0)
        return false;
      sources.push_back(container);
    }
    return true;
  }

  bool reconcileStatefulWorkerTopologySourceRetirement(ContainerView *container,
      uint64_t operationID, uint32_t sourceEpoch, uint32_t targetEpoch, bool killAcked)
  {
    if (!killAcked) return true;
    if (container == nullptr || container->machine == nullptr || !containers.contains(container)) return false;
    const auto *move = thisBrain->memberRelocation(container->deploymentID);
    if (move)
    {
      if (move->phase != StatefulWorkerTopologyUpgradePhase::retiringMember ||
          move->operationID != operationID || move->sourceEpoch != sourceEpoch || move->targetEpoch != targetEpoch ||
          move->relocationSourceUUID != container->uuid) return false;
      container->statefulRetirementReplacementUUID = move->replacementContainerUUID;
    }
    else if (statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining ||
        statefulWorkerTopologyUpgradeOperationID != operationID ||
        statefulWorkerTopologyUpgradeSourceEpoch != sourceEpoch || statefulWorkerTopologyUpgradeTargetEpoch != targetEpoch ||
        !statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) ||
        !containerUsesStatefulWorkerTopologyUpgradeSource(container)) return false;

    switch (container->state) {
      case ContainerState::scheduled:
      case ContainerState::healthy:
      case ContainerState::crashedRestarting:
      case ContainerState::aboutToDestroy:
        break;
      default:
        return false;
    }

    if (container->plannedWork) {
      const auto *work = std::get_if<StatefulWork>(container->plannedWork);
      if (work == nullptr || work->lifecycle != LifecycleOp::destruct ||
          work->oldContainer != container || work->prev || work->next) return false;
      cancelStatefulWorkForContainer(container);
    }
    releaseContainerPlacementCounts(container);
    container->state = ContainerState::aboutToDestroy;
    container->destructionWaiterDeploymentID = plan.config.deploymentID();
    waitingOnContainers.insert_or_assign(container, ContainerState::destroyed);
    destructContainer(container, false, /*deferWaitersUntilDestroyed=*/true);
    return true;
  }

  void resumeStatefulTopologyRetirement(void)
  {
    if (thisBrain != nullptr && !thisBrain->statefulServingRecoveryReady()) return;
    if (thisBrain != nullptr && thisBrain->statefulServingDecisionExists(plan.config.deploymentID()) &&
        !thisBrain->restoreStatefulServingDecision(this)) return;
    if (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::greenBootstrap)
    {
      if (thisBrain == nullptr ||
          !thisBrain->prepareStatefulServingTransition(this, StatefulWorkerTopologyUpgradePhase::greenBootstrap) ||
          !thisBrain->restoreStatefulServingDecision(this)) return;
      startStatefulWorkerTopologyUpgradeTargets();
      commitStatefulWorkerTopologyUpgradeCutover();
    }
    if (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining &&
        !statefulWorkerTopologyUpgradeRollbackEligible())
    {
      scheduleStatefulWorkerTopologyUpgradeBlueRetirement();
      completeStatefulWorkerTopologyUpgradeIfReady();
    }
  }

  bool captureStatefulWorkerTopologyUpgradeOperation(ProdigyStatefulWorkerTopologyUpgradeOperation& operation) const
  {
    operation = {};
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false)
    {
      return false;
    }

    operation.deploymentID = plan.config.deploymentID();
    operation.applicationID = plan.config.applicationID;
    operation.operationID = statefulWorkerTopologyUpgradeOperationID;
    operation.phase = statefulWorkerTopologyUpgradePhase;
    operation.sourceWorkerCount = statefulWorkerTopologyUpgradeSourceWorkerCount;
    operation.targetWorkerCount = statefulWorkerTopologyUpgradeTargetWorkerCount;
    operation.sourceEpoch = statefulWorkerTopologyUpgradeSourceEpoch;
    operation.targetEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    operation.targetLogicalCores = statefulWorkerTopologyUpgradeTargetLogicalCores;
    operation.targetMemoryMB = statefulWorkerTopologyUpgradeTargetMemoryMB;
    operation.targetStorageMB = statefulWorkerTopologyUpgradeTargetStorageMB;
    operation.updatedAtMs = statefulWorkerTopologyUpgradePhaseChangedAtMs;

    operation.lockedShardGroups.reserve(statefulWorkerTopologyLockedShardGroups.size());
    for (uint32_t shardGroup : statefulWorkerTopologyLockedShardGroups)
    {
      operation.lockedShardGroups.push_back(shardGroup);
    }
    std::sort(operation.lockedShardGroups.begin(), operation.lockedShardGroups.end());

    return true;
  }

  bool restoreStatefulWorkerTopologyUpgradeOperation(const ProdigyStatefulWorkerTopologyUpgradeOperation& operation)
  {
    if (operation.deploymentID != plan.config.deploymentID() || operation.applicationID != plan.config.applicationID || operation.operationID == 0 || operation.phase == StatefulWorkerTopologyUpgradePhase::none || operation.lockedShardGroups.empty())
    {
      return false;
    }

    statefulWorkerTopologyUpgradePending = true;
    statefulWorkerTopologyUpgradePhase = operation.phase;
    statefulWorkerTopologyUpgradeOperationID = operation.operationID;
    statefulWorkerTopologyUpgradeSourceWorkerCount = operation.sourceWorkerCount;
    statefulWorkerTopologyUpgradeTargetWorkerCount = operation.targetWorkerCount;
    statefulWorkerTopologyUpgradeSourceEpoch = operation.sourceEpoch;
    statefulWorkerTopologyUpgradeTargetEpoch = operation.targetEpoch;
    statefulWorkerTopologyUpgradeTargetLogicalCores = operation.targetLogicalCores;
    statefulWorkerTopologyUpgradeTargetMemoryMB = operation.targetMemoryMB;
    statefulWorkerTopologyUpgradeTargetStorageMB = operation.targetStorageMB;
    statefulWorkerTopologyUpgradePhaseChangedAtMs = operation.updatedAtMs;
    statefulWorkerTopologyLockedShardGroups.clear();
    for (uint32_t shardGroup : operation.lockedShardGroups)
    {
      statefulWorkerTopologyLockedShardGroups.insert(shardGroup);
    }

    autoscaleTrace("stateful-client restore-operation deploymentID=%llu operation=%llu phase=%u containers=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (unsigned long long)operation.operationID, unsigned(operation.phase),
                   (unsigned long long)containers.size());
    reconcileStatefulWorkerTopologyUpgradeContainers();
    armStatefulWorkerTopologyUpgradeRollbackTimer();
    // A takeover restarts the window: this Brain saw no progress before it.
    restartStatefulWorkerTopologyGreenBootstrapWatch(Time::now<TimeResolution::ms>());
    return true;
  }

  bool restorePersistedStatefulWorkerTopologyUpgradeOperation(void)
  {
    if (thisBrain == nullptr)
    {
      return false;
    }

    for (const ProdigyStatefulWorkerTopologyUpgradeOperation& operation : thisBrain->statefulWorkerTopologyUpgradeRuntimeState)
    {
      if (restoreStatefulWorkerTopologyUpgradeOperation(operation))
      {
        return true;
      }
    }

    return false;
  }

  void persistStatefulWorkerTopologyUpgradeOperation(void)
  {
    if (thisBrain == nullptr)
    {
      return;
    }

    ProdigyStatefulWorkerTopologyUpgradeOperation snapshot = {};
    bool haveSnapshot = captureStatefulWorkerTopologyUpgradeOperation(snapshot);
    auto& operations = thisBrain->statefulWorkerTopologyUpgradeRuntimeState;

    for (auto it = operations.begin(); it != operations.end(); ++it)
    {
      if (it->deploymentID != plan.config.deploymentID())
      {
        continue;
      }

      if (haveSnapshot)
      {
        *it = std::move(snapshot);
      }
      else
      {
        operations.erase(it);
      }

      thisBrain->noteStatefulWorkerTopologyUpgradeRuntimeStateChanged();
      return;
    }

    if (haveSnapshot)
    {
      operations.push_back(std::move(snapshot));
      thisBrain->noteStatefulWorkerTopologyUpgradeRuntimeStateChanged();
    }
  }

  bool captureDeferredStatefulScaleIntent(ProdigyDeferredStatefulScaleIntent& intent) const
  {
    intent = {};
    if (statefulDeferredScaleIntentPending() == false)
    {
      return false;
    }

    intent.deploymentID = plan.config.deploymentID();
    intent.applicationID = plan.config.applicationID;
    // The record carries no horizontal target: shard growth is never stored.
    intent.targetShardGroups = nShardGroups;
    intent.targetLogicalCores = (deferredStatefulTargetLogicalCores > 0)
                                    ? deferredStatefulTargetLogicalCores
                                    : plan.config.nLogicalCores;
    intent.targetMemoryMB = (deferredStatefulTargetMemoryMB > 0)
                                ? deferredStatefulTargetMemoryMB
                                : plan.config.memoryMB;
    intent.targetStorageMB = (deferredStatefulTargetStorageMB > 0)
                                 ? deferredStatefulTargetStorageMB
                                 : plan.config.storageMB;
    intent.updatedAtMs = statefulDeferredScaleIntentUpdatedAtMs;
    return true;
  }

  bool restoreDeferredStatefulScaleIntent(const ProdigyDeferredStatefulScaleIntent& intent)
  {
    if (intent.deploymentID != plan.config.deploymentID() || intent.applicationID != plan.config.applicationID)
    {
      return false;
    }
    // A shard group count recorded by an older Brain is a growth decision
    // made against a metric window that has since passed. It is never
    // applied: only a scaler that fires again grows the store.
    deferredStatefulTargetLogicalCores = (intent.targetLogicalCores > 0)
                                             ? intent.targetLogicalCores
                                             : plan.config.nLogicalCores;
    deferredStatefulTargetMemoryMB = (intent.targetMemoryMB > 0)
                                         ? intent.targetMemoryMB
                                         : plan.config.memoryMB;
    deferredStatefulTargetStorageMB = (intent.targetStorageMB > 0)
                                          ? intent.targetStorageMB
                                          : plan.config.storageMB;
    statefulDeferredScaleIntentUpdatedAtMs = intent.updatedAtMs;
    return statefulDeferredScaleIntentPending();
  }

  bool restorePersistedDeferredStatefulScaleIntent(void)
  {
    if (thisBrain == nullptr)
    {
      return false;
    }

    for (const ProdigyDeferredStatefulScaleIntent& intent : thisBrain->deferredStatefulScaleIntentRuntimeState)
    {
      if (restoreDeferredStatefulScaleIntent(intent))
      {
        return true;
      }
    }

    // A record that carried only a shard group count holds nothing to
    // restore; drop it rather than let it outlive its decision.
    persistDeferredStatefulScaleIntent();
    return false;
  }

  void persistDeferredStatefulScaleIntent(void)
  {
    if (thisBrain == nullptr)
    {
      return;
    }

    ProdigyDeferredStatefulScaleIntent snapshot = {};
    bool haveSnapshot = captureDeferredStatefulScaleIntent(snapshot);
    auto& intents = thisBrain->deferredStatefulScaleIntentRuntimeState;

    for (auto it = intents.begin(); it != intents.end(); ++it)
    {
      if (it->deploymentID != plan.config.deploymentID())
      {
        continue;
      }

      if (haveSnapshot)
      {
        *it = std::move(snapshot);
      }
      else
      {
        intents.erase(it);
      }

      thisBrain->noteDeferredStatefulScaleIntentRuntimeStateChanged();
      return;
    }

    if (haveSnapshot)
    {
      intents.push_back(std::move(snapshot));
      thisBrain->noteDeferredStatefulScaleIntentRuntimeStateChanged();
    }
  }

  void clearDeferredStatefulScaleIntent(void)
  {
    deferredStatefulTargetLogicalCores = 0;
    deferredStatefulTargetMemoryMB = 0;
    deferredStatefulTargetStorageMB = 0;
    statefulDeferredScaleIntentUpdatedAtMs = 0;
    persistDeferredStatefulScaleIntent();
  }

  // One eligibility check for both the vertical ceiling and supply. The
  // visitor may collect candidates only. A later conflicting shape invalidates
  // the entire catalogue, before any reservation or provider action.
  template <typename Visitor>
  bool visitApprovedMachineShapes(const ApplicationConfig& live, bool spot, Visitor visit) const
  {
    if (!thisBrain || hasCommittedPlacementPolicy() || !plan.wormholes.empty() || !plan.whiteholes.empty())
      return false;
    const auto *schemas = thisBrain->approvedMachineSchemas();
    if (!schemas || schemas->empty() || applicationRequiredWholeGPUs(live) || live.nicSpeedGbps ||
        prodigyApplicationRequiresInternetBenchmark(live) ||
        prodigyContainerStorageBackingMB(live.storageMB) > UINT32_MAX - live.filesystemMB ||
        (applicationUsesSharedCPUs(live) && !live.sharedCPUMillis &&
         live.nLogicalCores > UINT32_MAX / prodigyCPUUnitsPerCore)) return false;

    const auto& brain = thisBrain->brainConfig;
    const auto& environment = brain.runtimeEnvironment;
    String scope;
    if (environment.test.enabled || !prodigyResolveProviderScopeRegion(environment.providerScope, scope)) return false;
    const bool zonal = environment.kind == ProdigyEnvironmentKind::gcp;
    if (!zonal && environment.kind != ProdigyEnvironmentKind::aws &&
        environment.kind != ProdigyEnvironmentKind::azure && environment.kind != ProdigyEnvironmentKind::vultr) return false;
    const auto architecture = live.architecture == MachineCpuArchitecture::unknown ? brain.architecture : live.architecture;
    if (!prodigyMachineCpuArchitectureSupportedTarget(architecture) || architecture != brain.architecture) return false;

    bytell_hash_map<String, Vector<const ProdigyManagedMachineSchema *>> byType;
    bytell_hash_set<String> names;
    for (const auto& schema : *schemas)
    {
      if (!names.insert(schema.schema).second) return false;
      if ((schema.lifetime == MachineLifetime::spot) != spot) continue;
      if (!spot && schema.lifetime != MachineLifetime::ondemand && schema.lifetime != MachineLifetime::reserved) return false;
      if (schema.region.empty() || (zonal && schema.zone.empty())) return false;
      if (zonal)
      {
        if (schema.zone != scope) continue;
        const auto dash = scope.rfindChar('-');
        if (dash <= 0 || schema.region != scope.substr(0, uint64_t(dash), Copy::yes)) return false;
      }
      else if (schema.region != scope) continue;

      const auto config = brain.configBySlug.find(schema.schema);
      if (schema.schema.empty() || schema.providerMachineType.empty() || config == brain.configBySlug.end() ||
          config->second.slug != schema.schema || config->second.kind != schema.kind ||
          config->second.providerMachineType != schema.providerMachineType || config->second.cpu != schema.cpu ||
          config->second.vmImageURI != schema.vmImageURI || config->second.ipxeScriptURL != schema.ipxeScriptURL ||
          config->second.gcpInstanceTemplate != schema.gcpInstanceTemplate ||
          config->second.gcpInstanceTemplateSpot != schema.gcpInstanceTemplateSpot ||
          schema.cpu.architecture == MachineCpuArchitecture::unknown) return false;
      auto& peers = byType[schema.providerMachineType];
      for (const auto *other : peers)
        if (other->kind == schema.kind && other->zone == schema.zone &&
            (other->cpu != schema.cpu || other->deployable != schema.deployable)) return false;
      peers.push_back(&schema);
      if (schema.cpu.architecture != architecture) continue;
      if (!live.requiredIsaFeatures.empty())
      {
        if (!schema.cpu.authoritative()) return false;
        if (!prodigyIsaFeaturesMeetRequirements(schema.cpu.isaFeatures, live.requiredIsaFeatures)) continue;
      }
      const auto& shape = schema.deployable;
      if (!shape.valid()) return false;
      if (live.filesystemMB > shape.artifactMB || prodigyContainerStorageBackingMB(live.storageMB) > shape.dataMB ||
          !nFitOntoResources(nullptr, shape.logicalCores,
              uint64_t(shape.logicalCores) * prodigyActiveSharedCPUOvercommitPermille(),
              shape.memoryMB, uint64_t(shape.artifactMB) + shape.dataMB, {}, 1, &live)) continue;
      visit(schema);
    }
    return true;
  }

  // Only a complete catalogue can establish a vertical ceiling. Neither
  // purchase headroom nor current free space changes the approved maximum.
  uint32_t approvedCloudVerticalMaximum(ScalingDimension resource) const
  {
    if (!plan.isStateful) return 0;
    uint32_t largest = 0;
    const bool known = visitApprovedMachineShapes(plan.config, false, [&](const auto& schema) {
      const auto& shape = schema.deployable;
      switch (resource)
      {
        case ScalingDimension::cpu: largest = std::max(largest, shape.logicalCores); break;
        case ScalingDimension::memory: largest = std::max(largest, shape.memoryMB); break;
        case ScalingDimension::storage: largest = std::max(largest, shape.dataMB); break;
        default: break;
      }
    });
    return known ? largest : 0;
  }

  // A stateful member grows until it occupies the largest machine shape it
  // may use: the approved cloud catalogue, or the largest machine the fleet
  // already offers (the only ceiling off-cloud and in test clusters). Budget
  // is never the ceiling; a shape the budget blocks is requested instead.
  uint32_t statefulVerticalCeiling(ScalingDimension resource) const
  {
    const auto& live = plan.config;
    // A shared grant is bounded by the machine's cores, as a dedicated one
    // is; the shared pool's overcommit only decides whether a step fits.
    if (!plan.isStateful || !thisBrain) return 0;
    uint32_t largest = approvedCloudVerticalMaximum(resource);
    for (const Machine *machine : thisBrain->machines)
    {
      if (!machine || machine->lifetime == MachineLifetime::spot) continue;
      auto offered = [](uint32_t owned, uint32_t total) { return owned ? owned : total; };
      uint64_t size = 0;
      uint64_t overhead = 0;
      switch (resource)
      {
        case ScalingDimension::cpu: size = offered(machine->ownedLogicalCores, machine->totalLogicalCores); break;
        case ScalingDimension::memory:
          size = offered(machine->ownedMemoryMB, machine->totalMemoryMB);
          overhead = live.totalMemoryMB() - live.memoryMB;
          break;
        case ScalingDimension::storage:
          // Data is charged at its backing, never below the minimum loop
          // device, so the ceiling is the whole data pool net only of the
          // disposable filesystem; the grant's rounding is not overhead.
          if (machine->storageCapacity.dataMB > 0) size = uint64_t(machine->storageCapacity.dataMB);
          else
          {
            size = offered(machine->ownedStorageMB, machine->totalStorageMB);
            overhead = live.filesystemMB;
          }
          break;
        default: break;
      }
      if (size > overhead) largest = std::max(largest, uint32_t(std::min<uint64_t>(UINT32_MAX, size - overhead)));
    }
    return largest;
  }

  bool statefulVerticalAtCeiling(ScalingDimension resource) const
  {
    const auto ceiling = statefulVerticalCeiling(resource);
    if (!ceiling) return false;
    const auto& live = plan.config;
    switch (resource)
    {
      case ScalingDimension::cpu: return live.nLogicalCores >= ceiling;
      case ScalingDimension::memory: return live.memoryMB >= ceiling;
      // A grant below the minimum backing already reserves the backing.
      case ScalingDimension::storage: return prodigyContainerStorageBackingMB(live.storageMB) >= ceiling;
      default: return false;
    }
  }

  // The base is the plan's recorded floor, never the config a master first
  // happened to see: after a takeover the store may have grown, and the
  // adjustment then starts from what it holds.
  void initializeVerticalResourceBase(void)
  {
    if (verticalResourceBaseInitialized) return;
    const VerticalScalingFloor& floor = plan.verticalFloor;
    const bool recorded = floor.recorded();
    verticalResourceBase_nLogicalCores = recorded ? std::min(floor.nLogicalCores, plan.config.nLogicalCores) : plan.config.nLogicalCores;
    verticalResourceBase_memoryMB = recorded ? std::min(floor.memoryMB, plan.config.memoryMB) : plan.config.memoryMB;
    verticalResourceBase_storageMB = recorded ? std::min(floor.storageMB, plan.config.storageMB) : plan.config.storageMB;
    verticalAdjustment_nLogicalCores = int32_t(int64_t(plan.config.nLogicalCores) - verticalResourceBase_nLogicalCores);
    verticalAdjustment_memoryMB = int32_t(int64_t(plan.config.memoryMB) - verticalResourceBase_memoryMB);
    verticalAdjustment_storageMB = int32_t(int64_t(plan.config.storageMB) - verticalResourceBase_storageMB);
    verticalResourceBaseInitialized = true;
  }

  // A stateful store never gives back memory or storage (Victor, 14 Dec);
  // its cores may go down, to the plan's floor and never below it.
  uint32_t statefulVerticalTarget(ScalingDimension resource, uint32_t current,
                                  int64_t delta, uint32_t deferred) const
  {
    if (delta < 0)
    {
      if (resource != ScalingDimension::cpu) return current;
      const uint32_t floor = std::min(current, std::max<uint32_t>(1, verticalResourceBase_nLogicalCores));
      return uint32_t(std::max<int64_t>(int64_t(current) + delta, floor));
    }
    const uint64_t growth = uint64_t(delta);
    if (!growth && deferred <= current) return current;
    const uint32_t maximum = statefulVerticalCeiling(resource);
    const uint32_t ceiling = maximum ? maximum : UINT32_MAX;
    // A pending request is an absolute target, not another increment.
    const uint64_t requested = std::max<uint64_t>(uint64_t(current) + growth, deferred);
    return std::max(current, uint32_t(std::min<uint64_t>(requested, ceiling)));
  }

  bool statefulVerticalTargetFitsCounters(uint32_t cores, uint32_t memoryMB, uint32_t storageMB) const
  {
    // Worker topology uses 16 bits. Machine headroom is signed and
    // includes the disposable filesystem alongside persistent storage.
    if (cores <= UINT16_MAX && memoryMB <= INT32_MAX &&
        uint64_t(prodigyContainerStorageBackingMB(storageMB)) + plan.config.filesystemMB <= INT32_MAX) return true;
    std::fprintf(stderr, "Prodigy stateful resize exceeds resource counter range deploymentID=%llu cores=%u memoryMB=%u storageMB=%u filesystemMB=%u\n",
                 (unsigned long long)plan.config.deploymentID(), unsigned(cores), unsigned(memoryMB),
                 unsigned(storageMB), unsigned(plan.config.filesystemMB));
    return false;
  }

  bool dispatchDeferredStatefulScaleIntent(void)
  {
    if (plan.isStateful == false || deployingNewShardGroup || statefulWorkerTopologyUpgradePendingForAnyShardGroup() || waitingOnContainers.empty() == false || toSchedule.empty() == false)
    {
      return false;
    }
    // A version being replaced never grows: its successor already copied the
    // group count, so a group admitted here would exist in one version only.
    if (statefulScaleIntentOwnedBySuccessor())
    {
      return false;
    }
    if (statefulDeferredScaleIntentPending() == false)
    {
      clearDeferredStatefulScaleIntent();
      return false;
    }
    // An intent rests on samples from a steady cohort. While a member is
    // missing or unhealthy nothing dispatches; loadStress drops the intent.
    if (!statefulGrowthCohortSteady()) return false;

    const auto& live = plan.config;
    const uint32_t cores = statefulVerticalTarget(ScalingDimension::cpu, live.nLogicalCores, 0, deferredStatefulTargetLogicalCores);
    if (cores == live.nLogicalCores)
    {
      // The topology step was superseded. Let fresh scalar decisions run
      // without trying a same-width replacement for the rest of the bundle.
      clearDeferredStatefulScaleIntent();
      return false;
    }
    if (thisBrain == nullptr || !thisBrain->statefulTopologyRetirementActivationEnabled() ||
        !thisBrain->statefulScaleTargetSettled(live)) return false;
    auto target = live;
    target.nLogicalCores = cores;
    target.memoryMB = statefulVerticalTarget(ScalingDimension::memory, live.memoryMB, 0, deferredStatefulTargetMemoryMB);
    target.storageMB = statefulVerticalTarget(ScalingDimension::storage, live.storageMB, 0, deferredStatefulTargetStorageMB);
    if (!statefulVerticalTargetFitsCounters(cores, target.memoryMB, target.storageMB)) return false;
    if (tryArmStatefulTopology(target) != TopologyFit::ready) return false;
    persistDeferredStatefulScaleIntent();
    return true;
  }

  bool statefulScaleIntentOwnedBySuccessor(void) const
  {
    return next != nullptr || state == DeploymentState::decommissioning;
  }

  using ShardPlacements = std::array<Machine *, statefulShardGroupReplicaCount>;

  // A preparing record owns no resources. Select from ready machines only,
  // both before requesting it and again in the turn that constructs the group.
  bool selectNextStatefulShardGroup(ShardPlacements& selected, bool& shortfall)
  {
    shortfall = false;
    if (!thisBrain || !thisBrain->statefulServingRecoveryReady() || !plan.isStateful || plan.stateful.neverShard ||
        !nShardGroups || state == DeploymentState::failed || thisBrain->deploymentLaunchFenced(plan.config.deploymentID()) ||
        nShardGroups >= maxStatefulShardGroups || statefulScaleIntentOwnedBySuccessor() ||
        statefulWorkerTopologyUpgradePendingForAnyShardGroup() ||
        !waitingOnContainers.empty() || !toSchedule.empty() ||
        containersByShardGroup.countEntriesFor(nShardGroups) || racksByShardGroup.countEntriesFor(nShardGroups)) return false;

    for (uint32_t group = 0; group < nShardGroups; ++group)
      if (!containersByShardGroup.hasEntriesFor(group) || !shardGroupIsHealthy(group)) return false;

    const auto config = statefulConstructionConfigForShardGroup(nShardGroups);
    bytell_hash_map<Machine *, MachineResourcesDelta> deltas;
    bool surge = false;
    auto available = gatherMachinesForScheduling(nullptr, surge, deltas, false, false);
    size_t count = 0;
    while (available.hasValue() || available.advance())
    {
      auto [machine, ticket] = available.value();
      available.clearValue();
      if (ticket || !currentPlacementInventory(machine) ||
          machine->lifetime == MachineLifetime::spot || !thisBrain->machines.contains(machine) ||
          std::any_of(selected.begin(), selected.begin() + count, [&](Machine *other) {
            return other->uuid == machine->uuid || other->rack->uuid == machine->rack->uuid;
          }) ||
          !canPlaceReplicaForShardGroupOnRack(nShardGroups, machine->rack) ||
          machineHostsLiveShardGroupMember(machine, nShardGroups) ||
          !nFitOnMachine(this, machine, 1, noResourceDelta, &config, false, false)) continue;
      selected[count++] = machine;
      if (count == selected.size()) return true;
    }

    // Missing inventory cannot justify a competing scale action.
    shortfall = !available.blocked() && completePlacementInventory();
    return false;
  }

  bool canFundNextStatefulShardGroup(bool& shortfall)
  {
    ShardPlacements selected = {};
    return selectNextStatefulShardGroup(selected, shortfall);
  }

  // The only way a stateful deployment gains a shard group: an autoscale
  // tick whose scaler fires against the current metric window, at a moment
  // growth is ready. Exactly one group, and nTargetBase stays the sum of
  // every group's members.
  bool admitNextStatefulShardGroup(bool *shortfall = nullptr)
  {
    if (shortfall) *shortfall = false;
    if (deployingNewShardGroup) return false;
    return spinNextStatefulShardGroup(shortfall);
  }

  bool stageStatefulPlacements(const Vector<StatefulPlacement>& selected, const ApplicationConfig& config, uint32_t epoch)
  {
    // Stage every fallible assignment before indexing any member. No yield,
    // compaction, provider claim or dispatch may intervene here.
    Vector<uint128_t> identities;
    for (size_t i = 0; i < selected.size(); ++i)
    {
      const uint128_t uuid = thisBrain->allocateContainerUUID(0, identities);
      if (!uuid) return false;
      identities.push_back(uuid);
    }
    Vector<Vector<uint32_t>> memory(selected.size());
    Vector<Vector<AssignedGPUDevice>> devices(selected.size());
    for (size_t i = 0; i < selected.size(); ++i)
    {
      if (!prodigyTakeAssignedGPUsForScheduling(selected[i].machine, nullptr, nullptr, config, memory[i], devices[i]))
      {
        for (size_t j = 0; j < i; ++j) prodigyReleaseWholeGPUSlots(selected[j].machine, memory[j], &devices[j]);
        return false;
      }
    }
    for (size_t i = 0; i < selected.size(); ++i)
    {
      auto [machine, group] = selected[i];
      auto *member = indexAllocatedContainer(machine, ApplicationLifetime::base, identities[i],
                                             std::move(memory[i]), std::move(devices[i]));
      member->shardGroup = group;
      configureStatefulPlacement(member, epoch);
      containersByShardGroup.insert(group, member);
      chargeStatefulPlacement(machine, config, group);
      toSchedule.push_back(planStatefulConstruction(machine, member, topologyUpgradeConstructionDataStrategy(group)));
    }
    return true;
  }

  // Tell one member the deployment's current group count. Prodigy plans no
  // slot ranges; what the count means for ownership belongs to the database.
  void sendStatefulShardGroups(ContainerView *member, uint32_t groups)
  {
    if (member == nullptr || !plan.isStateful || plan.stateful.neverShard || groups == 0 ||
        member->deploymentID != plan.config.deploymentID() || member->shardGroup >= groups) return;
    StatefulShardGroups frame;
    frame.deploymentID = plan.config.deploymentID();
    frame.shardGroup = member->shardGroup;
    frame.groups = groups;
    String encoded;
    if (!prodigyStatefulShardGroupsValid(frame) || !BitseryEngine::serialize(encoded, frame)) return;
    member->proxySend(NeuronTopic::statefulShardGroups, member->uuid, encoded);
  }

  bool spinNextStatefulShardGroup(bool *shortfall = nullptr)
  {
    if (!thisBrain || !thisBrain->statefulScaleTargetSettled(plan.config)) return false;
    if (heldMemberBlocks(std::string_view("shard growth"))) return false;
    ShardPlacements selected = {};
    bool ignored = false;
    if (!selectNextStatefulShardGroup(selected, shortfall ? *shortfall : ignored)) return false;

    Vector<StatefulPlacement> placements;
    for (Machine *machine : selected) placements.push_back({machine, nShardGroups});
    if (!stageStatefulPlacements(placements, statefulConstructionConfigForShardGroup(nShardGroups), 0)) return false;

    // The staged cohort funds the group; a pending shard request is spent.
    clearMachineCapacityDemand(ApplicationLifetime::base, 0, MachineCapacityDemand::Purpose::shard);
    deployingNewShardGroup = true;
    statefulShardGrowthHeldSinceMs = 0;
    nShardGroups += 1;
    // Existing members learn the new count before the new group pairs with them.
    for (ContainerView *member : containers)
    {
      if (member && member->shardGroup + 1 < nShardGroups && member->state != ContainerState::destroying &&
          member->state != ContainerState::destroyed) sendStatefulShardGroups(member, nShardGroups);
    }
    recomputeStatefulBaseTargetFromShardGroups();
    autoscaleTrace("autoscale shardGrowthAdmitted deploymentID=%llu shardGroups=%u base=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nShardGroups),
                   unsigned(nTargetBase));
    schedule(nullptr);
    return true;
  }

  void clearStatefulWorkerTopologyUpgradeOperation(void)
  {
    cancelStatefulWorkerTopologyUpgradeRollbackTimer();
    cancelStatefulWorkerTopologyGreenBootstrapWatch();

    bytell_hash_set<uint32_t> lockedShardGroups = statefulWorkerTopologyLockedShardGroups;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || lockedShardGroups.contains(container->shardGroup) == false)
      {
        continue;
      }

      container->clearStatefulTopologyCutoverBarrier();
    }

    statefulWorkerTopologyUpgradePending = false;
    statefulWorkerTopologyUpgradePhase = StatefulWorkerTopologyUpgradePhase::none;
    statefulWorkerTopologyUpgradeOperationID = 0;
    statefulWorkerTopologyUpgradeSourceWorkerCount = 0;
    statefulWorkerTopologyUpgradeTargetWorkerCount = 0;
    statefulWorkerTopologyUpgradeSourceEpoch = 0;
    statefulWorkerTopologyUpgradeTargetEpoch = 0;
    statefulWorkerTopologyUpgradeTargetLogicalCores = 0;
    statefulWorkerTopologyUpgradeTargetMemoryMB = 0;
    statefulWorkerTopologyUpgradeTargetStorageMB = 0;
    statefulWorkerTopologyUpgradePhaseChangedAtMs = 0;
    statefulWorkerTopologyLockedShardGroups.clear();
    persistStatefulWorkerTopologyUpgradeOperation();
  }

private:

  void cancelStatefulWorkerTopologyUpgradeRollbackTimer(void)
  {
    if (statefulWorkerTopologyRollbackTimer.isLive())
    {
      Ring::queueCancelTimeout(&statefulWorkerTopologyRollbackTimer);
    }
  }

  void armStatefulWorkerTopologyUpgradeRollbackTimer(void)
  {
    cancelStatefulWorkerTopologyUpgradeRollbackTimer();

    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining)
    {
      return;
    }

    const int64_t nowMs = Time::now<TimeResolution::ms>();
    const int64_t deadlineMs = statefulWorkerTopologyUpgradeRollbackDeadlineMs();
    if (deadlineMs == 0 || nowMs >= deadlineMs)
    {
      scheduleStatefulWorkerTopologyUpgradeBlueRetirement();
      return;
    }

    if (Ring::getRingFD() <= 0)
    {
      return;
    }

    statefulWorkerTopologyRollbackTimer.setTimeoutMs(uint64_t(deadlineMs - nowMs));
    statefulWorkerTopologyRollbackTimer.dispatcher = this;
    statefulWorkerTopologyRollbackTimer.flags = uint64_t(DeploymentTimeoutFlags::statefulTopologyRollbackWindow);
    Ring::queueTimeout(&statefulWorkerTopologyRollbackTimer);
  }

  void statefulWorkerTopologyUpgradeRollbackWindowExpired(void)
  {
    scheduleStatefulWorkerTopologyUpgradeBlueRetirement();
  }

  static void clearStatefulWorkerTopologyCutoverBarrier(ContainerView *container)
  {
    if (container != nullptr)
    {
      container->clearStatefulTopologyCutoverBarrier();
    }
  }

  bool containerHasStatefulWorkerTopologyCutoverBarrier(const ContainerView *container) const
  {
    return (container != nullptr && container->hasStatefulTopologyCutoverBarrier(
                                        statefulWorkerTopologyUpgradeSourceEpoch,
                                        statefulWorkerTopologyUpgradeTargetEpoch));
  }

  bool containerUsesStatefulWorkerTopologyUpgradeTarget(const ContainerView *container) const
  {
    if (container == nullptr || container->isStateful == false)
    {
      return false;
    }

    const StatefulTopology& topology = container->explicitStatefulTopology;
    return (topology.operationID == statefulWorkerTopologyUpgradeOperationID && topology.topologyEpoch == statefulWorkerTopologyUpgradeTargetEpoch);
  }

  bool containerUsesStatefulWorkerTopologyUpgradeSource(const ContainerView *container) const
  {
    if (container == nullptr || container->isStateful == false)
    {
      return false;
    }

    const StatefulTopology& topology = container->explicitStatefulTopology;
    return (topology.operationID == statefulWorkerTopologyUpgradeOperationID && topology.topologyEpoch == statefulWorkerTopologyUpgradeSourceEpoch);
  }

  StatefulTopology statefulWorkerTopologyUpgradeSteadyTargetTopology(uint32_t shardGroup) const
  {
    StatefulTopology topology = {};
    topology.shardGroup = shardGroup;
    topology.topologyEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.workerCount = statefulWorkerTopologyUpgradeTargetWorkerCount;
    topology.servingMode = StatefulTopologyServingMode::serve;
    topology.sourceEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.targetEpoch = statefulWorkerTopologyUpgradeTargetEpoch;
    topology.bridgeMode = StatefulTopologyBridgeMode::none;
    return topology;
  }

  void updateVerticalAdjustmentForStatefulWorkerTopologyTarget(const ApplicationConfig& targetConfig)
  {
    if (verticalResourceBaseInitialized == false)
    {
      return;
    }

    auto adjustmentFromTarget = [](uint32_t base, uint32_t target) -> int32_t {
      int64_t delta = int64_t(target) - int64_t(base);
      if (delta > int64_t(std::numeric_limits<int32_t>::max()))
      {
        delta = int64_t(std::numeric_limits<int32_t>::max());
      }
      else if (delta < int64_t(std::numeric_limits<int32_t>::min()))
      {
        delta = int64_t(std::numeric_limits<int32_t>::min());
      }

      return int32_t(delta);
    };

    verticalAdjustment_nLogicalCores = adjustmentFromTarget(verticalResourceBase_nLogicalCores, targetConfig.nLogicalCores);
    verticalAdjustment_memoryMB = adjustmentFromTarget(verticalResourceBase_memoryMB, targetConfig.memoryMB);
    verticalAdjustment_storageMB = adjustmentFromTarget(verticalResourceBase_storageMB, targetConfig.storageMB);
  }

  void recountStatefulDeploymentCountersFromLiveContainers(void)
  {
    if (plan.isStateful == false)
    {
      return;
    }

    nDeployedBase = 0;
    nDeployedCanary = 0;
    nDeployedSurge = 0;
    nHealthyBase = 0;
    nHealthyCanary = 0;
    nHealthySurge = 0;

    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->state == ContainerState::destroyed)
      {
        continue;
      }

      switch (container->lifetime)
      {
        case ApplicationLifetime::base:
          {
            nDeployedBase += 1;
            if (container->state == ContainerState::healthy)
            {
              nHealthyBase += 1;
            }
            break;
          }
        case ApplicationLifetime::canary:
          {
            nDeployedCanary += 1;
            if (container->state == ContainerState::healthy)
            {
              nHealthyCanary += 1;
            }
            break;
          }
        case ApplicationLifetime::surge:
          {
            nDeployedSurge += 1;
            if (container->state == ContainerState::healthy)
            {
              nHealthySurge += 1;
            }
            break;
          }
      }
    }
  }

  bool statefulWorkerTopologyUpgradeBlueRetired(void) const
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining)
    {
      return false;
    }

    uint32_t observedTargets = 0;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false)
      {
        continue;
      }

      if (containerUsesStatefulWorkerTopologyUpgradeSource(container))
      {
        return false;
      }

      if (containerUsesStatefulWorkerTopologyUpgradeTarget(container))
      {
        ++observedTargets;
      }
    }

    return (observedTargets == uint32_t(statefulWorkerTopologyLockedShardGroups.size() * 3));
  }

  void completeStatefulWorkerTopologyUpgradeIfReady(void)
  {
    if (thisBrain == nullptr || !thisBrain->statefulTopologyRetirementSettled(
          plan.config.deploymentID(), statefulWorkerTopologyUpgradeOperationID)) return;
    if (waitingOnContainers.empty() == false || toSchedule.empty() == false)
    {
      return;
    }

    if (statefulWorkerTopologyUpgradeBlueRetired() == false)
    {
      return;
    }

    if (!thisBrain->prepareStatefulServingTransition(this, StatefulWorkerTopologyUpgradePhase::none) ||
        !thisBrain->restoreStatefulServingDecision(this)) return;

    dispatchDeferredStatefulScaleIntent();
  }

  void rollbackStatefulWorkerTopologyUpgradeCutover(void)
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining)
    {
      return;
    }

    if (statefulWorkerTopologyUpgradeRollbackEligible() == false)
    {
      scheduleStatefulWorkerTopologyUpgradeBlueRetirement();
      return;
    }

    bool haveSource = false;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false || containerUsesStatefulWorkerTopologyUpgradeSource(container) == false)
      {
        continue;
      }

      if (container->state != ContainerState::destroyed && container->state != ContainerState::destroying && container->state != ContainerState::aboutToDestroy)
      {
        haveSource = true;
        break;
      }
    }

    if (haveSource == false)
    {
      return;
    }

    if (thisBrain == nullptr ||
        !thisBrain->prepareStatefulServingTransition(this, StatefulWorkerTopologyUpgradePhase::greenBootstrap)) return;
    (void)thisBrain->restoreStatefulServingDecision(this);
  }

  void scheduleStatefulWorkerTopologyUpgradeBlueRetirement(void)
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::blueDraining)
    {
      return;
    }
    // Constructive retirement never retires a held member; it waits.
    if (heldMemberBlocks(std::string_view("constructive retirement"))) return;

    // This call may start an asynchronous durable-authority admission.  It
    // deliberately queues no destruction until that owner re-enters here.
    if (thisBrain == nullptr || thisBrain->statefulTopologyRetirementActivationEnabled() == false ||
        thisBrain->prepareStatefulTopologyRetirement(this) == false)
    {
      return;
    }

    bool queued = false;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false || containerUsesStatefulWorkerTopologyUpgradeSource(container) == false || container->plannedWork != nullptr)
      {
        continue;
      }

      switch (container->state)
      {
        case ContainerState::planned:
        case ContainerState::scheduled:
        case ContainerState::healthy:
        case ContainerState::crashedRestarting:
          {
            scheduleStatefulDestruction(container);
            queued = true;
            break;
          }
        default:
          break;
      }
    }

    if (queued)
    {
      schedule(nullptr);
    }
  }

  void statefulWorkerTopologyGreenBootstrapCounts(uint32_t& expected, uint32_t& observed, uint32_t& ready, uint32_t& barrier) const
  {
    expected = uint32_t(statefulWorkerTopologyLockedShardGroups.size() * 3);
    observed = ready = barrier = 0;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false ||
          containerUsesStatefulWorkerTopologyUpgradeTarget(container) == false) continue;
      ++observed;
      if (container->state == ContainerState::healthy && container->runtimeReady) ++ready;
      if (containerHasStatefulWorkerTopologyCutoverBarrier(container)) ++barrier;
    }
  }

public:

  // Green bootstrap has no fixed deadline: seeding takes as long as the data
  // needs. It fails when nothing advances for the application's recovery
  // stall window (prodigyRecoveryStallMs): no green member launches, turns
  // healthy and runtime-ready, reports its cutover barrier, or advances its
  // own recovery. The failure is reported, naming what each member lacks;
  // blue keeps serving and nothing is retired, and a late signal still cuts
  // over.
  void cancelStatefulWorkerTopologyGreenBootstrapWatch(void)
  {
    if (statefulWorkerTopologyGreenBootstrapTimer.isLive())
    {
      Ring::queueCancelTimeout(&statefulWorkerTopologyGreenBootstrapTimer);
      statefulWorkerTopologyGreenBootstrapTimer.clear();
    }
    statefulWorkerTopologyGreenLastAdvanceMs = 0;
    statefulWorkerTopologyGreenSeenObserved = 0;
    statefulWorkerTopologyGreenSeenReady = 0;
    statefulWorkerTopologyGreenSeenBarrier = 0;
    statefulWorkerTopologyGreenBootstrapStall.clear();
  }

  void restartStatefulWorkerTopologyGreenBootstrapWatch(int64_t sinceMs)
  {
    cancelStatefulWorkerTopologyGreenBootstrapWatch();
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false ||
        statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::greenBootstrap) return;
    uint32_t expected = 0;
    statefulWorkerTopologyGreenBootstrapCounts(expected, statefulWorkerTopologyGreenSeenObserved,
        statefulWorkerTopologyGreenSeenReady, statefulWorkerTopologyGreenSeenBarrier);
    statefulWorkerTopologyGreenLastAdvanceMs = sinceMs > 0 ? sinceMs : Time::now<TimeResolution::ms>();
    armStatefulWorkerTopologyGreenBootstrapTimer(Time::now<TimeResolution::ms>());
  }

  int64_t statefulWorkerTopologyGreenBootstrapDeadlineMs(void) const
  {
    return statefulWorkerTopologyGreenLastAdvanceMs + prodigyRecoveryStallMs(plan.config);
  }

  void armStatefulWorkerTopologyGreenBootstrapTimer(int64_t nowMs)
  {
    if (statefulWorkerTopologyGreenBootstrapTimer.isLive() || Ring::getRingFD() <= 0) return;
    const int64_t remainingMs = std::max<int64_t>(statefulWorkerTopologyGreenBootstrapDeadlineMs() - nowMs, 1);
    statefulWorkerTopologyGreenBootstrapTimer.setTimeoutMs(uint64_t(remainingMs));
    statefulWorkerTopologyGreenBootstrapTimer.dispatcher = this;
    statefulWorkerTopologyGreenBootstrapTimer.flags = uint64_t(DeploymentTimeoutFlags::statefulTopologyGreenBootstrapStall);
    Ring::queueTimeout(&statefulWorkerTopologyGreenBootstrapTimer);
  }

  // What each locked group and green member still lacks for cutover.
  String statefulWorkerTopologyGreenBootstrapMissing(void) const
  {
    String missing = {};
    auto append = [&](const String& item) {
      if (missing.size() + 2 + item.size() > 2048) return;
      if (missing.size()) missing.append(", "_ctv);
      missing.append(item);
    };
    for (uint32_t group : statefulWorkerTopologyLockedShardGroups)
    {
      uint32_t launched = 0;
      for (const ContainerView *container : containers)
      {
        if (container == nullptr || container->shardGroup != group ||
            containerUsesStatefulWorkerTopologyUpgradeTarget(container) == false) continue;
        ++launched;
        String uuid = {};
        uuid.assignItoh(container->uuid);
        String item = {};
        if (container->state != ContainerState::healthy)
          item.snprintf<"member {} is not healthy"_ctv>(uuid);
        else if (container->runtimeReady == false)
          item.snprintf<"member {} is not runtime-ready"_ctv>(uuid);
        else if (container->statefulTopologyCutoverReady == false)
          item.snprintf<"member {} has not reported runtime.stateful.topology.cutover.ready"_ctv>(uuid);
        else if (container->statefulTopologyCutoverSourceEpoch != statefulWorkerTopologyUpgradeSourceEpoch)
          item.snprintf<"member {} reports runtime.stateful.topology.cutover.source_epoch {itoa}, not {itoa}"_ctv>(
              uuid, container->statefulTopologyCutoverSourceEpoch, statefulWorkerTopologyUpgradeSourceEpoch);
        else if (container->statefulTopologyCutoverTargetEpoch != statefulWorkerTopologyUpgradeTargetEpoch)
          item.snprintf<"member {} reports runtime.stateful.topology.cutover.target_epoch {itoa}, not {itoa}"_ctv>(
              uuid, container->statefulTopologyCutoverTargetEpoch, statefulWorkerTopologyUpgradeTargetEpoch);
        else continue;
        append(item);
      }
      if (launched < 3)
      {
        String item = {};
        item.snprintf<"shard group {itoa} has {itoa} of 3 green members launched"_ctv>(group, launched);
        append(item);
      }
    }
    return missing;
  }

  void checkStatefulWorkerTopologyGreenBootstrapProgress(int64_t nowMs)
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false ||
        statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::greenBootstrap ||
        statefulWorkerTopologyGreenLastAdvanceMs <= 0) return;
    uint32_t expected = 0, observed = 0, ready = 0, barrier = 0;
    statefulWorkerTopologyGreenBootstrapCounts(expected, observed, ready, barrier);
    bool advanced = observed > statefulWorkerTopologyGreenSeenObserved || ready > statefulWorkerTopologyGreenSeenReady ||
                    barrier > statefulWorkerTopologyGreenSeenBarrier;
    int64_t lastAdvanceMs = advanced ? nowMs : statefulWorkerTopologyGreenLastAdvanceMs;
    for (const ContainerView *container : containers)
      if (container != nullptr && statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) &&
          containerUsesStatefulWorkerTopologyUpgradeTarget(container) && container->recoveryProgressReported &&
          container->recoveryLastAdvanceMs > lastAdvanceMs) lastAdvanceMs = container->recoveryLastAdvanceMs;
    statefulWorkerTopologyGreenSeenObserved = observed;
    statefulWorkerTopologyGreenSeenReady = ready;
    statefulWorkerTopologyGreenSeenBarrier = barrier;
    if (lastAdvanceMs > statefulWorkerTopologyGreenLastAdvanceMs)
    {
      statefulWorkerTopologyGreenLastAdvanceMs = lastAdvanceMs;
      statefulWorkerTopologyGreenBootstrapStall.clear();
    }
    else if (nowMs >= statefulWorkerTopologyGreenBootstrapDeadlineMs() && statefulWorkerTopologyGreenBootstrapStall.empty())
    {
      String missing = statefulWorkerTopologyGreenBootstrapMissing();
      if (missing.empty()) missing.assign("cutover is ready but has not committed"_ctv);
      statefulWorkerTopologyGreenBootstrapStall.assign(missing);
      String message = {};
      message.snprintf<"worker topology upgrade failed in green bootstrap: nothing advanced for {itoa} ms ({itoa} of {itoa} green members launched, {itoa} healthy and runtime-ready, {itoa} reporting the cutover barrier); missing: {}. Blue keeps serving; operator action required"_ctv>(
          uint64_t(nowMs - statefulWorkerTopologyGreenLastAdvanceMs), observed, expected, ready, barrier, missing);
      std::fprintf(stderr, "stateful topology green bootstrap stalled deploymentID=%llu: %s\n",
                   (unsigned long long)plan.config.deploymentID(), message.c_str());
      if (thisBrain) thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }
    // Keep watching: a later advance clears the failure, and cutover still
    // commits if every barrier arrives.
    const int64_t deadlineMs = statefulWorkerTopologyGreenBootstrapDeadlineMs();
    if (statefulWorkerTopologyGreenBootstrapStall.empty() == false || deadlineMs <= nowMs)
    {
      if (statefulWorkerTopologyGreenBootstrapTimer.isLive() || Ring::getRingFD() <= 0) return;
      statefulWorkerTopologyGreenBootstrapTimer.setTimeoutMs(uint64_t(prodigyRecoveryStallMs(plan.config)));
      statefulWorkerTopologyGreenBootstrapTimer.dispatcher = this;
      statefulWorkerTopologyGreenBootstrapTimer.flags = uint64_t(DeploymentTimeoutFlags::statefulTopologyGreenBootstrapStall);
      Ring::queueTimeout(&statefulWorkerTopologyGreenBootstrapTimer);
      return;
    }
    armStatefulWorkerTopologyGreenBootstrapTimer(nowMs);
  }

  // The deployment report's line for a worker topology upgrade: its phase,
  // how far green has come, and the stall deadline or the failure.
  void reportStatefulWorkerTopologyUpgrade(DeploymentStatusReport& report, int64_t nowMs) const
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false) return;
    String line = {};
    const uint64_t sinceMs = uint64_t(std::max<int64_t>(nowMs - statefulWorkerTopologyUpgradePhaseChangedAtMs, 0));
    if (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::greenBootstrap)
    {
      uint32_t expected = 0, observed = 0, ready = 0, barrier = 0;
      statefulWorkerTopologyGreenBootstrapCounts(expected, observed, ready, barrier);
      if (statefulWorkerTopologyGreenBootstrapStall.size())
        line.snprintf<"worker topology upgrade failed in greenBootstrap after {itoa} ms: {itoa} of {itoa} green launched, {itoa} ready, {itoa} with cutover barrier; missing: {}; operator action required"_ctv>(
            sinceMs, observed, expected, ready, barrier, statefulWorkerTopologyGreenBootstrapStall);
      else
        line.snprintf<"worker topology upgrade greenBootstrap for {itoa} ms: {itoa} of {itoa} green launched, {itoa} ready, {itoa} with cutover barrier; fails if nothing advances in {itoa} ms"_ctv>(
            sinceMs, observed, expected, ready, barrier,
            uint64_t(std::max<int64_t>(statefulWorkerTopologyGreenBootstrapDeadlineMs() - nowMs, 0)));
    }
    else if (statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::blueDraining)
      line.snprintf<"worker topology upgrade blueDraining for {itoa} ms"_ctv>(sinceMs);
    else return;
    if (report.rolloutHold.size() + 2 + line.size() > 4096) return;
    if (report.rolloutHold.size()) report.rolloutHold.append("; "_ctv);
    report.rolloutHold.append(line);
  }

private:

  bool statefulWorkerTopologyUpgradeGreenReadyForCutover(void) const
  {
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false || statefulWorkerTopologyUpgradePhase != StatefulWorkerTopologyUpgradePhase::greenBootstrap)
    {
      return false;
    }

    const uint32_t expectedTargets = uint32_t(statefulWorkerTopologyLockedShardGroups.size() * 3);
    uint32_t observedTargets = 0;
    uint32_t readyTargets = 0;

    for (ContainerView *container : containers)
    {
      if (container == nullptr || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false || containerUsesStatefulWorkerTopologyUpgradeTarget(container) == false)
      {
        continue;
      }

      ++observedTargets;
      if (container->state == ContainerState::healthy && container->runtimeReady && containerHasStatefulWorkerTopologyCutoverBarrier(container))
      {
        ++readyTargets;
      }
    }

    return (expectedTargets > 0 && observedTargets == expectedTargets && readyTargets == expectedTargets);
  }

  void commitStatefulWorkerTopologyUpgradeCutover(void)
  {
    if (statefulWorkerTopologyUpgradeGreenReadyForCutover() == false)
    {
      return;
    }

    if (thisBrain == nullptr || !thisBrain->statefulServingRecoveryReady() ||
        !thisBrain->prepareStatefulServingTransition(this, StatefulWorkerTopologyUpgradePhase::blueDraining)) return;
    (void)thisBrain->restoreStatefulServingDecision(this);
  }

  void reconcileLiveStatefulTopologyServices(ContainerView *container, bool publish = true, int clientSelection = -1)
  {
    if (container == nullptr || container->isStateful == false || thisBrain == nullptr || (publish && thisBrain->mesh == nullptr))
    {
      return;
    }

    StatefulMeshRoles roles = container->effectiveStatefulMeshRoles(plan);
    StatefulTopology topology = container->effectiveStatefulTopology(plan);

    auto ensureAdvertisement = [&](uint64_t service, ContainerState startAt, ContainerState stopAt) -> void {
      if (service == 0)
      {
        return;
      }

      auto it = container->advertisements.find(service);
      const bool declared = it == container->advertisements.end();
      if (declared)
      {
        uint16_t port = container->getRandomAdvertisementPort();
        it = container->advertisements.emplace(service, Advertisement(service, startAt, stopAt, port)).first;
        container->advertisingOnPorts.insert(it->second.port);
        if (publish && service == roles.client) traceStatefulClientDeclaration("reconcile-add", container);
      }

      if (startAt == ContainerState::scheduled)
      {
        if (container->state == ContainerState::scheduled || container->state == ContainerState::healthy)
        {
          if (publish) thisBrain->mesh->advertise(service, container, it->second.port, false);
        }
      }
      else if (startAt == ContainerState::healthy && container->state == ContainerState::healthy)
      {
        // A promoted listener is already healthy. No later startup event
        // will deliver the advertiser half of a new all-member pairing.
        if (publish) thisBrain->mesh->advertise(service, container, it->second.port, service == roles.client);
      }
      // A single-holder advertisement may need its first holder.  Only a
      // newly declared one is a member change that earns its own notice; a
      // re-applied declaration (a restored serving decision) already has it.
      if (publish && prodigyPlanAdvertisementIsSingleHolder(plan, service))
        thisBrain->reconcileSingleHolderService(service, declared ? container : nullptr);
    };

    auto eraseAdvertisement = [&](uint64_t service) -> void {
      if (service == 0)
      {
        return;
      }

      auto it = container->advertisements.find(service);
      if (it == container->advertisements.end())
      {
        return;
      }

      container->advertisingOnPorts.erase(it->second.port);
      const bool singleHolder = prodigyPlanAdvertisementIsSingleHolder(plan, service);
      if (publish) thisBrain->mesh->stopAdvertisement(service, container, service == roles.client);
      container->advertisements.erase(it);
      // A member that no longer declares the role cannot keep holding it.
      if (publish && singleHolder) thisBrain->reconcileSingleHolderService(service);
      if (publish && service == roles.client) traceStatefulClientDeclaration("reconcile-remove", container);
    };

    auto ensureSubscription = [&](uint64_t service, ContainerState startAt, ContainerState stopAt, SubscriptionNature nature) -> void {
      if (service == 0)
      {
        return;
      }

      auto it = container->subscriptions.find(service);
      if (it == container->subscriptions.end())
      {
        it = container->subscriptions.emplace(service, Subscription(service, startAt, stopAt, nature)).first;
      }

      // An added or re-declared subscription active at the member's state
      // subscribes now; equality with a later state change would miss it.
      if (publish && serviceBlueprintActiveAtContainerState(it->second, container->state))
        thisBrain->mesh->subscribe(service, container, it->second.nature, false);
    };

    auto eraseSubscription = [&](uint64_t service) -> void {
      if (service == 0)
      {
        return;
      }

      auto it = container->subscriptions.find(service);
      if (it == container->subscriptions.end())
      {
        return;
      }

      if (publish) thisBrain->mesh->stopSubscription(service, container, it->second.nature, false);
      container->subscriptions.erase(it);
    };

    if (roles.topologyBridge != 0 && prodigyStatefulTopologyShouldAdvertiseBridge(topology))
    {
      ensureAdvertisement(roles.topologyBridge, ContainerState::scheduled, ContainerState::destroying);
    }
    else
    {
      eraseAdvertisement(roles.topologyBridge);
    }

    if (roles.topologyBridge != 0 && prodigyStatefulTopologyShouldSubscribeBridge(topology))
    {
      ensureSubscription(roles.topologyBridge, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
    }
    else
    {
      eraseSubscription(roles.topologyBridge);
    }

    if (prodigyStatefulGreenClientReservation(plan.stateful.writerMode == StatefulWriterMode::allMasters, topology))
    {
      auto client = container->advertisements.find(roles.client);
      if (client != container->advertisements.end() && client->second.startAt != ContainerState::none)
      {
        if (publish) thisBrain->mesh->stopAdvertisement(roles.client, container, true);
        client->second.startAt = ContainerState::none;
      }
    }
    else if (prodigyStatefulTopologyServesClients(topology) == false)
    {
      eraseAdvertisement(roles.client);
    }
    else if (roles.client != 0)
    {
      // Every serving member declares its group's client role.  Under a
      // single holder (writerMode not allMasters) the mesh pairs only the
      // durable holder with other applications; a durable serving decision
      // may still restrict the declaration (clientSelection).
      const bool shouldAdvertiseClient = clientSelection >= 0 ? clientSelection != 0 : true;

      if (shouldAdvertiseClient)
      {
        auto client = container->advertisements.find(roles.client);
        if (plan.stateful.writerMode == StatefulWriterMode::allMasters && topology.operationID &&
            topology.topologyEpoch == topology.targetEpoch && client != container->advertisements.end() &&
            client->second.startAt == ContainerState::none)
          client->second.startAt = ContainerState::healthy;
        ensureAdvertisement(roles.client, ContainerState::healthy, ContainerState::destroying);
      }
      else
      {
        eraseAdvertisement(roles.client);
      }
    }
  }

  void reconcileStatefulWorkerTopologyUpgradeContainers(void)
  {
    if (thisBrain != nullptr && thisBrain->statefulServingDecisionExists(plan.config.deploymentID()))
    {
      (void)thisBrain->restoreStatefulServingDecision(this);
      return;
    }
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup() == false)
    {
      return;
    }

    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->isStateful == false || statefulWorkerTopologyLockedShardGroups.contains(container->shardGroup) == false)
      {
        continue;
      }

      const StatefulTopology& explicitTopology = container->explicitStatefulTopology;
      if (explicitTopology.operationID == statefulWorkerTopologyUpgradeOperationID && explicitTopology.topologyEpoch == statefulWorkerTopologyUpgradeTargetEpoch)
      {
        configureStatefulWorkerTopologyUpgradeTarget(container);
      }
      else
      {
        configureStatefulWorkerTopologyUpgradeSource(container);
      }

      reconcileLiveStatefulTopologyServices(container);
    }
  }

  bool isDecommissioning(void) const // it's possible the new deployment has to wait for this to complete work... and it won't be marked as decomissioning until after that?
  {
    if (operatorCancellationOwnsTransition)
    {
      return false;
    }
    if (next)
    {
      switch (next->state)
      {
        // A failed successor never takes over; retention retires it and
        // rolls any successor queued behind it forward from here.
        case DeploymentState::failed:
          {
            return false;
          }
        default: // no others possible

        // waitingToDeploy either means (still transitioning from n-2 deployment to n-1 deployment)
        // OR head is waiting for them to drain their scheduling queue
        case DeploymentState::waitingToDeploy: // technically this would be about to decommission
        case DeploymentState::canaries:
        case DeploymentState::deploying:
          {
            return true;
          }
      }
    }

    return false;
  }

public:

  // Sends a member its in-place grant. A Neuron on the master's bundle gets
  // the resize adoption request through the Brain, which sends it under the
  // member's deltaID once that id is durable; an older Neuron gets the
  // version-1 observation request when one is wanted.
  void sendResizeGrant(ContainerView *container, uint16_t cores, uint32_t memoryMB, uint32_t storageMB,
                       bool isDownscale, uint32_t graceSeconds, bool observe)
  {
    if (container == nullptr || container->machine == nullptr) return;
    const bool versioned = thisBrain != nullptr && thisBrain->statefulServingResourceObservationSupported(container->machine);
    if (versioned && thisBrain->dispatchResizeGrant(container, cores, memoryMB, storageMB, isDownscale, graceSeconds))
      return;
    if (observe && versioned)
      queueSend(container->machine, NeuronTopic::adjustContainerResources, container->uuid, cores, memoryMB, storageMB,
                isDownscale, graceSeconds, uint8_t(1));
    else
      queueSend(container->machine, NeuronTopic::adjustContainerResources, container->uuid, cores, memoryMB, storageMB,
                isDownscale, graceSeconds);
  }

  // The resize adoption request frame (observation version 2).
  void queueResizeAdoptionRequest(ContainerView *container, uint16_t cores, uint32_t memoryMB, uint32_t storageMB,
                                  bool isDownscale, uint32_t graceSeconds, uint64_t deltaID)
  {
    if (container == nullptr || container->machine == nullptr) return;
    queueSend(container->machine, NeuronTopic::adjustContainerResources, container->uuid, cores, memoryMB, storageMB,
              isDownscale, graceSeconds, ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion, deltaID);
  }

private:

  template <typename... Args>
  void queueSend(Machine *machine, NeuronTopic topic, Args&&...args)
  {
    if (machine == nullptr)
    {
      return;
    }

    uint32_t bytesBefore = machine->neuron.wBuffer.size();
    Message::construct(machine->neuron.wBuffer, topic, std::forward<Args>(args)...);
    bool closing = Ring::socketIsClosing(&machine->neuron);
    bool active = (closing == false && machine->neuron.isFixedFile && machine->neuron.fslot >= 0);
    uint32_t bytesAfter = machine->neuron.wBuffer.size();

#if PRODIGY_DEBUG
    if (topic == NeuronTopic::spinContainer || topic == NeuronTopic::killContainer || active == false || closing)
    {
      PRODIGY_DEBUG_LOG( "deployment queueSend topic=%u deploymentID=%llu machinePrivate4=%u active=%d closing=%d pendingSend=%d bytesBefore=%u bytesAfter=%u connected=%d fd=%d fslot=%d\n",
                   unsigned(topic),
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(machine->private4),
                   int(active),
                   int(closing),
                   int(machine->neuron.pendingSend),
                   unsigned(bytesBefore),
                   unsigned(bytesAfter),
                   int(machine->neuron.connected),
                   machine->neuron.fd,
                   machine->neuron.fslot);
      PRODIGY_DEBUG_FLUSH();
    }
#endif

    Ring::queueSend(&machine->neuron);
  }

  void queueDurableContainerSpin(
      Machine *machine,
      uint128_t containerUUID,
      uint128_t replaceContainerUUID,
      String bootstrap,
      ContainerPlan launchPlan,
      uint64_t initialOperationID = 0)
  {
    // The Neuron can keep a launched process alive across a Brain restart.
    // Do not make that process the only copy of its launch identity: persist
    // the canonical view first, then use the existing runtime-state fan-out
    // before dispatching the spin frame.
    BrainBase *brain = thisBrain;
    if (brain == nullptr || machine == nullptr)
    {
      return;
    }
    const uint64_t deploymentID = plan.config.deploymentID();
    const uint64_t authorityEpoch = brain->containerLaunchAuthorityEpoch();
    if (authorityEpoch == 0)
    {
      return;
    }
    DeferredDurableContainerSpin deferred = {
        .machine = machine,
        .containerUUID = containerUUID,
        .replaceContainerUUID = replaceContainerUUID,
        .bootstrap = std::move(bootstrap),
        .launchPlan = std::move(launchPlan),
        .initialOperationID = initialOperationID,
        .deploymentID = deploymentID,
        .authorityEpoch = authorityEpoch};

    ContainerView *launchContainer = currentDurableContainerSpin(brain, deferred);
    if (initialOperationID && (!launchContainer || replaceContainerUUID ||
        !brain->initialServingLaunchReady(this, initialOperationID, deferred.launchPlan, machine->uuid)))
    {
      deferred.waitingForServingAuthority = true;
      deferDurableContainerSpinForPersistence(std::move(deferred));
      return;
    }
    if (initialOperationID && deferred.launchPlan.statefulTopology.hasConditionalSlotExtension())
      prodigyPreserveConditionalSlot(launchContainer->explicitStatefulTopology, deferred.launchPlan.statefulTopology, true);
    const auto servingAdmission = initialOperationID ? BrainBase::StatefulServingLaunchAdmission::ready
        : brain->prepareStatefulServingLaunch(this, launchContainer, deferred.launchPlan, machine->uuid);
    if (servingAdmission == BrainBase::StatefulServingLaunchAdmission::pending)
    {
      // Authority ACK, not persistence capacity, owns this retry. Do not arm
      // the backpressure continuation and spin in the same loop.
      deferred.waitingForServingAuthority = true;
      deferDurableContainerSpinForPersistence(std::move(deferred));
      return;
    }
    if (servingAdmission == BrainBase::StatefulServingLaunchAdmission::rejected)
    {
      failDurableContainerSpinPersistence(brain, deferred, launchContainer,
          "stateful container launch is not admitted by serving authority"_ctv);
      return;
    }

    // A capacity miss has no side effects.  Preserve the scheduled owner and
    // retry it from the deployment's existing Ring dispatcher after the
    // current ArtifactIO completion has released its lease.  A rejected
    // admission is terminal and must not retain a polling continuation.
    const BrainBase::UpdateSelfPersistenceAdmission admission = brain->updateSelfPersistenceAdmission();
    if (admission == BrainBase::UpdateSelfPersistenceAdmission::backpressured)
    {
      deferDurableContainerSpinForPersistence(std::move(deferred));
      return;
    }
    if (admission == BrainBase::UpdateSelfPersistenceAdmission::rejected)
    {
      failDurableContainerSpinPersistence(brain, deferred, currentDurableContainerSpin(brain, deferred));
      return;
    }

    const std::weak_ptr<uint8_t> lifetime = brain->persistenceLifetime;
    deferred.persistenceInFlight = true;
    deferredDurableContainerSpins.push_back(std::move(deferred));
    brain->persistLocalRuntimeStateAsync(
        [brain, lifetime, this, deploymentID, containerUUID, replaceContainerUUID](bool durable) {
          if (lifetime.expired())
          {
            return;
          }
          // The callback resolves the retained record rather than a stale
          // capture: a state upload may have rebound it while this write ran.
          auto deploymentIt = brain->deployments.find(deploymentID);
          if (deploymentIt == brain->deployments.end() || deploymentIt->second != this)
          {
            releaseDurableContainerSpinReplacementWaiter(brain, deploymentID, replaceContainerUUID);
            return;
          }
          auto deferredIt = std::find_if(
              this->deferredDurableContainerSpins.begin(), this->deferredDurableContainerSpins.end(),
              [containerUUID](const DeferredDurableContainerSpin& pending) {
                return pending.containerUUID == containerUUID && pending.persistenceInFlight;
              });
          if (deferredIt == this->deferredDurableContainerSpins.end())
          {
            releaseDurableContainerSpinReplacementWaiter(brain, deploymentID, replaceContainerUUID);
            return;
          }
          DeferredDurableContainerSpin deferred = std::move(*deferredIt);
          this->deferredDurableContainerSpins.erase(deferredIt);
          deferred.persistenceInFlight = false;
          ContainerView *container = currentDurableContainerSpin(brain, deferred);
          if (container == nullptr)
          {
            releaseDurableContainerSpinReplacementWaiter(brain, deferred.deploymentID, deferred.replaceContainerUUID);
            return;
          }
          if (durable == false)
          {
            // Admission is preflighted before submission.  A false callback
            // is a failed durable receipt, even when another request happens
            // to fill the shared writer by the time it returns.
            failDurableContainerSpinPersistence(brain, deferred, container);
            return;
          }
          if (deferred.repersistAfterIdentityRebind)
          {
            // This receipt persisted the predecessor identity. Seal the
            // rebound bootstrap before a Neuron can receive it.
            deferred.repersistAfterIdentityRebind = false;
            deferDurableContainerSpinForPersistence(std::move(deferred));
            return;
          }
          if (deferred.initialOperationID &&
              !brain->initialServingLaunchReady(this, deferred.initialOperationID, deferred.launchPlan, deferred.machine->uuid))
          {
            deferred.waitingForServingAuthority = true;
            deferDurableContainerSpinForPersistence(std::move(deferred));
            return;
          }
          // A survivor can lose its confirmed allocation while the local
          // launch record is being persisted. A positional predecessor can
          // also have been fenced in that interval, even if the move ended.
          if (const auto *move = deferred.launchPlan.isStateful ? brain->memberRelocation(deploymentID) : nullptr;
              ((move && move->replacementContainerUUID == containerUUID) ||
               (!deferred.initialOperationID && deferred.launchPlan.statefulTopology.hasConditionalSlotExtension())) &&
              brain->prepareStatefulServingLaunch(this, container, deferred.launchPlan, deferred.machine->uuid) !=
                  BrainBase::StatefulServingLaunchAdmission::ready)
          {
            deferred.waitingForServingAuthority = true;
            deferDurableContainerSpinForPersistence(std::move(deferred));
            return;
          }
          // An in-place replacement takes its predecessor down right here;
          // every other member must still be healthy.
          ContainerView *replacingPredecessor = nullptr;
          if (deferred.replaceContainerUUID != 0)
          {
            auto replacingIt = brain->containers.find(deferred.replaceContainerUUID);
            if (replacingIt != brain->containers.end()) replacingPredecessor = replacingIt->second;
          }
          if (String refusal = routineStatefulVersionChangeRefusal(replacingPredecessor); refusal.size() > 0)
          {
            failDurableContainerSpinPersistence(brain, deferred, container, refusal);
            return;
          }
          if (durableContainerSpinMachineIdentityCurrent(brain, deferred) == false)
          {
            // The durable scheduled owner is replayable, but a reconnect can
            // invalidate the machine identity between persistence admission
            // and dispatch. Keep this exact launch queued until an accepted
            // state upload re-attests the target fragment. Neuron remains the
            // independent final validator and never sees a stale plan.
            deferred.waitingForMachineIdentity = true;
            deferDurableContainerSpinForPersistence(std::move(deferred));
            return;
          }
          if (deferred.replaceContainerUUID != 0)
          {
            // Keep the predecessor in the durable record until this exact
            // receipt has committed.  If the Brain dies here, replay can
            // still adopt the surviving predecessor instead of discovering
            // an unowned cgroup.
            auto replacingIt = brain->containers.find(deferred.replaceContainerUUID);
            if (replacingIt != brain->containers.end() && replacingIt->second != nullptr)
            {
              ContainerView *replacing = replacingIt->second;
              ApplicationDeployment *owner = containerDeploymentOwner(replacing);
              owner->releaseContainerPlacementCounts(replacing);
              if (replacing->state == ContainerState::healthy)
              {
                replacing->state = ContainerState::aboutToDestroy;
              }
              owner->destructContainer(replacing, false);
            }
          }
          brain->replicateContainerRuntimeStateToFollowers(container);
          prodigyTraceContainerStage("brain-launch-dispatch", deferred.deploymentID, deferred.containerUUID);
          container->initialDispatchOperation = deferred.initialOperationID;
          container->initialDispatchEpoch = deferred.initialOperationID ? deferred.authorityEpoch : 0;
          if (deferred.initialOperationID)
            queueSend(deferred.machine, NeuronTopic::spinContainer, deferred.replaceContainerUUID,
                      deferred.bootstrap, deferred.initialOperationID);
          else
            queueSend(deferred.machine, NeuronTopic::spinContainer, deferred.replaceContainerUUID, deferred.bootstrap);
          brain->requestContainerLaunchConfirmation(container);
        });
  }

  Vector<ScalerState> lastScalerStates;
  Vector<int64_t> lastHorizontalScalerEvaluationsMs;
  Vector<int64_t> lastVerticalScalerEvaluationsMs;
  bytell_hash_set<uint128_t> verticalResizeUnobservedMembers;
  uint64_t verticalResizeUnobservedResources = 0;
  int64_t verticalLastEffectiveResizeMs = 0;
  int64_t lastShardGrowthObservationMs = 0;

  void finishVerticalResizeObservation(int64_t observedAtMs)
  {
    verticalLastEffectiveResizeMs = std::max(verticalLastEffectiveResizeMs, observedAtMs);
    while (lastVerticalScalerEvaluationsMs.size() < plan.verticalScalers.size())
      lastVerticalScalerEvaluationsMs.emplace_back(0);
    for (size_t i = 0; i < plan.verticalScalers.size(); ++i)
    {
      if (verticalResizeUnobservedResources & ProdigyMetrics::maskForScalingDimension(plan.verticalScalers[i].resource))
        lastVerticalScalerEvaluationsMs[i] = std::max(lastVerticalScalerEvaluationsMs[i], observedAtMs);
    }
    verticalResizeUnobservedResources = 0;
  }

  void expectVerticalResizeObservation(const ContainerView *container)
  {
    if (plan.verticalScalers.empty()) return;
    uint64_t missing = 0;
    // A resize sent and not yet adopted (unanswered or deferred) is not
    // capacity gained, whatever the grant already is.
    if (thisBrain != nullptr && thisBrain->resizeAdoptionOutstanding(container->uuid))
      for (const VerticalScaler& scaler : plan.verticalScalers)
        missing |= ProdigyMetrics::maskForScalingDimension(scaler.resource);
    if (container->runtime_nLogicalCores != applicationSharedCPUCoreHint(plan.config))
      missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu);
    if (container->runtime_memoryMB != plan.config.totalMemoryMB())
      missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::memory);
    if (container->runtime_storageMB != plan.config.totalStorageMB())
      missing |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage);
    if (missing == 0) return;
    verticalResizeUnobservedMembers.insert(container->uuid);
    verticalResizeUnobservedResources |= missing;
  }

  void awaitVerticalResizeObservation(const ApplicationConfig& previous, int64_t observedAtMs)
  {
    // Both direct commits and steady authority restore install plan.config here.
    // A resize shortage prices memory and storage together, never CPU alone.
    if (const auto *demand = machineCapacityDemand(ApplicationLifetime::base, MachineCapacityDemand::Purpose::resize);
        demand &&
        (previous.memoryMB < demand->memoryMB || previous.storageMB < demand->storageMB) &&
        plan.config.memoryMB >= demand->memoryMB && plan.config.storageMB >= demand->storageMB)
      clearMachineCapacityDemand(ApplicationLifetime::base, 0, MachineCapacityDemand::Purpose::resize);

    if (plan.verticalScalers.empty()) return;
    uint64_t changed = 0;
    if (previous.nLogicalCores != plan.config.nLogicalCores)
      changed |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu);
    if (previous.memoryMB != plan.config.memoryMB)
      changed |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::memory);
    if (previous.storageMB != plan.config.storageMB)
      changed |= ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage);
    if (changed == 0) return;
    verticalResizeUnobservedResources |= changed;
    verticalResizeUnobservedMembers.clear();
    for (const ContainerView *container : containers)
    {
      if (container != nullptr && container->machine != nullptr && container->state != ContainerState::destroyed)
        expectVerticalResizeObservation(container);
    }
    if (verticalResizeUnobservedMembers.empty()) finishVerticalResizeObservation(observedAtMs);
  }

  static bool autoscaleTraceEnabled(void)
  {
    static int cached = -1;
    if (cached == -1)
    {
      const char *value = std::getenv("PRODIGY_AUTOSCALE_TRACE");
      cached = (value && value[0] == '1' && value[1] == '\0') ? 1 : 0;
    }

    return (cached == 1);
  }

  template <typename... Args>
  static void autoscaleTrace(const char *format, Args... args)
  {
    if (autoscaleTraceEnabled())
    {
      // This opt-in diagnostic must also work in release qualification builds.
      std::fprintf(stderr, format, args...);
      std::fflush(stderr);
    }
  }


  static bool servingStorageMember(const ContainerView& member, const DeploymentPlan& owner, uint32_t groups)
  {
    if (!member.uuid || !member.isStateful || member.deploymentID != owner.config.deploymentID() ||
        member.shardGroup >= groups || member.lifetime != ApplicationLifetime::base ||
        member.state != ContainerState::healthy || !member.runtimeReady || member.processLost ||
        member.recoveryHeld || member.inPlaceUpdateReceiptPending) return false;

    // A constructive standby can already advertise while it waits for a slot.
    const auto topology = member.effectiveStatefulTopology(owner);
    if (!prodigyStatefulTopologyServesClients(topology) || !topology.conditionalSlotValid() ||
        (topology.conditionalSlotRevision && !topology.conditionalSlot)) return false;

    const uint64_t client = member.effectiveStatefulMeshRoles(owner).client;
    auto declaration = member.advertisements.find(client);
    return client && declaration != member.advertisements.end() &&
           serviceBlueprintActiveAtContainerState(declaration->second, member.state);
  }

  static bool storagePressureValue(const MetricsStore::StoragePressure& pressure, double threshold, double& value)
  {
    if (!pressure.hasFresh) return false;
    // One full group can require growth even when siblings have no report.
    // Only a complete low reading can clear demand or start a quiet interval.
    if (pressure.fullestPct >= threshold)
      value = pressure.fullestPct;
    else if (pressure.allGroups && (pressure.complete || pressure.weightedPct >= threshold))
      value = pressure.weightedPct;
    else
      return false;
    return true;
  }

  // A stateful store decides growth only from a steady cohort: running, every
  // member healthy, nothing waiting or queued. A replacement returns the
  // deployment to deploying while the timer keeps firing.
  bool statefulGrowthCohortSteady(void)
  {
    if (state != DeploymentState::running || !waitingOnContainers.empty() || !toSchedule.empty()) return false;
    for (uint32_t group = 0; group < nShardGroups; ++group)
      if (!shardGroupIsHealthy(group)) return false;
    return true;
  }

  bool statefulGrowthPaused = false;

  void loadStress(int64_t queryTimeMs)
  {
    if (isDecommissioning())
    {
      co_return; // if we're decommissoning we obviously aren't going to spin up more instances due to load
    }
    // This timeout is one-shot. A temporary cohort or relocation hold
    // must still wake up to evaluate fresh samples when it clears.
    autoscaleTimer.setTimeoutSeconds(configuredAutoscalePeriodSeconds());
    Ring::queueTimeout(&autoscaleTimer);
    if (plan.isStateful)
    {
      // Samples from an unsteady cohort describe members that are gone or
      // not yet serving. Decide nothing, defer nothing, and on resumption
      // require fresh samples exactly as after a promotion.
      if (!statefulGrowthCohortSteady())
      {
        statefulGrowthPaused = true;
        // An intent deferred before the pause rests on samples from the old
        // cohort. Drop it; a fresh sample after the pause decides again.
        if (deferredStatefulTargetLogicalCores || deferredStatefulTargetMemoryMB || deferredStatefulTargetStorageMB)
          clearDeferredStatefulScaleIntent();
        const bool growthRule = std::any_of(plan.verticalScalers.begin(), plan.verticalScalers.end(), [](const VerticalScaler& scaler) {
          return scaler.direction == Scaler::Direction::upscale;
        });
        if (!growthRule) statefulShardGrowthHeldSinceMs = 0;
        else
        {
          lastScalerStates.clear();
          String reason = {};
          if (statefulShardGroupGrowthReady(&reason)) reason.assign("the deployment is not running"_ctv);
          holdStatefulShardGroupGrowth(reason, queryTimeMs);
        }
        autoscaleTrace("autoscale paused deploymentID=%llu state=%u\n",
                       (unsigned long long)plan.config.deploymentID(), unsigned(state));
        co_return;
      }
      if (statefulGrowthPaused)
      {
        statefulGrowthPaused = false;
        // The sample floor is the moment the cohort is seen steady again, on
        // the metrics' own clock, as after a shard group's handoff.
        recoverScalerEvaluationTime(Time::now<TimeResolution::ms>());
      }
      // A member whose step was refused moves first; samples from the cohort
      // decide again once it serves at the plan's grant.
      if (relocateRefusedStatefulMember())
      {
        autoscaleTrace("autoscale waiting on refused member deploymentID=%llu\n", (unsigned long long)plan.config.deploymentID());
        co_return;
      }
    }
    thisBrain->trimContainerMetrics(queryTimeMs);
    lastScalerStates.clear();
    autoscaleTrace("autoscale tick deploymentID=%llu hScalers=%u vScalers=%u queryMs=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.horizontalScalers.size()),
                   unsigned(plan.verticalScalers.size()),
                   (unsigned long long)queryTimeMs);

    struct PercentileWindow {
      bool hasSamples = false;
      bool samplesSorted = false;
      uint32_t nScalersForWindow = 0;
      Vector<float> baseSamples;
      bytell_hash_map<uint64_t, double> valuesByPercentileBits;
    };

    bytell_hash_map<uint64_t, bytell_hash_map<int64_t, PercentileWindow>> percentileByMetricWindow;
    bytell_hash_map<uint64_t, bytell_hash_map<int64_t, uint32_t>> scalerCountByMetricWindow;

    enum class IngressLatencyDimension : uint8_t {
      none = 0,
      queueWait = 1,
      handler = 2
    };

    struct IngressHistogramWindow {
      bool hasSamples = false;
      uint64_t fineTotal = 0;
      uint64_t fineBuckets[32] = {};
      bytell_hash_map<uint64_t, double> valuesByPercentileBits;
    };

    struct IngressMetricKeySet {
      uint64_t queueWaitComposite = 0;
      uint64_t handlerComposite = 0;

      uint64_t queueWaitFineBuckets[32] = {};
      uint64_t handlerFineBuckets[32] = {};

      IngressMetricKeySet()
      {
        queueWaitComposite = ProdigyMetrics::runtimeIngressQueueWaitCompositeKey();
        handlerComposite = ProdigyMetrics::runtimeIngressHandlerCompositeKey();

        for (uint32_t index = 0; index < 32; index++)
        {
          std::string indexText = std::to_string(index);

          String queueFineName;
          queueFineName.assign("runtime.ingress.queue_wait_us.fine.bucket."_ctv);
          queueFineName.append(indexText.data(), indexText.size());
          queueWaitFineBuckets[index] = ProdigyMetrics::metricKeyForName(queueFineName);

          String handlerFineName;
          handlerFineName.assign("runtime.ingress.handler_us.fine.bucket."_ctv);
          handlerFineName.append(indexText.data(), indexText.size());
          handlerFineBuckets[index] = ProdigyMetrics::metricKeyForName(handlerFineName);
        }
      }
    };

    static const IngressMetricKeySet ingressMetricKeys;
    bytell_hash_map<uint8_t, bytell_hash_map<int64_t, IngressHistogramWindow>> ingressHistogramByDimensionLookback;

    auto ingressDimensionForMetricKey = [&](uint64_t metricKey) -> IngressLatencyDimension {
      if (metricKey == ingressMetricKeys.queueWaitComposite)
      {
        return IngressLatencyDimension::queueWait;
      }

      if (metricKey == ingressMetricKeys.handlerComposite)
      {
        return IngressLatencyDimension::handler;
      }

      return IngressLatencyDimension::none;
    };

    // Count rules before filtering by cooldown. A skipped rule cannot supply
    // evidence that its demand has subsided.
    struct Pressure {
      size_t rules = 0;
      size_t below = 0;
    } growthPressure;
    auto pressureFor = [&]<typename T>(const T& scaler) -> Pressure * {
      if constexpr (std::is_same_v<T, VerticalScaler>)
        if (plan.isStateful && scalerActs(scaler) && scaler.direction == Scaler::Direction::upscale) return &growthPressure;
      return nullptr;
    };
    auto withdrawLowDemand = [&](MachineCapacityDemand::Purpose purpose) {
      if (!growthPressure.rules || growthPressure.below != growthPressure.rules ||
          !machineCapacityDemand(ApplicationLifetime::base, purpose) ||
          deployingNewShardGroup || statefulWorkerTopologyUpgradePending ||
          statefulDeferredScaleIntentPending() || !verticalResizeUnobservedMembers.empty() ||
          !thisBrain->statefulServingRecoveryReady() ||
          !thisBrain->statefulScaleTargetSettled(plan.config)) return;
      clearMachineCapacityDemand(ApplicationLifetime::base, 0, purpose);
    };

    auto countScalers = [&]<typename T>(const Vector<T>& scalers) -> void {
      for (const T& scaler : scalers)
      {
        if (auto *pressure = pressureFor(scaler)) ++pressure->rules;
        const uint64_t metricKey = thisBrain->metricKeyFromName(scaler.name);
        const int64_t lookbackMs = int64_t(scaler.lookbackSeconds) * 1000;
        if (lookbackMs <= 0)
        {
          continue;
        }

        auto& byLookback = scalerCountByMetricWindow[metricKey];
        auto it = byLookback.find(lookbackMs);
        if (it == byLookback.end())
        {
          byLookback.insert_or_assign(lookbackMs, 1);
        }
        else
        {
          it->second += 1;
        }
      }
    };

    const bool hasHorizontalScalers = !plan.horizontalScalers.empty();
    const bool hasVerticalScalers = !plan.verticalScalers.empty();
    // A stateless plan scales either horizontally or vertically. A stateful
    // plan scales only through its vertical rules.
    const bool evaluateHorizontal = hasHorizontalScalers && !plan.isStateful;
    const bool evaluateVertical = hasVerticalScalers && (plan.isStateful || !hasHorizontalScalers);
    if (evaluateHorizontal) countScalers(plan.horizontalScalers);
    if (evaluateVertical) countScalers(plan.verticalScalers);

    auto percentileToBits = [](double percentile) -> uint64_t {
      uint64_t bits = 0;
      memcpy(&bits, &percentile, sizeof(bits));
      return bits;
    };

    auto interpolateSortedPercentile = [&](const Vector<float>& samples, double percentile) -> double {
      if (samples.size() == 1)
      {
        return samples[0];
      }

      const double position = percentile * double(samples.size() - 1);
      const uint32_t lowerIndex = uint32_t(position);
      const uint32_t upperIndex = (lowerIndex + 1 < samples.size()) ? (lowerIndex + 1) : lowerIndex;
      const double fraction = position - double(lowerIndex);

      const double lowerValue = samples[lowerIndex];
      const double upperValue = samples[upperIndex];
      return lowerValue + ((upperValue - lowerValue) * fraction);
    };

    Vector<float> histogramSamplesScratch;

    auto collectMetricSum = [&](uint64_t deploymentID, uint64_t metricKey, int64_t lookbackMs) -> uint64_t {
      histogramSamplesScratch.clear();
      thisBrain->metrics.collectValues(deploymentID, nullptr, metricKey, queryTimeMs, lookbackMs, true,
                                     histogramSamplesScratch, true);

      double sum = 0.0;
      for (const float sample : histogramSamplesScratch)
      {
        if (sample > 0)
        {
          sum += double(sample);
        }
      }

      return (sum > 0.0) ? uint64_t(sum + 0.5) : 0;
    };

    auto percentileFromFineHistogram = [](const uint64_t *buckets, uint64_t totalCount, double percentile) -> double {
      if (buckets == nullptr || totalCount == 0 || !(percentile > 0.0 && percentile <= 1.0))
      {
        return 0.0;
      }

      uint64_t targetRank = uint64_t(percentile * double(totalCount));
      if (targetRank == 0)
      {
        targetRank = 1;
      }
      else if (targetRank > totalCount)
      {
        targetRank = totalCount;
      }

      uint64_t seen = 0;
      for (uint32_t index = 0; index < 32; index++)
      {
        seen += buckets[index];
        if (seen >= targetRank)
        {
          if (index == 0)
          {
            return 0.0;
          }

          if (index >= 31)
          {
            return double(std::numeric_limits<uint64_t>::max());
          }

          return double((uint64_t(1) << index) - 1);
        }
      }

      return double(std::numeric_limits<uint64_t>::max());
    };

    // later we can add long term predictions if we want to, so that we can reserve excess reserved capacity ahead of time
    auto evaluateScaler = [&]<typename T>(const T& scaler, int64_t effectiveResizeMs, double& value) -> bool {
      const uint64_t deploymentID = plan.config.deploymentID();
      const uint64_t metricKey = thisBrain->metricKeyFromName(scaler.name);
      const int64_t configuredLookbackMs = int64_t(scaler.lookbackSeconds) * 1000;
      const int64_t lookbackMs = effectiveResizeMs == 0 ? configuredLookbackMs
          : std::min(configuredLookbackMs, queryTimeMs - effectiveResizeMs - 1);

      if (lookbackMs <= 0)
      {
        value = 0;
        return false;
      }

      if (!(scaler.percentile > 0.0 && scaler.percentile <= 100.0))
      {
        basics_log("loadStress unsupported scaler percentile=%lf deploymentID=%llu\n",
                   scaler.percentile,
                   (unsigned long long)deploymentID);
        value = 0;
        return false;
      }

      const auto storageFreshnessMs = [&] {
        return std::min(lookbackMs, int64_t(configuredAutoscalePeriodSeconds()) * 1000 - 1);
      };
      if (metricKey == ProdigyMetrics::kvStorageUsablePressurePctKey())
      {
        if constexpr (!std::is_same_v<T, VerticalScaler>) return false;
        else if (!plan.isStateful || scaler.resource != ScalingDimension::storage ||
                 scaler.direction != Scaler::Direction::upscale) return false;

        Vector<MetricsStore::StorageMember> members;
        for (const ContainerView *member : containers)
        {
          if (!member || !servingStorageMember(*member, plan, nShardGroups)) continue;
          auto current = thisBrain->containers.find(member->uuid);
          if (current != thisBrain->containers.end() && current->second == member)
            members.push_back({member->uuid, member->shardGroup});
        }
        const auto pressure = thisBrain->metrics.storagePressure(deploymentID, members, nShardGroups,
            queryTimeMs, lookbackMs, storageFreshnessMs(), scaler.percentile);
        return storagePressureValue(pressure, scaler.threshold, value);
      }

      const IngressLatencyDimension ingressDimension = ingressDimensionForMetricKey(metricKey);
      if (ingressDimension != IngressLatencyDimension::none)
      {
        auto& byLookback = ingressHistogramByDimensionLookback[uint8_t(ingressDimension)];
        auto ingressIt = byLookback.find(lookbackMs);
        if (ingressIt == byLookback.end())
        {
          IngressHistogramWindow window;
          const uint64_t *fineKeys = (ingressDimension == IngressLatencyDimension::queueWait)
                                         ? ingressMetricKeys.queueWaitFineBuckets
                                         : ingressMetricKeys.handlerFineBuckets;

          for (uint32_t index = 0; index < 32; index++)
          {
            const uint64_t bucketCount = collectMetricSum(deploymentID, fineKeys[index], lookbackMs);
            window.fineBuckets[index] = bucketCount;
            window.fineTotal += bucketCount;
          }

          window.hasSamples = (window.fineTotal > 0);

          byLookback.insert_or_assign(lookbackMs, std::move(window));
          ingressIt = byLookback.find(lookbackMs);
        }

        IngressHistogramWindow& window = ingressIt->second;
        if (window.hasSamples == false)
        {
          autoscaleTrace("autoscale ingressCompositeNoSamples deploymentID=%llu metric=%llu lookbackMs=%lld\n",
                         (unsigned long long)deploymentID,
                         (unsigned long long)metricKey,
                         (long long)lookbackMs);
          value = 0;
          return false;
        }

        const uint64_t percentileBits = percentileToBits(scaler.percentile);
        if (auto pit = window.valuesByPercentileBits.find(percentileBits); pit != window.valuesByPercentileBits.end())
        {
          value = pit->second;
          return true;
        }

        const double percentile = scaler.percentile / 100.0;
        value = percentileFromFineHistogram(window.fineBuckets, window.fineTotal, percentile);
        window.valuesByPercentileBits.insert_or_assign(percentileBits, value);
        autoscaleTrace("autoscale ingressComposite deploymentID=%llu metricKey=%llu percentile=%.2f threshold=%.4f direction=%u value=%.6f\n",
                       (unsigned long long)deploymentID,
                       (unsigned long long)metricKey,
                       scaler.percentile,
                       scaler.threshold,
                       unsigned(scaler.direction),
                       value);
        return true;
      }

      auto& byLookback = percentileByMetricWindow[metricKey];
      auto it = byLookback.find(lookbackMs);
      if (it == byLookback.end())
      {
        PercentileWindow window;
        if (auto countByLookbackIt = scalerCountByMetricWindow.find(metricKey); countByLookbackIt != scalerCountByMetricWindow.end())
        {
          if (auto countIt = countByLookbackIt->second.find(lookbackMs); countIt != countByLookbackIt->second.end())
          {
            window.nScalersForWindow = countIt->second;
          }
        }
        if (window.nScalersForWindow == 0)
        {
          window.nScalersForWindow = 1;
        }

        // A missed storage period leaves older readings in the fleet window.
        // Require one fresh measurement, then retain the full percentile history.
        int64_t freshnessMs = lookbackMs;
        if (metricKey == ProdigyMetrics::runtimeContainerStorageUtilPctKey())
          freshnessMs = storageFreshnessMs();

        Vector<float> samples;
        thisBrain->metrics.collectValues(deploymentID, nullptr, metricKey, queryTimeMs, freshnessMs, true,
                                         samples, true);
        if (freshnessMs < lookbackMs && !samples.empty())
          thisBrain->metrics.collectValues(deploymentID, nullptr, metricKey, queryTimeMs, lookbackMs, true,
                                           samples, true);
        if (samples.size() > 0)
        {
          window.hasSamples = true;
          window.baseSamples = std::move(samples);
        }

        byLookback.insert_or_assign(lookbackMs, std::move(window));
        it = byLookback.find(lookbackMs);
      }

      PercentileWindow& window = it->second;
      if (window.hasSamples == false)
      {
        autoscaleTrace("autoscale noSamples deploymentID=%llu metric=%llu lookbackMs=%lld\n",
                       (unsigned long long)deploymentID,
                       (unsigned long long)metricKey,
                       (long long)lookbackMs);
        value = 0;
        return false;
      }

      const uint64_t percentileBits = percentileToBits(scaler.percentile);
      if (auto pit = window.valuesByPercentileBits.find(percentileBits); pit != window.valuesByPercentileBits.end())
      {
        value = pit->second;
        return true;
      }

      const double percentile = scaler.percentile / 100.0;

      if (window.nScalersForWindow > 1)
      {
        if (window.samplesSorted == false)
        {
          std::sort(window.baseSamples.begin(), window.baseSamples.end());
          window.samplesSorted = true;
        }

        value = interpolateSortedPercentile(window.baseSamples, percentile);
      }
      else
      {
        Vector<float> samples = window.baseSamples;
        value = metricsPercentileSelect(samples, percentile);
      }

      window.valuesByPercentileBits.insert_or_assign(percentileBits, value);
      autoscaleTrace("autoscale value deploymentID=%llu metricKey=%llu percentile=%.2f threshold=%.4f direction=%u value=%.6f\n",
                     (unsigned long long)deploymentID,
                     (unsigned long long)metricKey,
                     scaler.percentile,
                     scaler.threshold,
                     unsigned(scaler.direction),
                     value);
      return true;
    };

    reportInertScalers();
    // The serving authority heartbeat owns a pending constructive move, and a
    // growing group owns the cohort until its sharding pairings are culled.
    // Retirement can finish before slot activation. Keep the timer live but
    // do not consume a scaler interval or change the target during that gap.
    if (plan.isStateful && (deployingNewShardGroup || thisBrain->memberRelocation(plan.config.deploymentID()) ||
                            !thisBrain->statefulScaleTargetSettled(plan.config))) co_return;

    auto reapResponses = [&]<typename Scaler, typename Consumer>(const Vector<Scaler>& scalers,
        Vector<int64_t>& lastEvaluationsMs, int64_t effectiveResizeMs, Consumer&& consumer) -> bool {
      bool hasDownscale = false;
      bool allDownscalersCooling = true;
      while (lastEvaluationsMs.size() < scalers.size()) lastEvaluationsMs.emplace_back(0);
      for (uint32_t i = 0; i < scalers.size(); i++)
      {
        const Scaler& scaler = scalers[i];
        if (!scalerActs(scaler)) continue;
        const int64_t intervalMs = int64_t(scaler.minEvaluationIntervalSeconds) * 1000;
        const bool cooling = lastEvaluationsMs[i] > 0 && queryTimeMs - lastEvaluationsMs[i] < intervalMs;
        if (scaler.direction == Scaler::Direction::downscale)
        {
          hasDownscale = true;
          allDownscalersCooling &= cooling && queryTimeMs >= lastEvaluationsMs[i];
        }
        // reportInertScalers names a rule without an interval; it never acts.
        if (intervalMs == 0 || cooling) continue;

        double value = 0;
        bool hasValue = evaluateScaler(scaler, effectiveResizeMs, value);

        if (hasValue == false)
        {
          continue;
        }
        lastScalerStates.emplace_back(scaler.name, value, queryTimeMs);
        lastEvaluationsMs[i] = queryTimeMs;
        if (scaler.threshold > 0 && value < scaler.threshold)
          if (auto *pressure = pressureFor(scaler)) ++pressure->below;

        if (scaler.threshold <= 0)
        {
          continue;
        }

        if (scaler.direction == Scaler::Direction::upscale && value >= scaler.threshold)
        {
          consumer(scaler, true);
        }
        else if (scaler.direction == Scaler::Direction::downscale && value <= scaler.threshold)
        {
          // scalerActs admits a stateful downscale rule only for CPU.
          consumer(scaler, false);
        }
      }
      return hasDownscale && allDownscalersCooling;
    };

    if (!verticalResizeUnobservedMembers.empty())
    {
      for (auto it = verticalResizeUnobservedMembers.begin(); it != verticalResizeUnobservedMembers.end();)
      {
        const uint128_t uuid = *it;
        const bool stillLive = std::any_of(containers.begin(), containers.end(), [uuid](const ContainerView *container) {
          return container != nullptr && container->uuid == uuid && container->state != ContainerState::destroyed;
        });
        if (stillLive) ++it;
        else it = verticalResizeUnobservedMembers.erase(it);
      }
      if (verticalResizeUnobservedMembers.empty()) finishVerticalResizeObservation(queryTimeMs);
    }

    if (evaluateHorizontal)
    {
      bool baseUp = false;
      bool baseDown = false;

      bool surgeUp = false;
      bool surgeDown = false;

      const bool downscaleCooling = reapResponses(plan.horizontalScalers, lastHorizontalScalerEvaluationsMs,
          lastShardGrowthObservationMs, [&](const HorizontalScaler& scaler, bool scaleUp) -> void {
        switch (scaler.lifetime)
        {
          case ApplicationLifetime::base:
            {
              (scaleUp ? baseUp : baseDown) = true;
              break;
            }
          case ApplicationLifetime::surge:
            {
              (scaleUp ? surgeUp : surgeDown) = true;
              break;
            }
          default:
            break;
        }
      });

      // Stateless scaling owns its own targets, promotion clocks and the
      // reconciliation of live instances toward them.
      applyStatelessAutoscaleDecision(baseUp, baseDown, surgeUp, surgeDown, downscaleCooling);
      co_return;
    }

    // A pending topology change or unobserved resize means the samples
    // describe a cohort that no longer exists.
    if (!evaluateVertical || !verticalResizeUnobservedMembers.empty() ||
        (plan.isStateful && statefulWorkerTopologyUpgradePendingForAnyShardGroup())) co_return;

    int64_t cpuDiff = 0;
    int64_t memoryDiff = 0;
    int64_t storageDiff = 0;
    uint64_t fired = 0;

    reapResponses(plan.verticalScalers, lastVerticalScalerEvaluationsMs,
                  std::max(verticalLastEffectiveResizeMs, lastShardGrowthObservationMs),
                  [&](const VerticalScaler& scaler, bool scaleUp) -> void {
      int64_t *delta = nullptr;
      switch (scaler.resource)
      {
        case ScalingDimension::cpu: delta = &cpuDiff; break;
        case ScalingDimension::memory: delta = &memoryDiff; break;
        case ScalingDimension::storage: delta = &storageDiff; break;
        case ScalingDimension::runtimeIngressQueueWaitComposite:
        case ScalingDimension::runtimeIngressHandlerComposite: return;
      }
      // A stateful upscale keeps a full unsigned request until the ceiling
      // is applied, even if several metrics fire together. Only an upscale
      // presses on the ceiling.
      if (plan.isStateful)
      {
        if (scaleUp) fired |= ProdigyMetrics::maskForScalingDimension(scaler.resource);
        *delta = std::clamp<int64_t>(*delta + (scaleUp ? int64_t(scaler.increment) : -int64_t(scaler.increment)),
                                     -int64_t(UINT32_MAX), UINT32_MAX);
      }
      else
      {
        fired |= ProdigyMetrics::maskForScalingDimension(scaler.resource);
        *delta = int32_t(scaleUp ? *delta + scaler.increment : *delta - scaler.increment);
      }
    });

    initializeVerticalResourceBase();

    if (plan.isStateful)
    {
      if (fired == 0)
      {
        statefulShardGrowthHeldSinceMs = 0;
        withdrawLowDemand(MachineCapacityDemand::Purpose::resize);
        withdrawLowDemand(MachineCapacityDemand::Purpose::shard);
        if (cpuDiff >= 0) co_return;
      }
      growStatefulStore(fired, cpuDiff, memoryDiff, storageDiff, queryTimeMs);
      co_return;
    }

    // Stateless adjustments remain signed and never shrink below the
    // original plan. Clamp before and after adding to the base. A shared CPU
    // application steps cores in place: the step moves its core count, its
    // millicore placement budget and its slice's cpu.max quota together (see
    // applicationApplyCPUCoreTarget), and admission is the machine's shared
    // pool rather than its free isolated cores.
    auto target = [](uint32_t base, int32_t adjustment, int64_t diff) {
      const int64_t growth = std::clamp<int64_t>(adjustment + diff, 0, INT32_MAX);
      return uint32_t(std::min<int64_t>(UINT32_MAX, base + growth));
    };
    const uint32_t nextCores = target(verticalResourceBase_nLogicalCores, verticalAdjustment_nLogicalCores, cpuDiff);
    const uint32_t nextMemoryMB = target(verticalResourceBase_memoryMB, verticalAdjustment_memoryMB, memoryDiff);
    const uint32_t nextStorageMB = target(verticalResourceBase_storageMB, verticalAdjustment_storageMB, storageDiff);
    if (nextCores == plan.config.nLogicalCores && nextMemoryMB == plan.config.memoryMB && nextStorageMB == plan.config.storageMB)
      co_return;

    auto nextConfig = plan.config;
    applicationApplyCPUCoreTarget(nextConfig, nextCores);
    nextConfig.memoryMB = nextMemoryMB;
    nextConfig.storageMB = nextStorageMB;
    bytell_hash_map<Machine *, uint32_t> containersPerMachine;
    if (verticalHeadroom(nextConfig, containersPerMachine)) commitVerticalInPlace(nextConfig, containersPerMachine, queryTimeMs);
    else
    {
      autoscaleTrace("autoscale verticalInPlace denied deploymentID=%llu cores=%u->%u memMB=%u->%u storMB=%u->%u\n",
                     (unsigned long long)plan.config.deploymentID(),
                     unsigned(plan.config.nLogicalCores),
                     unsigned(nextCores),
                     unsigned(plan.config.memoryMB),
                     unsigned(nextMemoryMB),
                     unsigned(plan.config.storageMB),
                     unsigned(nextStorageMB));
    }
  }

  // A stateful plan scales only through its vertical CPU, memory and storage
  // rules. A stateful horizontal rule (Mothership refuses one; an older
  // replicated plan may still carry it) and a rule without an evaluation
  // interval never act.
  template <typename T>
  bool scalerActs(const T& scaler) const
  {
    if (scaler.minEvaluationIntervalSeconds == 0) return false;
    if constexpr (std::is_same_v<T, HorizontalScaler>) return !plan.isStateful;
    else return !statefulRuleWouldLowerMemoryOrStorage(scaler);
  }

  // Plan admission refuses such a rule; one carried by an older replicated
  // plan never acts.
  bool statefulRuleWouldLowerMemoryOrStorage(const VerticalScaler& scaler) const
  {
    return plan.isStateful && scaler.direction == Scaler::Direction::downscale && scaler.resource != ScalingDimension::cpu;
  }

  bool inertScalersReported = false;

  // Report once, at error level, every rule this plan carries that never acts.
  void reportInertScalers(void)
  {
    if (inertScalersReported) return;
    inertScalersReported = true;
    auto report = [&](const auto& scaler, const char *kind) {
      if (scalerActs(scaler)) return;
      const char *reason = scaler.minEvaluationIntervalSeconds == 0 ? "it has no minEvaluationIntervalSeconds"
          : !plan.isStateful || std::is_same_v<std::decay_t<decltype(scaler)>, HorizontalScaler>
          ? "stateful plans scale only vertically; a shard group is added when a vertical rule fires at the largest machine shape"
          : "a stateful deployment never lowers memory or storage";
      basics_log("autoscale rule disabled deploymentID=%llu %sScalers name=%.*s: %s\n",
                 (unsigned long long)plan.config.deploymentID(), kind, int(scaler.name.size()),
                 reinterpret_cast<const char *>(scaler.name.data()), reason);
    };
    for (const HorizontalScaler& scaler : plan.horizontalScalers) report(scaler, "horizontal");
    for (const VerticalScaler& scaler : plan.verticalScalers) report(scaler, "vertical");
  }

  // Grow the fired resources in place where every member's machine has room,
  // else by relocating members to machines where the larger shape fits, else
  // by requesting a larger authorized machine and waiting. Only a fired
  // resource already at its ceiling adds a shard group; a budget that blocks
  // a larger authorized shape is a request, never a ceiling.
  void growStatefulStore(uint64_t fired, int64_t cpuDiff, int64_t memoryDiff, int64_t storageDiff, int64_t nowMs)
  {
    if (heldMemberBlocks(std::string_view("a vertical step or shard growth"))) return;
    for (ScalingDimension resource : {ScalingDimension::cpu, ScalingDimension::memory, ScalingDimension::storage})
      if (ProdigyMetrics::maskHasScalingDimension(fired, resource) && statefulVerticalAtCeiling(resource))
      {
        growStatefulShardGroups(nowMs);
        return;
      }
    statefulShardGrowthHeldSinceMs = 0;

    const auto& live = plan.config;
    const bool retry = cpuDiff > 0 && statefulDeferredScaleIntentPending();
    const uint32_t nextCores = statefulVerticalTarget(ScalingDimension::cpu, live.nLogicalCores, cpuDiff,
                                                      retry ? deferredStatefulTargetLogicalCores : 0);
    const bool retain = retry && nextCores > live.nLogicalCores;
    const uint32_t nextMemoryMB = statefulVerticalTarget(ScalingDimension::memory, live.memoryMB, memoryDiff,
                                                         retain ? deferredStatefulTargetMemoryMB : 0);
    const uint32_t nextStorageMB = statefulVerticalTarget(ScalingDimension::storage, live.storageMB, storageDiff,
                                                          retain ? deferredStatefulTargetStorageMB : 0);
    if (nextCores == live.nLogicalCores && nextMemoryMB == live.memoryMB && nextStorageMB == live.storageMB) return;
    if (!statefulVerticalTargetFitsCounters(nextCores, nextMemoryMB, nextStorageMB)) return;

    auto nextConfig = live;
    applicationApplyCPUCoreTarget(nextConfig, nextCores);
    nextConfig.memoryMB = nextMemoryMB;
    nextConfig.storageMB = nextStorageMB;

    if (nextCores < live.nLogicalCores && !plan.stateful.allowUpdateInPlace)
    {
      // Cores go down only in place. No cohort is built and no member is
      // relaunched merely to give cores back; memory and storage still step.
      reportStatefulCPUDecreaseRefused(nowMs);
      applicationApplyCPUCoreTarget(nextConfig, live.nLogicalCores);
      if (nextConfig.memoryMB == live.memoryMB && nextConfig.storageMB == live.storageMB) return;
    }
    else if (prodigyStatefulCPUStepRequiresTopologyUpgrade(live, nextCores, plan.stateful.allowUpdateInPlace))
    {
      if (plan.moveConstructively)
      {
        // The plan forbids changing a running member: a new cohort with the
        // larger grant is built beside the old one.
        String reason = {};
        TopologyFit fit = TopologyFit::pending;
        const bool enabled = thisBrain->statefulTopologyRetirementActivationEnabled();
        if (!enabled)
        {
          String blocker = {};
          blocker.assign(std::string_view(thisBrain->statefulTopologyRetirementActivationBlocker()));
          reason.snprintf<"pending: {}"_ctv>(blocker);
        }
        else fit = tryArmStatefulTopology(nextConfig, &reason);
        if (!enabled || fit == TopologyFit::shortfall)
          requestDeferredStatefulTopologyTarget(uint16_t(nextCores), nextMemoryMB, nextStorageMB);
        if (fit == TopologyFit::ready) clearStatefulTopologyArmDeclined();
        else reportStatefulTopologyArmDeclined(reason, nextCores, nowMs);
        autoscaleTrace("autoscale topologyUpgradeRequired deploymentID=%llu cores=%u->%u pending=%u reason=%s\n",
                       (unsigned long long)live.deploymentID(), unsigned(live.nLogicalCores), unsigned(nextCores),
                       unsigned(statefulWorkerTopologyUpgradePending), fit == TopologyFit::ready ? "armed" : reason.c_str());
        return;
      }
      // Neither in place nor constructive: the plan leaves no way to give the
      // store more cores. Say so once; memory and storage still step.
      reportStatefulCPUStepRefused(nowMs);
      applicationApplyCPUCoreTarget(nextConfig, live.nLogicalCores);
      if (nextConfig.memoryMB == live.memoryMB && nextConfig.storageMB == live.storageMB) return;
    }

    restoreRefusedResizeReservations();
    bytell_hash_map<Machine *, uint32_t> containersPerMachine;
    if (verticalHeadroom(nextConfig, containersPerMachine))
    {
      // Covered targets wait for the serving authority's durable peer
      // acknowledgement; it applies them. Only an uncovered store resizes here.
      if (thisBrain->prepareStatefulServingResourceAdjustment(this, nextConfig) ==
          BrainBase::StatefulServingResourceAdjustmentAdmission::ready)
        commitVerticalInPlace(nextConfig, containersPerMachine, nowMs);
      return;
    }

    // Moving a member seeds its replacement before the source retires: only a
    // plan that moves constructively allows it.
    if (!plan.moveConstructively || plan.stateful.writerMode != StatefulWriterMode::allMasters ||
        applicationRequiredWholeGPUs(live) || statefulDeferredScaleIntentPending())
    {
      autoscaleTrace("autoscale verticalInPlace denied deploymentID=%llu memMB=%u->%u storMB=%u->%u\n",
                     (unsigned long long)live.deploymentID(), unsigned(live.memoryMB), unsigned(nextMemoryMB),
                     unsigned(live.storageMB), unsigned(nextStorageMB));
      return;
    }
    ContainerView *source = nullptr;
    Machine *destination = nullptr;
    Vector<ProdigyMemberRelocationReservation> pending;
    bool shortfall = false;
    if (selectMemberRelocations(nextConfig, source, destination, pending, &shortfall))
      (void)thisBrain->prepareMemberRelocations(this, source, destination, nextConfig, pending);
    else if (shortfall) requestStatefulShortfall(nextConfig);
  }

  bool statefulCPUStepRefusalReported = false;
  bool statefulCPUDecreaseRefusalReported = false;

  void reportStatefulCPUDecreaseRefused(int64_t nowMs)
  {
    String name;
    name.assign("stateful.cpuDecreaseRefused"_ctv);
    lastScalerStates.emplace_back(name, 1.0, nowMs);
    if (statefulCPUDecreaseRefusalReported) return;
    statefulCPUDecreaseRefusalReported = true;
    thisBrain->pushSpinApplicationProgressToMothership(this,
        "a CPU rule asked for fewer cores, but the plan does not allow in-place updates; a stateful store gives cores back only in place, so cores stay as they are"_ctv);
  }

  void reportStatefulCPUStepRefused(int64_t nowMs)
  {
    String name;
    name.assign("stateful.cpuStepRefused"_ctv);
    lastScalerStates.emplace_back(name, 1.0, nowMs);
    if (statefulCPUStepRefusalReported) return;
    statefulCPUStepRefusalReported = true;
    thisBrain->pushSpinApplicationProgressToMothership(this,
        "a CPU rule fired, but the plan neither allows in-place updates nor moves constructively; cores stay as they are"_ctv);
  }

  void growStatefulShardGroups(int64_t nowMs)
  {
    if (statefulHorizontalGrowthRefused())
    {
      // A never-sharded store keeps one group; it waits for a larger shape.
      String name;
      name.assign("stateful.verticalCeiling"_ctv);
      lastScalerStates.emplace_back(name, 1.0, nowMs);
      autoscaleTrace("autoscale verticalCeiling deploymentID=%llu neverShard=1\n", (unsigned long long)plan.config.deploymentID());
      return;
    }
    // The mesh service encoding has no further group to give.
    String reason;
    if (!statefulShardGroupGrowthAdmissible(uint64_t(nShardGroups) + 1u, "autoscale")) return;
    if (!statefulShardGroupGrowthReady(&reason))
    {
      holdStatefulShardGroupGrowth(reason, nowMs);
      return;
    }
    bool shortfall = false;
    if (!admitNextStatefulShardGroup(&shortfall))
    {
      reason.assign(shortfall ? "insufficient capacity for a complete shard group" : "shard group admission pending");
      holdStatefulShardGroupGrowth(reason, nowMs);
      if (shortfall) requestStatefulShortfall(plan.config);
      return;
    }
    statefulShardGrowthHeldSinceMs = 0;
    autoscaleTrace("autoscale shardGroupAdded deploymentID=%llu shardGroups=%u\n",
                   (unsigned long long)plan.config.deploymentID(), unsigned(nShardGroups));
  }

  // Every live member's machine must fit the step: isolated cores or shared
  // millicores, memory, and storage at the member's existing device width.
  bool verticalHeadroom(const ApplicationConfig& nextConfig, bytell_hash_map<Machine *, uint32_t>& containersPerMachine) const
  {
    const auto& live = plan.config;
    const bool sharedCPUs = applicationUsesSharedCPUs(live);
    const int64_t deltaCores = int64_t(nextConfig.nLogicalCores) - int64_t(live.nLogicalCores);
    const int64_t deltaSharedCPUMillis = int64_t(applicationRequestedCPUMillis(nextConfig)) - int64_t(applicationRequestedCPUMillis(live));
    const int64_t deltaMemoryMB = int64_t(nextConfig.totalMemoryMB()) - int64_t(live.totalMemoryMB());
    const int64_t deltaStorageMB = int64_t(nextConfig.totalStorageMB()) - int64_t(live.totalStorageMB());
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || container->state == ContainerState::destroyed) continue;
      containersPerMachine[container->machine] += 1;
    }

    bool hasHeadroom = true;
    for (const auto& [machine, count] : containersPerMachine)
    {
      const int64_t requiredCores = (!sharedCPUs && deltaCores > 0) ? deltaCores * count : 0;
      const int64_t requiredSharedCPUMillis = (sharedCPUs && deltaSharedCPUMillis > 0) ? deltaSharedCPUMillis * count : 0;
      const int64_t requiredMemoryMB = deltaMemoryMB > 0 ? deltaMemoryMB * count : 0;
      const int64_t requiredStorageMB = deltaStorageMB > 0 ? deltaStorageMB * count : 0;
      // A shared step that does not fit its machine's shared pool is
      // refused whole, as a dedicated step that does not fit is.
      if (requiredCores > machine->nLogicalCores_available ||
          requiredSharedCPUMillis > machine->sharedCPUMillis_available ||
          requiredMemoryMB > machine->memoryMB_available ||
          requiredStorageMB > machine->storageMB_available ||
          !machine->storageGrowthFits(live, nextConfig, count))
        hasHeadroom = false;
    }
    return hasHeadroom;
  }

  void commitVerticalInPlace(const ApplicationConfig& nextConfig, const bytell_hash_map<Machine *, uint32_t>& containersPerMachine,
                             int64_t nowMs)
  {
    const ApplicationConfig previous = plan.config;
    const int64_t deltaMemoryMB = int64_t(nextConfig.totalMemoryMB()) - int64_t(previous.totalMemoryMB());
    const int64_t deltaStorageMB = int64_t(nextConfig.totalStorageMB()) - int64_t(previous.totalStorageMB());
    for (const auto& [machine, count] : containersPerMachine)
    {
      // Move the machine's CPU commitment, isolated cores or shared
      // millicores, from the old config to the new one. Both pools'
      // availability is recomputed from the commitments, so a machine
      // hosting both modes keeps every step of either.
      prodigyAdjustMachineCPUCommitment(machine, previous, -int64_t(count));
      prodigyAdjustMachineCPUCommitment(machine, nextConfig, int64_t(count));
      machine->memoryMB_available -= int32_t(deltaMemoryMB * int64_t(count));
      machine->storageMB_available -= int32_t(deltaStorageMB * int64_t(count));
      machine->storageReserved.adjust(previous, -int64_t(count));
      machine->storageReserved.adjust(nextConfig, count);
    }

    pinStatefulTopologies();
    plan.config = nextConfig;
    awaitVerticalResizeObservation(previous, nowMs);
    auto adjustmentFromTarget = [](uint32_t base, uint32_t target) {
      return int32_t(std::clamp<int64_t>(int64_t(target) - base, INT32_MIN, INT32_MAX));
    };
    verticalAdjustment_nLogicalCores = adjustmentFromTarget(verticalResourceBase_nLogicalCores, nextConfig.nLogicalCores);
    verticalAdjustment_memoryMB = adjustmentFromTarget(verticalResourceBase_memoryMB, nextConfig.memoryMB);
    verticalAdjustment_storageMB = adjustmentFromTarget(verticalResourceBase_storageMB, nextConfig.storageMB);

    const bool isDownscale = nextConfig.nLogicalCores < previous.nLogicalCores || nextConfig.memoryMB < previous.memoryMB ||
                             nextConfig.storageMB < previous.storageMB;
    const uint32_t graceSeconds = plan.config.sTilKillable;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || container->state == ContainerState::destroyed) continue;
      // A member that already holds the grant (a resize finished forward
      // after failover) is not sent it again.
      if (container->runtime_nLogicalCores == applicationSharedCPUCoreHint(nextConfig) &&
          container->runtime_memoryMB == nextConfig.totalMemoryMB() &&
          container->runtime_storageMB == nextConfig.totalStorageMB()) continue;

      container->runtime_nLogicalCores = uint16_t(nextConfig.nLogicalCores);
      container->runtime_memoryMB = nextConfig.totalMemoryMB();
      container->runtime_storageMB = nextConfig.totalStorageMB();

      sendResizeGrant(container, uint16_t(nextConfig.nLogicalCores), nextConfig.memoryMB, nextConfig.storageMB,
                      isDownscale, graceSeconds, verticalResizeUnobservedMembers.contains(container->uuid));
    }

    // Preserve the existing ordinary DeploymentPlan publication owner
    // for the legacy in-place path.  This only records the already
    // applied scalar target; it does not add a second resource
    // transition or change application/artifact identity.
    if (thisBrain != nullptr)
    {
      thisBrain->deploymentPlans.insert_or_assign(plan.config.deploymentID(), plan);
      String serializedPlan = {};
      BitseryEngine::serialize(serializedPlan, plan);
      thisBrain->queueBrainDeploymentReplication(serializedPlan, ""_ctv);
      thisBrain->persistLocalRuntimeStateAsync();
    }

    autoscaleTrace("autoscale verticalInPlace deploymentID=%llu cores=%u->%u sharedMillis=%lld memMB=%u->%u storMB=%u->%u containers=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(previous.nLogicalCores),
                   unsigned(nextConfig.nLogicalCores),
                   (long long)(applicationUsesSharedCPUs(nextConfig) ? int64_t(applicationRequestedCPUMillis(nextConfig)) : -1),
                   unsigned(previous.memoryMB),
                   unsigned(nextConfig.memoryMB),
                   unsigned(previous.storageMB),
                   unsigned(nextConfig.storageMB),
                   unsigned(containers.size()));
  }

public:

  ~ApplicationDeployment()
  {
    // A successor can retire this deployment before the previous rollout's
    // health deadline fires. Detach even expirations already queued on the Ring.
    Ring::abandonTimeout(&canaryTimer);
    Ring::abandonTimeout(&shardTimer);
    Ring::abandonTimeout(&autoscaleTimer);
    Ring::abandonTimeout(&statefulWorkerTopologyRollbackTimer);
    Ring::abandonTimeout(&statefulWorkerTopologyGreenBootstrapTimer);
    Ring::abandonTimeout(&inPlaceUpdateOutcomeTimer);
    Ring::abandonTimeout(&inPlaceHealthTimer);
    Ring::abandonTimeout(&lateLaunchHealthTimer);
    Ring::abandonTimeout(&servedReplacementTimer);
    if (thisBrain == nullptr)
    {
      return;
    }

    if (auto deploymentIt = thisBrain->deployments.find(plan.config.deploymentID());
        deploymentIt != thisBrain->deployments.end() && deploymentIt->second == this)
    {
      thisBrain->deployments.erase(deploymentIt);
    }
    if (auto appIt = thisBrain->deploymentsByApp.find(plan.config.applicationID);
        appIt != thisBrain->deploymentsByApp.end() && appIt->second == this)
    {
      thisBrain->deploymentsByApp.erase(appIt);
    }
  }

  bool statelessCompactionDonorIsQuiescent(void) const
  {
    if (state != DeploymentState::running)
    {
      return false;
    }
    if (isDecommissioning())
    {
      return false;
    }
    if (waitingOnCompactions)
    {
      return false;
    }
    if (waitingOnContainers.size() > 0)
    {
      return false;
    }
    if (toSchedule.size() > 0)
    {
      return false;
    }
    if (schedulingStack.execution != nullptr)
    {
      return false;
    }

    return true;
  }

  static bool statelessCompactionContainerIsEligible(ContainerView *container)
  {
    if (container == nullptr)
    {
      return false;
    }
    if (container->state != ContainerState::healthy)
    {
      return false;
    }

    switch (container->lifetime)
    {
      case ApplicationLifetime::base:
      case ApplicationLifetime::surge:
        {
          return true;
        }
      case ApplicationLifetime::canary:
      default:
        {
          return false;
        }
    }
  }

  // ---------------------------------------------------------------------------
  // Stateless autoscale
  //
  // Every tick applies the scaler signals to nTargetBase/nTargetSurge, then
  // moves the live instances toward those targets:
  //   - a shortfall is placed by spinStateless with a coroutine stack, so it
  //     can request machines when nothing fits;
  //   - a surplus is drained gracefully: the instance leaves the mesh and its
  //     wormholes (no new traffic), then Neuron stops it, and only then does
  //     its Neuron acknowledgement retire it;
  //   - a lifetime change (promotion, demotion) relabels a live instance when
  //     its machine already suits the new lifetime.
  // Surge that persisted through a whole promotion window (its minimum) is
  // promoted to base on durable capacity. Base above plan.stateless.nBase is
  // demoted to surge only after the downscale signal held for a whole window.
  // The targets and both clocks replicate in the master-authority state.
  // ---------------------------------------------------------------------------

  static constexpr int64_t statelessSurgePromotionDefaultWindowMs = 24LL * 60LL * 60LL * 1000LL;
  // Injectable for tests; production keeps the 24h daily cycle.
  int64_t statelessSurgePromotionWindowMs = statelessSurgePromotionDefaultWindowMs;
  // Tests pin the promotion/demotion clock; zero uses wall time.
  int64_t statelessAutoscaleClockOverrideMs = 0;
  int64_t statelessSurgeObservationStartMs = 0;
  int64_t statelessDownscaleSinceMs = 0;
  Vector<ProdigyStatelessAutoscaleSurgeSample> statelessSurgeSamples;
  // At most one machine-requesting autoscale spin is outstanding.
  bool statelessAutoscaleSpinOutstanding = false;

  int64_t statelessAutoscaleNowMs(void) const
  {
    return (statelessAutoscaleClockOverrideMs > 0) ? statelessAutoscaleClockOverrideMs : Time::now<TimeResolution::ms>();
  }

  int64_t statelessPromotionWindowMs(void) const
  {
    return (statelessSurgePromotionWindowMs > 0) ? statelessSurgePromotionWindowMs : statelessSurgePromotionDefaultWindowMs;
  }

  void applyStatelessAutoscaleDecision(bool baseUp, bool baseDown, bool surgeUp, bool surgeDown, bool downscaleCooling)
  {
    const int64_t nowMs = statelessAutoscaleNowMs();
    const uint32_t beforeBase = nTargetBase;
    const uint32_t beforeSurge = nTargetSurge;

    if (baseUp)
    {
      nTargetBase += 1;
      // a base step replaces the surge instance that load added earlier
      if (nTargetSurge > 0)
      {
        nTargetSurge -= 1;
      }
    }

    if (surgeUp)
    {
      nTargetSurge += 1;
    }
    else if (surgeDown && nTargetSurge > 0)
    {
      nTargetSurge -= 1;
    }

    if (nTargetBase < plan.stateless.nBase)
    {
      nTargetBase = plan.stateless.nBase;
    }

    // Base never shrinks on one tick's signal: it is demoted to surge only
    // after the downscale signal held for a whole window.
    // A faster deployment timer can fire while every downscale rule waits.
    // Neither break the hold nor act on the previous low sample again.
    if (!downscaleCooling || baseUp || surgeUp)
      advanceStatelessBaseDemotion(nowMs, (baseDown || surgeDown) && !baseUp && !surgeUp);
    advanceStatelessSurgePromotion(nowMs);

    autoscaleTrace("autoscale stateless deploymentID=%llu base=%u->%u surge=%u->%u baseUp=%d baseDown=%d surgeUp=%d surgeDown=%d deployed=%u/%u healthy=%u/%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(beforeBase), unsigned(nTargetBase),
                   unsigned(beforeSurge), unsigned(nTargetSurge),
                   int(baseUp), int(baseDown), int(surgeUp), int(surgeDown),
                   unsigned(nDeployedBase), unsigned(nDeployedSurge),
                   unsigned(nHealthyBase), unsigned(nHealthySurge));

    persistStatelessAutoscaleState();
    reconcileStatelessInstancesToTargets();
  }

  void advanceStatelessBaseDemotion(int64_t nowMs, bool downscaleSignal)
  {
    if (downscaleSignal == false)
    {
      statelessDownscaleSinceMs = 0;
      return;
    }

    if (statelessDownscaleSinceMs == 0 || statelessDownscaleSinceMs > nowMs)
    {
      statelessDownscaleSinceMs = nowMs;
      return;
    }

    if ((nowMs - statelessDownscaleSinceMs) >= statelessPromotionWindowMs() && nTargetBase > plan.stateless.nBase)
    {
      // One instance per tick while the signal keeps holding; surge downscale
      // then removes it like any other surge instance.
      nTargetBase -= 1;
      nTargetSurge += 1;
      autoscaleTrace("autoscale stateless demote deploymentID=%llu base=%u surge=%u heldMs=%lld\n",
                     (unsigned long long)plan.config.deploymentID(),
                     unsigned(nTargetBase), unsigned(nTargetSurge),
                     (long long)(nowMs - statelessDownscaleSinceMs));
    }
  }

  void advanceStatelessSurgePromotion(int64_t nowMs)
  {
    const int64_t windowMs = statelessPromotionWindowMs();
    const int64_t bucketWidthMs = std::max<int64_t>(windowMs / int64_t(ProdigyStatelessAutoscaleSurgeBuckets), 1);
    const int64_t bucketStartMs = nowMs - (nowMs % bucketWidthMs);

    if (statelessSurgeSamples.empty() == false && statelessSurgeSamples.back().bucketStartMs > bucketStartMs)
    {
      // The clock moved backwards; the window cannot be trusted.
      statelessSurgeSamples.clear();
      statelessSurgeObservationStartMs = 0;
    }

    if (statelessSurgeObservationStartMs == 0 || statelessSurgeObservationStartMs > nowMs)
    {
      statelessSurgeObservationStartMs = nowMs;
    }

    if (statelessSurgeSamples.empty() == false && statelessSurgeSamples.back().bucketStartMs == bucketStartMs)
    {
      ProdigyStatelessAutoscaleSurgeSample& current = statelessSurgeSamples.back();
      current.minimumSurge = std::min(current.minimumSurge, nTargetSurge);
    }
    else
    {
      ProdigyStatelessAutoscaleSurgeSample sample = {};
      sample.bucketStartMs = bucketStartMs;
      sample.minimumSurge = nTargetSurge;
      statelessSurgeSamples.push_back(sample);
    }

    while (statelessSurgeSamples.empty() == false &&
           (statelessSurgeSamples.front().bucketStartMs + bucketWidthMs <= nowMs - windowMs ||
            statelessSurgeSamples.size() > ProdigyStatelessAutoscaleMaximumSurgeSamples))
    {
      statelessSurgeSamples.erase(statelessSurgeSamples.begin());
    }

    // Promotion needs a whole window of observation, and never runs against
    // a held downscale signal.
    if (statelessDownscaleSinceMs != 0 || (nowMs - statelessSurgeObservationStartMs) < windowMs)
    {
      return;
    }

    uint32_t floor = nTargetSurge;
    for (const ProdigyStatelessAutoscaleSurgeSample& sample : statelessSurgeSamples)
    {
      floor = std::min(floor, sample.minimumSurge);
    }

    if (floor == 0)
    {
      return;
    }

    nTargetBase += floor;
    nTargetSurge -= floor;
    for (ProdigyStatelessAutoscaleSurgeSample& sample : statelessSurgeSamples)
    {
      sample.minimumSurge -= std::min(sample.minimumSurge, floor);
    }

    autoscaleTrace("autoscale stateless promote deploymentID=%llu promoted=%u base=%u surge=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(floor), unsigned(nTargetBase), unsigned(nTargetSurge));
  }

  // Move the live instances toward the current targets.
  void reconcileStatelessInstancesToTargets(void)
  {
    if (plan.isStateful || plan.config.type == ApplicationType::task || state != DeploymentState::running)
    {
      return;
    }

    relabelStatelessLifetimesTowardTargets();

    if (nUnplaced() > 0)
    {
      spinStatelessForAutoscale();
    }

    // Construction is queued before destruction, so a replacement (for
    // example a promoted base instance on durable capacity) is built before
    // the surplus it replaces is drained.
    retireSurplusStatelessInstances();

    if (toSchedule.empty() == false)
    {
      schedule(nullptr);
    }
  }

  // A promotion or demotion whose instance already sits on suitable capacity
  // changes only the lifetime label: no restart, no traffic change.
  uint32_t relabelStatelessLifetimesTowardTargets(void)
  {
    auto relabelOne = [&](ApplicationLifetime from, ApplicationLifetime to) -> bool {
      ContainerView *chosen = nullptr;
      for (ContainerView *container : containers)
      {
        if (container == nullptr || container->lifetime != from || container->plannedWork != nullptr ||
            container->machine == nullptr ||
            (container->state != ContainerState::scheduled && container->state != ContainerState::healthy))
        {
          continue;
        }

        // Base lives on durable capacity only.
        if (to == ApplicationLifetime::base && container->machine->lifetime == MachineLifetime::spot)
        {
          continue;
        }

        if (chosen == nullptr || container->uuid < chosen->uuid)
        {
          chosen = container;
        }
      }

      if (chosen == nullptr)
      {
        return false;
      }

      const bool healthy = (chosen->state == ContainerState::healthy);
      if (from == ApplicationLifetime::surge)
      {
        nDeployedSurge -= 1;
        nDeployedBase += 1;
        if (healthy && nHealthySurge > 0)
        {
          nHealthySurge -= 1;
          nHealthyBase += 1;
        }
      }
      else
      {
        nDeployedBase -= 1;
        nDeployedSurge += 1;
        if (healthy && nHealthyBase > 0)
        {
          nHealthyBase -= 1;
          nHealthySurge += 1;
        }
      }

      chosen->lifetime = to;
      chosen->proxySend(NeuronTopic::changeContainerLifetime, chosen->uuid, to);
      if (thisBrain != nullptr)
      {
        thisBrain->replicateContainerRuntimeStateToFollowers(chosen);
      }
      autoscaleTrace("autoscale stateless relabel deploymentID=%llu uuid=%llu from=%u to=%u\n",
                     (unsigned long long)plan.config.deploymentID(),
                     (unsigned long long)chosen->uuid,
                     unsigned(from), unsigned(to));
      return true;
    };

    uint32_t relabeled = 0;
    while (nTargetBase > nDeployedBase && nDeployedSurge > nTargetSurge &&
           relabelOne(ApplicationLifetime::surge, ApplicationLifetime::base))
    {
      relabeled += 1;
    }
    while (nTargetSurge > nDeployedSurge && nDeployedBase > nTargetBase &&
           relabelOne(ApplicationLifetime::base, ApplicationLifetime::surge))
    {
      relabeled += 1;
    }
    return relabeled;
  }

  // Drain healthy instances above a lifetime's target. Never drops the
  // healthy, serving instances below the deployment's total target, so a
  // surplus waits for its replacement to become healthy.
  uint32_t retireSurplusStatelessInstances(void)
  {
    uint32_t serving = 0;
    for (ContainerView *container : containers)
    {
      if (container != nullptr && container->state == ContainerState::healthy && container->plannedWork == nullptr &&
          recoveredStatelessContainerHostIsLive(container))
      {
        serving += 1;
      }
    }

    uint32_t retired = 0;
    auto retireLifetime = [&](ApplicationLifetime lifetime, uint32_t& deployed, uint32_t target) -> void {
      while (deployed > target && serving > nTarget())
      {
        ContainerView *victim = nullptr;
        for (ContainerView *container : containers)
        {
          // A held member is never the one a scale-in retires.
          if (container == nullptr || container->lifetime != lifetime || container->machine == nullptr ||
              container->state != ContainerState::healthy || container->plannedWork != nullptr ||
              container->recoveryHeld || recoveredStatelessContainerHostIsLive(container) == false)
          {
            continue;
          }

          if (victim == nullptr)
          {
            victim = container;
            continue;
          }

          // Prefer releasing spot capacity, then the newest identity.
          const bool onSpot = (container->machine->lifetime == MachineLifetime::spot);
          const bool victimOnSpot = (victim->machine->lifetime == MachineLifetime::spot);
          if (onSpot != victimOnSpot)
          {
            if (onSpot)
            {
              victim = container;
            }
            continue;
          }

          if (container->uuid > victim->uuid)
          {
            victim = container;
          }
        }

        if (victim == nullptr)
        {
          break;
        }

        // Its placement is released now so the next tick sees the surplus as
        // gone; the destruction work withdraws its pairings and wormholes
        // before Neuron stops it.
        releaseContainerPlacementCounts(victim);
        toSchedule.push_back(planStatelessDestruction(victim, "autoscaleSurplus"));
        serving -= 1;
        retired += 1;
      }
    };

    retireLifetime(ApplicationLifetime::surge, nDeployedSurge, nTargetSurge);
    retireLifetime(ApplicationLifetime::base, nDeployedBase, nTargetBase);
    return retired;
  }

  class StatelessAutoscaleSpinStack final : public CoroutineStack
  {
    uint32_t consumers = 0;
    bool finished = false;

  public:

    void co_consume(void) override
    {
      consumers += 1;
      CoroutineStack::co_consume();
      consumers -= 1;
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

  // Ticks whose placement ended short because machines were unavailable
  // (nothing fit and the provider could not supply more). The next tick
  // retries.
  uint32_t statelessAutoscalePlacementShortfalls = 0;

  // Places the shortfall. With a coroutine stack, spinStateless may request
  // machines when nothing fits; it resumes as each requested machine comes up,
  // or when the Brain reports that the provider cannot supply them.
  void spinStatelessForAutoscale(void)
  {
    if (statelessAutoscaleSpinOutstanding)
    {
      co_return;
    }

    statelessAutoscaleSpinOutstanding = true;
    StatelessAutoscaleSpinStack *coro = new StatelessAutoscaleSpinStack();
    // spinStateless keeps a reference to this list across its suspensions, so
    // it lives in this coroutine's frame.
    Vector<ContainerView *> noRedeploys;

    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          spinStateless(coro, noRedeploys, false);
        }))
    {
      // What fit on existing machines starts now.
      if (toSchedule.empty() == false)
      {
        schedule(nullptr);
      }

      co_await coro->suspendAtIndex(suspendIndex);
    }

    coro->finish();
    statelessAutoscaleSpinOutstanding = false;

    if (const uint32_t unplaced = nUnplaced(); unplaced > 0)
    {
      statelessAutoscalePlacementShortfalls += 1;
      basics_log("autoscale stateless placement short deploymentID=%llu appID=%u unplaced=%u base=%u/%u surge=%u/%u shortfalls=%u reason=machines-unavailable retry=next-tick\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 unsigned(unplaced),
                 unsigned(nDeployedBase), unsigned(nTargetBase),
                 unsigned(nDeployedSurge), unsigned(nTargetSurge),
                 unsigned(statelessAutoscalePlacementShortfalls));
    }

    if (toSchedule.empty() == false)
    {
      schedule(nullptr);
    }
  }

  bool captureStatelessAutoscaleState(ProdigyStatelessAutoscaleState& autoscale) const
  {
    autoscale = {};
    if (plan.isStateful || plan.config.type == ApplicationType::task || plan.horizontalScalers.empty())
    {
      return false;
    }

    autoscale.deploymentID = plan.config.deploymentID();
    autoscale.applicationID = plan.config.applicationID;
    autoscale.targetBase = nTargetBase;
    autoscale.targetSurge = nTargetSurge;
    autoscale.observationStartMs = statelessSurgeObservationStartMs;
    autoscale.downscaleSinceMs = statelessDownscaleSinceMs;
    autoscale.surgeSamples = statelessSurgeSamples;
    return true;
  }

  bool restoreStatelessAutoscaleState(const ProdigyStatelessAutoscaleState& autoscale)
  {
    if (plan.isStateful || autoscale.deploymentID != plan.config.deploymentID() ||
        autoscale.applicationID != plan.config.applicationID)
    {
      return false;
    }

    nTargetBase = std::max(plan.stateless.nBase, autoscale.targetBase);
    nTargetSurge = autoscale.targetSurge;
    statelessSurgeObservationStartMs = autoscale.observationStartMs;
    statelessDownscaleSinceMs = autoscale.downscaleSinceMs;
    statelessSurgeSamples = autoscale.surgeSamples;
    return true;
  }

  bool restorePersistedStatelessAutoscaleState(void)
  {
    if (thisBrain == nullptr)
    {
      return false;
    }

    for (const ProdigyStatelessAutoscaleState& autoscale : thisBrain->statelessAutoscaleRuntimeState)
    {
      if (restoreStatelessAutoscaleState(autoscale))
      {
        return true;
      }
    }

    return false;
  }

  // A successor version keeps its predecessor's promotion clocks along with
  // the targets calculateTargets already carries.
  void adoptStatelessAutoscaleClocks(const ApplicationDeployment& predecessor)
  {
    statelessSurgeObservationStartMs = predecessor.statelessSurgeObservationStartMs;
    statelessDownscaleSinceMs = predecessor.statelessDownscaleSinceMs;
    statelessSurgeSamples = predecessor.statelessSurgeSamples;
  }

  void persistStatelessAutoscaleState(void)
  {
    if (thisBrain == nullptr)
    {
      return;
    }

    const uint64_t deploymentID = plan.config.deploymentID();
    ProdigyStatelessAutoscaleState snapshot = {};
    const bool haveSnapshot = captureStatelessAutoscaleState(snapshot);
    Vector<ProdigyStatelessAutoscaleState>& states = thisBrain->statelessAutoscaleRuntimeState;
    bool changed = false;

    // Records of deployments this Brain no longer owns retire here.
    for (auto it = states.begin(); it != states.end();)
    {
      if (it->deploymentID != deploymentID && thisBrain->deployments.contains(it->deploymentID) == false)
      {
        it = states.erase(it);
        changed = true;
      }
      else
      {
        ++it;
      }
    }

    auto it = std::lower_bound(states.begin(), states.end(), deploymentID,
                               [](const ProdigyStatelessAutoscaleState& entry, uint64_t id) -> bool {
                                 return entry.deploymentID < id;
                               });
    if (it != states.end() && it->deploymentID == deploymentID)
    {
      if (haveSnapshot == false)
      {
        states.erase(it);
        changed = true;
      }
      else if (*it != snapshot)
      {
        *it = std::move(snapshot);
        changed = true;
      }
    }
    else if (haveSnapshot)
    {
      states.insert(it, std::move(snapshot));
      changed = true;
    }

    if (changed)
    {
      thisBrain->noteStatelessAutoscaleRuntimeStateChanged();
    }
  }

  uint32_t nTarget(void)
  {
    return nTargetBase + nTargetSurge + nTargetCanary;
  }

  uint32_t nTargetBase = 0;
  uint32_t nTargetSurge = 0;
  uint32_t nTargetCanary = 0;

  uint32_t nDeployed(void)
  {
    return nDeployedBase + nDeployedSurge + nDeployedCanary;
  }

  static uint32_t lifetimeShortfall(uint32_t target, uint32_t deployed)
  {
    return (target > deployed) ? (target - deployed) : 0;
  }

  // Instances still to place, per lifetime and saturating: a surplus in one
  // lifetime never cancels (or wraps into) a shortfall in another.
  uint32_t nUnplaced(void) const
  {
    return lifetimeShortfall(nTargetBase, nDeployedBase) +
           lifetimeShortfall(nTargetCanary, nDeployedCanary) +
           lifetimeShortfall(nTargetSurge, nDeployedSurge);
  }

  // A queued same-container update holds this deployment's base reservation
  // for a member that still belongs to, and is reported by, the predecessor.
  // The reservation keeps the planner from scheduling more; it is not a
  // deployed container.
  uint32_t inPlaceReservationsHeld(void)
  {
    uint32_t held = 0;
    for (DeploymentWork *meta : toSchedule)
    {
      if (const StatefulWork *work = std::get_if<StatefulWork>(meta);
          work && work->lifecycle == LifecycleOp::updateInPlace && work->inPlaceReservationHeld)
      {
        held += 1;
      }
    }
    return std::min(held, nDeployedBase);
  }

  uint32_t nDeployedCanary = 0;
  uint32_t nDeployedBase = 0;
  uint32_t nDeployedSurge = 0;

  uint32_t nHealthyCanary = 0;
  uint32_t nHealthyBase = 0;
  uint32_t nHealthySurge = 0;

  uint32_t nHealthy(void)
  {
    return nHealthyCanary + nHealthyBase + nHealthySurge;
  }

  uint32_t nSuspended = 0;

  bool recoveredStatelessContainerHostIsLive(ContainerView *container) const
  {
    if (container == nullptr || container->machine == nullptr)
    {
      return false;
    }

    // A worker bundle exec deliberately closes the control stream while its
    // containers continue to own their process, storage, and network state.
    // Its fresh Neuron state upload remains authoritative; do not discard that
    // inventory merely because the expected transition is temporarily unready.
    if (container->machine->inBinaryUpdate ||
        (thisBrain != nullptr && thisBrain->workerBundleUpgradeTransitionPending(container->machine)))
    {
      return true;
    }

    return prodigyMachineReadyForScheduling(container->machine);
  }

  void discardRecoveredStatelessContainersOnUnavailableHosts(const char *reason)
  {
    if (plan.isStateful)
    {
      return;
    }

    Vector<ContainerView *> staleContainers;
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->machine == nullptr || container->state == ContainerState::none || container->state == ContainerState::destroyed)
      {
        continue;
      }

      // A control outage or unready runtime is not proof that this canonical
      // process died. Keep its owner until authoritative inventory resolves it
      // or an explicit terminal machine lifecycle event releases it.
      if (container->machine->state != MachineState::hardwareFailure &&
          container->machine->state != MachineState::decommissioning)
      {
        continue;
      }

      staleContainers.push_back(container);
    }

    for (ContainerView *container : staleContainers)
    {
      if (container == nullptr || containers.contains(container) == false)
      {
        continue;
      }

      basics_log("deployment discard unavailable stateless container deploymentID=%llu appID=%u uuid=%llu machinePrivate4=%u state=%u reason=%s\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 (unsigned long long)container->uuid,
                 unsigned(container->machine ? container->machine->private4 : 0u),
                 unsigned(container->state),
                 (reason ? reason : "unspecified"));
      // Retire the UUID at its Neuron first: a host that returns must not
      // resurrect a process this master no longer tracks.
      queueSend(container->machine, NeuronTopic::killContainer, container->uuid);
      destructContainer(container);
      containerDestroyed(container);
    }
  }

  void traceStatefulClientDeclaration(const char *event, const ContainerView *container) const
  {
    if (!autoscaleTraceEnabled() || container == nullptr || !container->isStateful) return;
    const StatefulMeshRoles roles = container->effectiveStatefulMeshRoles(plan);
    const StatefulTopology topology = container->effectiveStatefulTopology(plan);
    autoscaleTrace("stateful-client event=%s deploymentID=%llu uuid=%016llx%016llx shard=%u epoch=%u operation=%llu phase=%u client=%llu advertised=%d state=%u\n",
                   event, (unsigned long long)container->deploymentID,
                   (unsigned long long)(container->uuid >> 64), (unsigned long long)container->uuid,
                   unsigned(container->shardGroup), unsigned(topology.topologyEpoch),
                   (unsigned long long)topology.operationID, unsigned(statefulWorkerTopologyUpgradePhase),
                   (unsigned long long)roles.client, int(roles.client != 0 && container->advertisements.contains(roles.client)),
                   unsigned(container->state));
  }

  void rebuildRecoveredContainerCounts(void)
  {
    // Rebuild deployed/healthy counters from recovered runtime state so
    // takeover replay can close deficits even after stale planning counters.
    uint32_t actualDeployedCanary = 0;
    uint32_t actualDeployedBase = 0;
    uint32_t actualDeployedSurge = 0;
    uint32_t actualHealthyCanary = 0;
    uint32_t actualHealthyBase = 0;
    uint32_t actualHealthySurge = 0;

    discardRecoveredStatelessContainersOnUnavailableHosts("recoverAfterReboot");
    countPerMachine.clear();
    countPerRack.clear();

    for (ContainerView *container : containers)
    {
      bool countsAsDeployed = (container->state != ContainerState::none && container->state != ContainerState::destroyed);
      bool countsAsHealthy = (container->state == ContainerState::healthy);
      if (plan.isStateful == false && recoveredStatelessContainerHostIsLive(container) == false)
      {
        countsAsHealthy = false;
      }
      if (countsAsDeployed && container->machine != nullptr)
      {
        countPerMachine[container->machine] += 1;
        if (container->machine->rack != nullptr)
        {
          countPerRack[container->machine->rack] += 1;
        }
      }

      switch (container->lifetime)
      {
        case ApplicationLifetime::canary:
          {
            if (countsAsDeployed)
            {
              actualDeployedCanary += 1;
            }
            if (countsAsHealthy)
            {
              actualHealthyCanary += 1;
            }
            break;
          }
        case ApplicationLifetime::base:
          {
            if (countsAsDeployed)
            {
              actualDeployedBase += 1;
            }
            if (countsAsHealthy)
            {
              actualHealthyBase += 1;
            }
            break;
          }
        case ApplicationLifetime::surge:
          {
            if (countsAsDeployed)
            {
              actualDeployedSurge += 1;
            }
            if (countsAsHealthy)
            {
              actualHealthySurge += 1;
            }
            break;
          }
      }
    }

    nDeployedCanary = actualDeployedCanary;
    nDeployedBase = actualDeployedBase;
    nDeployedSurge = actualDeployedSurge;
    nHealthyCanary = actualHealthyCanary;
    nHealthyBase = actualHealthyBase;
    nHealthySurge = actualHealthySurge;
  }

  // Promotion can index a durable first plan before every peer has its
  // artifact. A recovered runtime or a prior serving decision already owns
  // its lifecycle, even when its current inventory is empty.
  bool recoveredFirstLaunchNeedsReplication(const BrainBase& brain) const
  {
    // A stale suspension or queued placement is not evidence that a member
    // was launched. Late inventory or an active scheduler owns recovery.
    return previous == nullptr && state == DeploymentState::none &&
           plan.config.type != ApplicationType::task && containers.empty() &&
           waitingOnContainers.empty() && currentlyExecutingWork == nullptr &&
           schedulingStack.execution == nullptr && retiredSchedulingExecution == nullptr &&
           schedulingStack.waiters.empty() && canaryStack == nullptr &&
           !waitingOnCompactions && !consumingSchedulingExecution &&
           !brain.deploymentMayHaveServed(plan.config.deploymentID()) &&
           !brain.statefulServingDecisionExists(plan.config.deploymentID()) &&
           brain.deploymentIsIndexedApplicationChainMember(this);
  }

  // Reconcile pending work and close target deficits after master/brain recovery.
  void recoverAfterReboot(void)
  {
    // Every path that leaves recovery unfinished still re-awaits the launches
    // this master must judge and arms their timer: none waits for a later
    // recheck that may never come.
    // Machine readiness can also enter here directly, outside the inventory sweep.
    if (thisBrain->deploymentLaunchFenced(plan.config.deploymentID()) ||
        (recoveredFirstLaunchNeedsReplication(*thisBrain) && !thisBrain->ensureDeploymentReplication(this)))
    {
      restoreLateLaunchHealthWaiters();
      return;
    }
    if (!recoveredShardCardinalityValid(std::max(nShardGroups,
            thisBrain->desiredStatefulShardGroupCount(plan.config.deploymentID())))) {
      state = DeploymentState::failed;
      return;
    }
    if (thisBrain != nullptr && thisBrain->statefulServingDecisionExists(plan.config.deploymentID()) &&
        !thisBrain->restoreStatefulServingDecision(this))
    {
      restoreLateLaunchHealthWaiters();
      return;
    }
    autoscaleTrace("deployment recovery inspect deploymentID=%llu state=%u containers=%llu topologyPhase=%u lockedGroups=%llu\n",
                   (unsigned long long)plan.config.deploymentID(), unsigned(state),
                   (unsigned long long)containers.size(), unsigned(statefulWorkerTopologyUpgradePhase),
                   (unsigned long long)statefulWorkerTopologyLockedShardGroups.size());
#if PRODIGY_DEBUG
    PRODIGY_DEBUG_LOG(
                 "deployment recoverAfterReboot begin deploymentID=%llu appID=%u state=%u waiting=%llu toSchedule=%llu nDeployed=%u nTarget=%u nHealthy=%u suspended=%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 unsigned(state),
                 (unsigned long long)waitingOnContainers.size(),
                 (unsigned long long)toSchedule.size(),
                 unsigned(nDeployed()),
                 unsigned(nTarget()),
                 unsigned(nHealthy()),
                 unsigned(nSuspended));
    PRODIGY_DEBUG_FLUSH();
#endif

    if (state == DeploymentState::failed)
    {
      if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
      // A halted rollout can still own a member it is rolling back, or one
      // whose rolled-back binary must come back within its deadline.
      (void)reconcileRecoveredInPlaceUpdates();
      return;
    }
    if (state == DeploymentState::decommissioning)
    {
      if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
      return;
    }
    if (plan.config.type == ApplicationType::task)
    {
      return;
    }

    bool activeLocalTransition = (state == DeploymentState::deploying || state == DeploymentState::canaries || waitingOnCompactions || waitingOnContainers.size() > 0 || schedulingStack.execution != nullptr || canaryStack != nullptr);
    if (nSuspended > 0)
    {
      if (activeLocalTransition)
      {
        // Resume once that transition settles; nothing else may re-enter.
        if (state == DeploymentState::none) thisBrain->armDeploymentRecoveryRecheck();
        restoreLateLaunchHealthWaiters();
        return;
      }

#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG(
                   "deployment recoverAfterReboot clear-stale-suspension deploymentID=%llu appID=%u suspended=%u\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.config.applicationID),
                   unsigned(nSuspended));
      PRODIGY_DEBUG_FLUSH();
#endif
      nSuspended = 0;
    }

    // Resolve an in-place update a former master left in flight before any
    // work is planned or resumed.
    if (reconcileRecoveredInPlaceUpdates() == false)
    {
      restoreLateLaunchHealthWaiters();
      return;
    }

    if (toSchedule.size() > 0)
    {
      restoreLateLaunchHealthWaiters();
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG(
                   "deployment recoverAfterReboot reschedule-pending deploymentID=%llu appID=%u toSchedule=%llu waiting=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.config.applicationID),
                   (unsigned long long)toSchedule.size(),
                   (unsigned long long)waitingOnContainers.size());
      PRODIGY_DEBUG_FLUSH();
#endif
      schedule(nullptr);
      return;
    }

    rebuildRecoveredContainerCounts();
    recoveredCountersRebuilt = true;
    recoverLateLaunchHealthGraces();
    if (state == DeploymentState::failed) return;

    if (nTarget() == 0)
    {
      calculateTargets();
    }

    reconcileStatefulWorkerTopologyUpgradeContainers();

    for (ContainerView *container : containers)
    {
      if (plan.isStateful == false && recoveredStatelessContainerHostIsLive(container) == false)
      {
        continue;
      }

      if (container->state == ContainerState::scheduled || container->state == ContainerState::healthy)
      {
        container->replayActivePairingsToSelf(true);
        container->replayActivePairingsToPeers(true);

        // A restored inventory may retain its healthy container report without
        // retaining the per-Neuron switchboard map. Requeue the existing
        // revisioned operation so routing readiness remains ACK-gated. A
        // merely scheduled replica has not proven health: publishing it would
        // admit it to other machines' new-flow rings, which only
        // containerIsHealthy may do.
        if (container->state == ContainerState::healthy &&
            (plan.isStateful == false || !plan.wormholes.empty()))
        {
          thisBrain->sendNeuronOpenSwitchboardWormholes(container, plan.wormholes);
        }
      }
    }

    // A late inventory can fill the entire deficit before the next placement.
    if (plan.isStateful && nDeployed() >= nTarget()) pendingReplacementGroups.clear();

    // Recover underprovisioned deployments after master takeover when machine
    // registrations arrive after initial evaluateAfterNewMaster() planning.
    if (nDeployed() < nTarget())
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG(
                   "deployment recoverAfterReboot underprovisioned deploymentID=%llu appID=%u nDeployed=%u nTarget=%u waiting=%llu hasHealthyMachines=%d\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(plan.config.applicationID),
                   unsigned(nDeployed()),
                   unsigned(nTarget()),
                   (unsigned long long)waitingOnContainers.size(),
                   int(thisBrain->hasHealthyMachines()));
      PRODIGY_DEBUG_FLUSH();
#endif
      // A recovered stateful head must record its deficit before the first
      // Neuron reconnects. Its architect call below never requests machines.
      if (!thisBrain->hasHealthyMachines() && (!plan.isStateful || previous)) return;

      const bool recoveredPendingStatelessPlan = (state == DeploymentState::none
                                                && plan.isStateful == false
                                                && containers.empty()
                                                && waitingOnContainers.empty()
                                                && toSchedule.empty());
      const DeploymentState recoveryStateBeforePromotion = state;
      const int64_t recoveryStateChangedBeforePromotion = stateChangedAtMs;
      if (recoveredPendingStatelessPlan)
      {
        state = DeploymentState::deploying;
        stateChangedAtMs = Time::now<TimeResolution::ms>();
      }

      // A new master does not inherit the old master's pending replacement
      // slots. It derives them again here, from the plan's replica target and
      // the members the Neurons report, so a slot no machine can take still
      // waits for the next machine that becomes ready.
      recordUnplacedReplacementSlots = plan.isStateful;
      architect(nullptr, false, recoveredPendingStatelessPlan, recoveredPendingStatelessPlan);
      recordUnplacedReplacementSlots = false;

      if (toSchedule.size() > 0)
      {
        state = DeploymentState::deploying;
        stateChangedAtMs = Time::now<TimeResolution::ms>();
#if PRODIGY_DEBUG
        PRODIGY_DEBUG_LOG(
                     "deployment recoverAfterReboot reschedule-underprovisioned deploymentID=%llu appID=%u toSchedule=%llu waiting=%llu\n",
                     (unsigned long long)plan.config.deploymentID(),
                     unsigned(plan.config.applicationID),
                     (unsigned long long)toSchedule.size(),
                     (unsigned long long)waitingOnContainers.size());
        PRODIGY_DEBUG_FLUSH();
#endif
        schedule(nullptr);
      }
      else if (recoveredPendingStatelessPlan && nDeployed() < nTarget())
      {
        state = recoveryStateBeforePromotion;
        stateChangedAtMs = recoveryStateChangedBeforePromotion;
      }
    }

    // A persisted plan is materialized with state=none before Neurons restore
    // its runtime inventory. If that inventory already satisfies the complete
    // healthy target, restore the lifecycle state too; otherwise a subsequent
    // version is mistaken for a rapid-fire request behind an unstarted plan and
    // remains waitingToDeploy forever.
    if (state == DeploymentState::none &&
        nTarget() > 0 &&
        nDeployed() >= nTarget() &&
        nHealthy() >= nTarget())
    {
      if (plan.isStateful && previous && !previous->containers.empty())
      {
        state = DeploymentState::deploying;
        stateChangedAtMs = Time::now<TimeResolution::ms>();
        schedule(nullptr);
        return;
      }
      // Running means reachable: a promoted master learns that a member's
      // routes are applied only from their replayed receipts, so it restores
      // running once those arrive. A router that answers but never applies
      // them fails the member through the ack deadline and bounded retries; a
      // router whose control stream stays down is neither retried nor failed,
      // so expireRestoredRunningRouteWait ends that wait loudly.
      if (nHealthyAwaitingWormholeRoutes() > 0)
      {
        if (restoredRunningAwaitsWormholeRoutes == false) restoredRunningAwaitingSinceMs = Time::msSinceBoot();
        restoredRunningAwaitsWormholeRoutes = true;
        String message = {};
        describeHealthyAwaitingWormholeRoutes(message);
        thisBrain->pushSpinApplicationProgressToMothership(this, message);
        return;
      }
      setDeploymentRunning();
      if (isDecommissioning())
      {
        rollForward();
      }
    }
  }

  // A recovered deployment whose healthy inventory is complete but whose
  // members' routes are not yet confirmed by the promoted master.
  bool restoredRunningAwaitsWormholeRoutes = false;
  int64_t restoredRunningAwaitingSinceMs = 0;

  // Set once recoverAfterReboot has rebuilt the owner counters from the
  // recovered members; see lifecycleAwaitingPromotionResume().
  bool recoveredCountersRebuilt = false;

  uint32_t brainEchos = 0; // we wait until both brains echo that they have the deployment blob when one is required
  bytell_hash_set<uint128_t> brainBlobQueuedPeerKeys = {};
  bytell_hash_set<uint128_t> brainBlobEchoPeerKeys = {};
  // Master-only and in memory: the bounded wait for every authoritative Brain
  // peer's durable blob receipt. A new master restarts this wait.
  class BrainReplicationAttempt {
  public:
    int64_t lastAttemptMs = 0;
    uint32_t attempts = 0;
  };
  int64_t brainReplicationWaitStartedMs = 0;
  bytell_hash_map<uint128_t, BrainReplicationAttempt> brainReplicationAttempts = {};

  void cancelDeploymentWork(DeploymentWork *meta)
  {
    WorkBase *work = meta->getBase();

    if (StatefulWork *inPlace = std::get_if<StatefulWork>(meta);
        inPlace && inPlace->lifecycle == LifecycleOp::updateInPlace && inPlace->inPlaceReservationHeld)
    {
      // The member never left its predecessor: return the successor's
      // planned debit and deployed count.
      inPlace->inPlaceReservationHeld = false;
      if (inPlace->machine != nullptr) prodigyCreditMachineScalarResources(inPlace->machine, plan.config, 1);
      if (nDeployedBase > 0) nDeployedBase -= 1;
    }

    // Any abandoned work can leave a planned pointer on its live container.
    // Clear only pointers to this work: linked construct/destruct pairs may
    // still be retained by the failure policy until their owner is reclaimed.
    if (work->container && work->container->plannedWork == meta)
    {
      work->container->plannedWork = nullptr;
    }
    if (work->oldContainer && work->oldContainer->plannedWork == meta)
    {
      work->oldContainer->plannedWork = nullptr;
    }

    // sever any links
    if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
    {
      WorkBase *linkedWork = linkedMeta->getBase();

      linkedWork->prev = nullptr;
      linkedWork->next = nullptr;
    }

    // If canceling the work that is currently being executed by schedule(),
    // do not mutate the queue or relinquish here. Let the scheduler own its lifecycle.
    if (meta != currentlyExecutingWork)
    {
      toSchedule.erase(meta);
      relinquishDeploymentWork(meta);
    }
  }

  DeploymentWork *planStatelessConstruction(Machine *machine, ApplicationLifetime lifetime, Vector<uint32_t> assignedGPUMemoryMBs = {}, Vector<AssignedGPUDevice> assignedGPUDevices = {})
  {
    ContainerView *container = constructOnMachine(machine, lifetime, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

    DeploymentWork *work = workPool.get();
    work->emplace<StatelessWork>(LifecycleOp::construct, machine, container);

    container->plannedWork = work;

    return work;
  }

  void configureGraphCatchupTopology(ContainerView *container)
  {
    StatefulTopology topology = {};
    prodigyPopulateDefaultStatefulTopology(topology, 0, plan.config);
    topology.servingMode = StatefulTopologyServingMode::catchupOnly;
    prodigyPreserveConditionalSlot(topology, container->explicitStatefulTopology, true);
    container->explicitStatefulTopology = topology;
  }

  DeploymentWork *planStatefulConstruction(Machine *machine, ContainerView *container, DataStrategy dataStrategy)
  {
    if (prodigyGraphDeploymentPlanCanonical(plan, true)) {
      configureGraphCatchupTopology(container);
    }
    if (statefulWorkerTopologyUpgradeLocksShardGroup(container->shardGroup) && container->explicitStatefulTopology.configured() == false)
    {
      configureStatefulWorkerTopologyUpgradeTarget(container);
    }

    DeploymentWork *work = workPool.get();
    work->emplace<StatefulWork>(LifecycleOp::construct, machine, container, dataStrategy);

    container->plannedWork = work;

    return work;
  }

  void configureStatefulPlacement(ContainerView *container, uint32_t topologyEpoch)
  {
    if (container == nullptr || statefulWorkerTopologyUpgradeLocksShardGroup(container->shardGroup) == false)
    {
      return;
    }

    if (topologyEpoch != 0)
    {
      if (topologyEpoch == statefulWorkerTopologyUpgradeTargetEpoch)
      {
        configureStatefulWorkerTopologyUpgradeTarget(container);
        return;
      }

      if (topologyEpoch == statefulWorkerTopologyUpgradeSourceEpoch)
      {
        configureStatefulWorkerTopologyUpgradeSource(container);
        return;
      }
    }

    configureStatefulWorkerTopologyUpgradeTarget(container);
  }

  DeploymentWork *planStatefulConstruction(Machine *machine, uint32_t shardGroup, DataStrategy dataStrategy, Vector<uint32_t> assignedGPUMemoryMBs = {}, Vector<AssignedGPUDevice> assignedGPUDevices = {})
  {
    ContainerView *container = constructOnMachine(machine, ApplicationLifetime::base, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));
    if (container == nullptr) return nullptr;
    container->shardGroup = shardGroup;

    containersByShardGroup.insert(container->shardGroup, container);

    return planStatefulConstruction(machine, container, dataStrategy);
  }

  DeploymentWork *planStatefulConstruction(Machine *machine, uint32_t shardGroup, uint32_t topologyEpoch, DataStrategy dataStrategy, Vector<uint32_t> assignedGPUMemoryMBs = {}, Vector<AssignedGPUDevice> assignedGPUDevices = {})
  {
    ContainerView *container = constructOnMachine(machine, ApplicationLifetime::base, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));
    if (container == nullptr) return nullptr;
    container->shardGroup = shardGroup;
    configureStatefulPlacement(container, topologyEpoch);

    containersByShardGroup.insert(container->shardGroup, container);

    return planStatefulConstruction(machine, container, dataStrategy);
  }

  // Retained-storage recovery only (see LifecycleOp::replaceOnMachine): a
  // planned view on the same machine inherits the predecessor's storage.
  DeploymentWork *planStatefulReplaceOnMachine(ContainerView *oldContainer, ContainerView *container)
  {
    DeploymentWork *work = workPool.get();
    work->emplace<StatefulWork>(LifecycleOp::replaceOnMachine, container, oldContainer);

    container->plannedWork = work;

    // plannedWork reserves the predecessor. Keep its actual health visible
    // until this serial replacement reaches execution.
    oldContainer->plannedWork = work;

    return work;
  }

  DeploymentWork *planStatefulReplaceOnMachine(ContainerView *oldContainer, Vector<uint32_t> assignedGPUMemoryMBs = {}, Vector<AssignedGPUDevice> assignedGPUDevices = {})
  {
    ContainerView *container = constructOnMachine(oldContainer->machine, ApplicationLifetime::base, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));
    container->shardGroup = oldContainer->shardGroup;
    return planStatefulReplaceOnMachine(oldContainer, container);
  }

  // stateful.allowUpdateInPlace: the live predecessor member itself is the
  // work's container.  No view, UUID, fragment or storage is allocated; at
  // execution the member moves into this deployment and its Neuron replaces
  // the binary inside the same container.
  DeploymentWork *planStatefulUpdateInPlace(ContainerView *member, bool reservationHeld = false)
  {
    DeploymentWork *work = workPool.get();
    work->emplace<StatefulWork>(LifecycleOp::updateInPlace, member, member);
    std::get<StatefulWork>(*work).inPlaceReservationHeld = reservationHeld;

    // plannedWork reserves the member. Its actual health stays visible until
    // this serial update reaches execution.
    member->plannedWork = work;

    return work;
  }

  DeploymentWork *planStatelessDestruction(ContainerView *container, const char *reason = "unspecified")
  {
    basics_log("planStatelessDestruction deploymentID=%llu appID=%u uuid=%llu stateBefore=%u machinePrivate4=%u lifetime=%u reason=%s\n",
               (unsigned long long)plan.config.deploymentID(),
               unsigned(plan.config.applicationID),
               (unsigned long long)(container ? container->uuid : 0),
               unsigned(container ? container->state : ContainerState::none),
               unsigned((container && container->machine) ? container->machine->private4 : 0u),
               unsigned(container ? container->lifetime : ApplicationLifetime::base),
               (reason ? reason : "null"));

    container->state = ContainerState::aboutToDestroy;

    DeploymentWork *work = workPool.get();
    work->emplace<StatelessWork>(LifecycleOp::destruct, container);

    container->plannedWork = work;

    return work;
  }

  DeploymentWork *planStatefulDestruction(ContainerView *container, bool keepServing = false)
  {
    // A constructive successor still needs its donors' pairing notifications.
    // plannedWork alone reserves a serving member until retirement is allowed.
    if (!keepServing || container->state != ContainerState::healthy)
      container->state = ContainerState::aboutToDestroy;

    DeploymentWork *work = workPool.get();
    work->emplace<StatefulWork>(LifecycleOp::destruct, container);

    container->plannedWork = work;

    return work;
  }

  void scheduleStatelessConstruction(Machine *machine, ApplicationLifetime lifetime)
  {
    toSchedule.push_back(planStatelessConstruction(machine, lifetime));
  }

  void scheduleCompactionWait(CompactionTicket *ticket)
  {
    DeploymentWork *workAnon = workPool.get();
    workAnon->emplace<StatelessWork>(ticket);
    toSchedule.push_back(workAnon);

    waitingOnCompactions = true;

    // Assert a sentinel exists while we are marked waiting on compactions
    {
      bool found = false;
      for (DeploymentWork *w : toSchedule)
      {
        if (auto s = std::get_if<StatelessWork>(w); s && s->ticket && s->ticket->orchestrator == this)
        {
          found = true;
          break;
        }
      }
      assert(found && "waitingOnCompactions set without a compaction sentinel enqueued");
    }
  }

  void scheduleStatefulConstruction(Machine *machine, uint32_t shardGroup, DataStrategy dataStrategy)
  {
    toSchedule.push_back(planStatefulConstruction(machine, shardGroup, dataStrategy));
  }

  void scheduleStatefulUpdateInPlace(ContainerView *member, bool reservationHeld = false, uint128_t reservedUpgradeMachine = 0)
  {
    DeploymentWork *work = planStatefulUpdateInPlace(member, reservationHeld);
    std::get<StatefulWork>(*work).reservedUpgradeMachine = reservedUpgradeMachine;
    // An update a former master left in flight is resolved before any other
    // member goes down.
    if (member != nullptr && member->uuid == inPlaceRecoveredFirstMember) toSchedule.insert(toSchedule.begin(), work);
    else toSchedule.push_back(work);
  }

  void scheduleStatefulReplaceOnMachine(ContainerView *oldContainer, Vector<uint32_t> assignedGPUMemoryMBs = {}, Vector<AssignedGPUDevice> assignedGPUDevices = {})
  {
    toSchedule.push_back(planStatefulReplaceOnMachine(oldContainer, std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices)));
  }

  void scheduleStatelessDestruction(ContainerView *container)
  {
    toSchedule.push_back(planStatelessDestruction(container, "scheduleStatelessDestruction"));
  }

  void scheduleStatefulDestruction(ContainerView *container)
  {
    toSchedule.push_back(planStatefulDestruction(container));
  }

  void scheduleRemainingPreviousStatelessDestruction(const char *reason)
  {
    if (plan.isStateful || previous == nullptr || previous->containers.size() == 0)
    {
      return;
    }

    Vector<ContainerView *> oldContainers;
    for (ContainerView *container : previous->containers)
    {
      oldContainers.push_back(container);
    }

    for (ContainerView *container : oldContainers)
    {
      if (container == nullptr || previous->containers.contains(container) == false)
      {
        continue;
      }

      if (container->plannedWork != nullptr || container->state == ContainerState::aboutToDestroy || container->state == ContainerState::destroying || container->state == ContainerState::destroyed)
      {
        continue;
      }

      toSchedule.push_back(planStatelessDestruction(container, reason));
    }
  }

  void scheduleConstructionDestruction(
      DeploymentWork *cwork, DeploymentWork *dwork, bool forceConstructive = false)
  {
    if (dwork)
    {
      auto assignNext = [&](DeploymentWork *a, DeploymentWork *b) -> void {
        if (StatelessWork *work = std::get_if<StatelessWork>(a); work)
        {
          work->next = b;
        }
        else if (StatefulWork *work = std::get_if<StatefulWork>(a); work)
        {
          work->next = b;
        }
      };

      auto assignPrev = [&](DeploymentWork *a, DeploymentWork *b) -> void {
        if (StatelessWork *work = std::get_if<StatelessWork>(a); work)
        {
          work->prev = b;
        }
        else if (StatefulWork *work = std::get_if<StatefulWork>(a); work)
        {
          work->prev = b;
        }
      };

      if (plan.moveConstructively || forceConstructive)
      {
        assignNext(cwork, dwork);
        assignPrev(dwork, cwork);

        toSchedule.push_back(cwork);
        toSchedule.push_back(dwork);
      }
      else
      {
        assignNext(dwork, cwork);
        assignPrev(cwork, dwork);

        if (plan.isStateful)
          toSchedule.push_back(dwork);
        else
          toSchedule.insert(std::find_if(
              toSchedule.begin(), toSchedule.end(), [](DeploymentWork *work)
              { return work->getBase()->lifecycle == LifecycleOp::construct; }), dwork);
        toSchedule.push_back(cwork);
      }
    }
    else
    {
      toSchedule.push_back(cwork);
    }
  }

  uint32_t nFitOnMachineClaim(MachineTicket *ticket, Machine *machine, uint32_t nMore) // called by requestMoreMachines
  {
    if (plan.isStateful && ticket != nullptr && ticket->placementTopologyEpochs.empty())
    {
      buildPlacementTopologyEpochs(ticket->placementTopologyEpochs, ticket->shardGroups);
    }

    if (plan.isStateful && ticket != nullptr && ticket->placementTopologyEpochs.empty() == false)
    {
      ApplicationConfig initialConfig = statefulPlacementConfig(ticket->placementTopologyEpochs[0]);
      if (nFitOnMachine(this, machine, 1, noResourceDelta, &initialConfig, true) == 0)
      {
        return 0;
      }
    }
    else
    {
      if (nFitOnMachine(this, machine, 1, noResourceDelta, nullptr, true) == 0)
      {
        return 0;
      }
    }

    Machine::Claim claim;

    if (plan.isStateful)
    {
      MachineResourcesDelta claimDeltas = {};
      uint32_t index = 0;
      for (auto it = ticket->shardGroups.begin(); it != ticket->shardGroups.end();)
      {
        // The claim under construction counts: one new machine never takes
        // two members of a group, even where the rack rule admits two.
        if (uint32_t shardGroup = *it; canPlaceReplicaForShardGroupOnRack(shardGroup, machine->rack) &&
            machineHostsLiveShardGroupMember(machine, shardGroup, nullptr, &claim) == false)
        {
          uint32_t topologyEpoch = (index < ticket->placementTopologyEpochs.size()) ? ticket->placementTopologyEpochs[index] : 0;
          ApplicationConfig schedulingConfig = statefulPlacementConfig(topologyEpoch);
          if (nFitOnMachine(this, machine, 1, claimDeltas, &schedulingConfig, true) > 0)
          {
            it = ticket->shardGroups.erase(it);
            if (index < ticket->placementTopologyEpochs.size())
            {
              ticket->placementTopologyEpochs.erase(ticket->placementTopologyEpochs.begin() + index);
            }

            claim.shardGroups.push_back(shardGroup);
            claim.placementTopologyEpochs.push_back(topologyEpoch);
            racksByShardGroup[shardGroup].insert(machine->rack);
            prodigyApplyPlannedMachineScalarDelta(claimDeltas, schedulingConfig, 1);
            if (applicationUsesSharedCPUs(schedulingConfig))
            {
              claim.reservedSharedCPUMillisTotal += applicationRequestedCPUMillis(schedulingConfig);
            }
            else
            {
              claim.reservedIsolatedLogicalCoresTotal += applicationRequiredIsolatedCores(schedulingConfig);
            }
            claim.reservedMemoryMBTotal += schedulingConfig.totalMemoryMB();
            claim.reservedStorageMBTotal += schedulingConfig.totalStorageMB();
            claim.storageReserved.project(schedulingConfig, 1);

            Vector<uint32_t> reservedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> reservedGPUDevices = {};
            bool reservedGPUs = prodigyReserveMachineGPUsForInstance(machine, schedulingConfig, reservedGPUMemoryMBs, &reservedGPUDevices);
            assert(reservedGPUs && "stateful machine claim must reserve GPUs for each selected placement");
            prodigyAppendGPUMemoryMBs(claim.reservedGPUMemoryMBs, reservedGPUMemoryMBs);
            prodigyAppendAssignedGPUDevices(claim.reservedGPUDevices, reservedGPUDevices);
          }
          else
          {
            break;
          }
        }
        else
        {
          it++;
          index += 1;
          continue;
        }
      }

      claim.nFit = claim.shardGroups.size();
    }
    else
    {
      // Claims must use the same rounded-up concentration limit as scheduling;
      // truncation could admit zero per machine and provision forever.
      uint32_t maxPerRack = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerRackRatio);
      uint32_t maxPerMachine = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerMachineRatio);
      uint32_t rackBudget = prodigyRemainingPlacementBudget(maxPerRack, countPerRack.getIf(machine->rack));
      uint32_t machineBudget = prodigyRemainingPlacementBudget(maxPerMachine, countPerMachine.getIf(machine));

      if (nMore > rackBudget)
      {
        nMore = rackBudget;
      }
      if (nMore > machineBudget)
      {
        nMore = machineBudget;
      }

      claim.nFit = nFitOnMachine(this, machine, nMore, noResourceDelta, nullptr, true);
    }

    uint32_t nFit = claim.nFit;

    if (nFit > 0)
    {
      if (plan.isStateful)
      {
        for (uint32_t topologyEpoch : claim.placementTopologyEpochs)
        {
          ApplicationConfig schedulingConfig = statefulPlacementConfig(topologyEpoch);
          prodigyDebitMachineScalarResources(machine, schedulingConfig, 1);
        }
      }
      else
      {
        claim.reservedIsolatedLogicalCoresPerInstance = applicationRequiredIsolatedCores(plan.config);
        claim.reservedSharedCPUMillisPerInstance = applicationUsesSharedCPUs(plan.config) ? applicationRequestedCPUMillis(plan.config) : 0;
        claim.reservedMemoryMBPerInstance = plan.config.totalMemoryMB();
        claim.reservedStorageMBPerInstance = plan.config.totalStorageMB();
        claim.storageReserved.project(plan.config, nFit);
        if (prodigyReserveMachineGPUsForInstances(machine, plan.config, nFit, claim.reservedGPUMemoryMBs, &claim.reservedGPUDevices) == false)
        {
          claim.nFit = 0;
          return 0;
        }

        prodigyDebitMachineScalarResources(machine, plan.config, nFit);
      }

      countPerMachine[machine] += nFit;
      countPerRack[machine->rack] += nFit;

      claim.ticket = ticket;
      machine->claims.emplace_back(std::move(claim));
    }

    return nFit;
  }

  // only used this stateless deployment
  // nToFit how many we're still trying to fit
  static uint32_t clampBudgetByRackAndMachine(ApplicationDeployment *deployment, Machine *machine, uint32_t nToFit)
  {

    uint32_t maxPerRack = prodigyStaticPlacementMaximum(deployment->nTarget(), deployment->plan.stateless.maxPerRackRatio);
    uint32_t maxPerMachine = prodigyStaticPlacementMaximum(deployment->nTarget(), deployment->plan.stateless.maxPerMachineRatio);

    const uint32_t rackBudget = prodigyRemainingPlacementBudget(maxPerRack, deployment->countPerRack.getIf(machine->rack));
    const uint32_t machineBudget = prodigyRemainingPlacementBudget(maxPerMachine, deployment->countPerMachine.getIf(machine));
    return prodigyClampPlacementBudget(nToFit, rackBudget, machineBudget);
  }

  static uint32_t nFitOntoResources(
      ApplicationDeployment *deployment,
      uint64_t nCores,
      uint64_t sharedCPUMillis,
      uint64_t nMemoryMB,
      uint64_t nStorageMB,
      const Vector<uint32_t>& availableGPUMemoryMBs,
      uint32_t budget,
      const ApplicationConfig *configOverride = nullptr)
  {
    const ApplicationConfig& config = (configOverride ? *configOverride : deployment->plan.config);
    const bool shared = applicationUsesSharedCPUs(config);
    uint32_t canScheduleN = Machine::fitResourceBudget(budget,
        shared ? applicationRequestedCPUMillis(config) : config.nLogicalCores, shared ? sharedCPUMillis : nCores);
    canScheduleN = Machine::fitResourceBudget(canScheduleN, config.totalMemoryMB(), nMemoryMB);
    canScheduleN = Machine::fitResourceBudget(canScheduleN, config.totalStorageMB(), nStorageMB);

    uint32_t requiredGPUs = applicationRequiredWholeGPUs(config);
    if (requiredGPUs > 0 && canScheduleN > 0)
    {
      Vector<uint32_t> scratchGPUMemoryMBs = availableGPUMemoryMBs;
      Vector<uint32_t> assignedGPUMemoryMBs = {};
      uint32_t capacityPerGPUs = 0;

      while (capacityPerGPUs < canScheduleN && prodigyAllocateWholeGPUSlots(
                                                   scratchGPUMemoryMBs,
                                                   nullptr,
                                                   nullptr,
                                                   requiredGPUs,
                                                   applicationRequiredGPUMemoryMB(config),
                                                   assignedGPUMemoryMBs))
      {
        capacityPerGPUs += 1;
      }

      if (capacityPerGPUs < canScheduleN)
      {
        canScheduleN = capacityPerGPUs;
      }
    }

    return canScheduleN;
  }

  // A registered whitehole prefix can share its range with machine addresses
  // (a site whose hosts number from the routable prefix, such as ::a for machine
  // a) and with wormhole addresses. A whitehole lives as a /128 or /32 inside
  // its container, so handing out one of those addresses makes delivery
  // ambiguous: the host stack, the site router, or a wormhole portal already
  // owns it. Reserve every machine, gateway, and wormhole address.
  static bool registeredWhiteholeAddressReserved(const IPAddress& candidate)
  {
    if (candidate.isNull() || thisBrain == nullptr)
    {
      return true;
    }

    auto literalMatches = [&](const String& literal) -> bool {
      IPAddress parsed = {};
      return literal.size() > 0 && ClusterMachine::parseIPAddressLiteral(literal, parsed) && parsed.equals(candidate);
    };

    Vector<ClusterMachinePeerAddress> machineAddresses = {};
    for (Machine *machine : thisBrain->machines)
    {
      if (machine == nullptr)
      {
        continue;
      }

      if (candidate.is6 == false && machine->private4 != 0 && candidate.v4 == machine->private4)
      {
        return true;
      }
      if (machine->hardware.network.internet.sourceAddress.equals(candidate))
      {
        return true;
      }

      prodigyCollectMachineOverlayRouteAddresses(*machine, machineAddresses);
      for (const ClusterMachinePeerAddress& address : machineAddresses)
      {
        if (literalMatches(address.address) || literalMatches(address.gateway))
        {
          return true;
        }
      }
    }

    auto wormholeMatches = [&](const Vector<Wormhole>& wormholes) -> bool {
      for (const Wormhole& wormhole : wormholes)
      {
        if ((wormhole.externalAddress.isNull() == false && wormhole.externalAddress.equals(candidate)) ||
            (wormhole.deliveryAddress.isNull() == false && wormhole.deliveryAddress.equals(candidate)))
        {
          return true;
        }
      }
      return false;
    };

    for (const RoutableResourceLease& lease : thisBrain->routableResourceLeaseRuntimeState)
    {
      if (lease.kind == RoutableResourceLeaseKind::wormholeAddress && lease.address.equals(candidate))
      {
        return true;
      }
    }

    for (const auto& [deploymentID, deployment] : thisBrain->deployments)
    {
      (void)deploymentID;
      if (deployment != nullptr && wormholeMatches(deployment->plan.wormholes))
      {
        return true;
      }
    }

    for (const auto& [uuid, container] : thisBrain->containers)
    {
      (void)uuid;
      if (container != nullptr && container->state != ContainerState::destroyed && wormholeMatches(container->wormholes))
      {
        return true;
      }
    }

    return false;
  }

  static bool resolveWhiteholeSourceAddressForScheduling(
      Machine *machine,
      Whitehole& whitehole,
      uint128_t *requiredMachineUUID = nullptr,
      const ContainerView *container = nullptr,
      const RoutableResourceLeaseOwner *owner = nullptr,
      bool allowOwnedRecoveryBinding = false)
  {
    if (requiredMachineUUID)
    {
      *requiredMachineUUID = 0;
    }

    // A returned stateful owner replays while its authenticated empty
    // stateUpload can still hold the registered nonterminal machine below
    // healthy. That is not a new placement decision: allow this resolver to
    // bind only the exact scheduled container already indexed on that machine.
    // All placement callers keep the healthy-only gate below.
    bool ownedRecoveryBinding = false;
    if (allowOwnedRecoveryBinding && machine != nullptr && container != nullptr && owner != nullptr &&
        machine->state != MachineState::hardwareFailure && machine->state != MachineState::decommissioning &&
        machine->neuron.machine == machine && machine->neuron.connected && container->uuid != 0 && container->machine == machine &&
        container->state == ContainerState::scheduled && container->isStateful &&
        container->applicationID == owner->applicationID && container->deploymentID == owner->deploymentID &&
        owner->lineageID == container->applicationID && thisBrain != nullptr)
    {
      auto indexed = thisBrain->containers.find(container->uuid);
      auto machineDeployment = machine->containersByDeploymentID.find(container->deploymentID);
      if (thisBrain->machines.contains(machine) && indexed != thisBrain->containers.end() && indexed->second == container &&
          machineDeployment != machine->containersByDeploymentID.end() &&
          std::find(machineDeployment->second.begin(), machineDeployment->second.end(), container) != machineDeployment->second.end())
      {
        ownedRecoveryBinding = true;
      }
    }

    if (machine == nullptr || (allowOwnedRecoveryBinding && ownedRecoveryBinding == false) ||
        (machine->state != MachineState::healthy && ownedRecoveryBinding == false) ||
        machineHasWhiteholeInternetAccessForDeployment(machine, whitehole.family) == false)
    {
      return false;
    }

    if (whitehole.source == ExternalAddressSource::hostPublicAddress)
    {
      if (resolveMachineWhiteholeInternetSourceAddressForDeployment(machine, whitehole.family, whitehole.address) == false)
      {
        return false;
      }

      whitehole.hasAddress = true;
      if (requiredMachineUUID)
      {
        *requiredMachineUUID = machine->uuid;
      }
      return true;
    }

    if (whitehole.source == ExternalAddressSource::registeredRoutablePrefix)
    {
      const DistributableExternalSubnet *subnet = findWhiteholeRoutablePrefixForFamily(
          thisBrain->brainConfig,
          whitehole.family,
          machine,
          requiredMachineUUID);
      if (subnet == nullptr)
      {
        return false;
      }

      IPPrefix registered = subnet->subnet.canonicalized();
      // A host prefix is an explicit single-address grant; keep it as given.
      // Wider prefixes skip their subnet-router anycast address (offset 0),
      // an IPv4 broadcast address, and every reserved cluster address.
      bool hostPrefix = distributableExternalSubnetIsHostPrefix(*subnet);
      uint64_t firstOffset = hostPrefix ? 0 : 1;
      for (uint64_t offset = firstOffset; offset < firstOffset + 65'536u; ++offset)
      {
        IPAddress candidate = {};
        if (routablePrefixAddressAtOffset(registered, offset, candidate) == false)
        {
          break;
        }
        if (hostPrefix == false)
        {
          IPAddress next = {};
          bool ipv4Broadcast = candidate.is6 == false && registered.cidr < 31 &&
                               routablePrefixAddressAtOffset(registered, offset + 1, next) == false;
          if (ipv4Broadcast || registeredWhiteholeAddressReserved(candidate))
          {
            continue;
          }
        }
        if (candidate.isNull() == false && whiteholeAddressHasFreePort(candidate, owner))
        {
          whitehole.address = candidate;
          whitehole.hasAddress = true;
          return true;
        }
      }

      return false;
    }

    return false;
  }

  static bool whiteholeAddressPortAlreadyInUse(const IPAddress& address, uint16_t sourcePort, const RoutableResourceLeaseOwner *owner = nullptr)
  {
    if (address.isNull() || sourcePort == 0)
    {
      return false;
    }

    for (const auto& [uuid, candidate] : thisBrain->containers)
    {
      (void)uuid;
      if (candidate == nullptr)
      {
        continue;
      }

      if (candidate->state == ContainerState::destroying || candidate->state == ContainerState::destroyed)
      {
        continue;
      }

      for (const Whitehole& existing : candidate->whiteholes)
      {
        if (existing.sourcePort == sourcePort && existing.address.equals(address))
        {
          return true;
        }
      }
    }

    RoutableResourceLease lease = {};
    lease.kind = RoutableResourceLeaseKind::whiteholeAddressPort;
    if (owner != nullptr)
    {
      lease.owner = *owner;
    }
    lease.address = address;
    lease.sourcePort = sourcePort;
    for (const RoutableResourceLease& existing : thisBrain->routableResourceLeaseRuntimeState)
    {
      if (routableResourceLeasesConflict(existing, lease))
      {
        return true;
      }
    }

    return false;
  }

  static bool whiteholeAddressHasFreePort(const IPAddress& address, const RoutableResourceLeaseOwner *owner = nullptr)
  {
    for (uint32_t port = 49'152; port <= 65'535; ++port)
    {
      if (whiteholeAddressPortAlreadyInUse(address, uint16_t(port), owner) == false)
      {
        return true;
      }
    }
    return false;
  }

  static bool allocateWhiteholeSourcePort(Whitehole& whitehole)
  {
    if (whitehole.address.isNull())
    {
      return false;
    }

    for (uint32_t port = 49'152; port <= 65'535; ++port)
    {
      uint16_t candidatePort = uint16_t(port);
      if (whiteholeAddressPortAlreadyInUse(whitehole.address, candidatePort))
      {
        continue;
      }

      whitehole.sourcePort = candidatePort;
      whitehole.bindingNonce = Random::generateNumberWithNBits<64, uint64_t>();
      if (whitehole.bindingNonce == 0)
      {
        whitehole.bindingNonce = 1;
      }

      return true;
    }

    return false;
  }

  RoutableResourceLeaseOwner routableResourceLeaseOwner(void) const
  {
    RoutableResourceLeaseOwner owner = {};
    owner.applicationID = plan.config.applicationID;
    owner.deploymentID = plan.config.deploymentID();
    owner.lineageID = plan.config.applicationID;
    return owner;
  }

  static bool reserveWhiteholeAddressPortLease(const Whitehole& whitehole, const RoutableResourceLeaseOwner& owner)
  {
    if (whitehole.hasAddress == false || whitehole.address.isNull() || whitehole.sourcePort == 0)
    {
      return false;
    }

    RoutableResourceLease lease = {};
    lease.kind = RoutableResourceLeaseKind::whiteholeAddressPort;
    lease.owner = owner;
    lease.address = whitehole.address;
    lease.sourcePort = whitehole.sourcePort;
    for (const DistributableExternalSubnet& subnet : thisBrain->brainConfig.distributableExternalSubnets)
    {
      if (distributableExternalSubnetAllowsWhiteholes(subnet) && distributableExternalSubnetContainsAddress(subnet, whitehole.address))
      {
        lease.registeredPrefixUUID = subnet.uuid;
        break;
      }
    }
    if (whitehole.source == ExternalAddressSource::registeredRoutablePrefix &&
        (lease.registeredPrefixUUID == 0 || thisBrain->routablePrefixReleasePending(lease.registeredPrefixUUID)))
    {
      return false;
    }
    for (const RoutableResourceLease& existing : thisBrain->routableResourceLeaseRuntimeState)
    {
      if (existing.kind == lease.kind && existing.sourcePort == lease.sourcePort && existing.address.equals(lease.address) && (existing.owner == lease.owner || routableResourceLeaseOwnersCompatible(existing.owner, lease.owner)))
      {
        return true;
      }
      if (routableResourceLeasesConflict(existing, lease))
      {
        return false;
      }
    }

    thisBrain->routableResourceLeaseRuntimeState.push_back(lease);
    thisBrain->noteRoutableResourceLeaseRuntimeStateChanged();
    return true;
  }

  // Hydrate an unresolved Whitehole only when replaying the exact stateful
  // owner retained for a returning host.  A complete binding is immutable on
  // replay, so retries preserve its tuple and nonce.
  bool hydrateOwnedRecoveryWhiteholeBindings(Machine *machine, ContainerView *container)
  {
    if (container == nullptr)
    {
      return false;
    }
    if (container->whiteholes.empty())
    {
      return true;
    }

    bool unresolved = false;
    for (const Whitehole& whitehole : container->whiteholes)
    {
      unresolved = unresolved || whitehole.hasAddress == false || whitehole.address.isNull() ||
          whitehole.sourcePort == 0 || whitehole.bindingNonce == 0;
    }
    if (unresolved == false)
    {
      return true;
    }
    if (machine == nullptr || machine->state == MachineState::hardwareFailure ||
        machine->state == MachineState::decommissioning || thisBrain == nullptr ||
        thisBrain->machines.contains(machine) == false || container->machine != machine ||
        container->state != ContainerState::scheduled || container->isStateful == false)
    {
      return false;
    }

    const RoutableResourceLeaseOwner owner = routableResourceLeaseOwner();
    Vector<Whitehole> original = container->whiteholes;
    Vector<bool> newlyReserved(container->whiteholes.size(), false);
    for (uint32_t index = 0; index < container->whiteholes.size(); ++index)
    {
      Whitehole& whitehole = container->whiteholes[index];
      const bool complete = whitehole.hasAddress && whitehole.address.isNull() == false &&
          whitehole.sourcePort != 0 && whitehole.bindingNonce != 0;
      if (complete)
      {
        continue;
      }

      whitehole.hasAddress = false;
      whitehole.address = {};
      whitehole.sourcePort = 0;
      whitehole.bindingNonce = 0;
      if (resolveWhiteholeSourceAddressForScheduling(machine, whitehole, nullptr, container, &owner, true) == false ||
          whitehole.hasAddress == false || allocateWhiteholeSourcePort(whitehole) == false ||
          reserveWhiteholeAddressPortLease(whitehole, owner) == false)
      {
        for (uint32_t rollback = 0; rollback < container->whiteholes.size(); ++rollback)
        {
          if (newlyReserved[rollback])
          {
            releaseWhiteholeAddressPortLease(container->whiteholes[rollback], owner);
          }
        }
        container->whiteholes = std::move(original);
        return false;
      }
      newlyReserved[index] = true;
    }
    return true;
  }

  bool releaseWhiteholeAddressPortLease(const Whitehole& whitehole, const RoutableResourceLeaseOwner& owner)
  {
    if (whitehole.hasAddress == false || whitehole.address.isNull() || whitehole.sourcePort == 0)
    {
      return false;
    }

    bool released = false;
    for (auto it = thisBrain->routableResourceLeaseRuntimeState.begin(); it != thisBrain->routableResourceLeaseRuntimeState.end();)
    {
      if (it->kind == RoutableResourceLeaseKind::whiteholeAddressPort && it->owner.deploymentID == owner.deploymentID && it->address.equals(whitehole.address) && it->sourcePort == whitehole.sourcePort)
      {
        it = thisBrain->routableResourceLeaseRuntimeState.erase(it);
        released = true;
      }
      else
      {
        ++it;
      }
    }
    if (released)
    {
      thisBrain->noteRoutableResourceLeaseRuntimeStateChanged();
    }
    return released;
  }

  static bool whiteholeDeclarationMatches(const Whitehole& lhs, const Whitehole& rhs)
  {
    return lhs.transport == rhs.transport && lhs.family == rhs.family && lhs.source == rhs.source;
  }

  static bool whiteholeBindingResolved(const Whitehole& whitehole)
  {
    return whitehole.hasAddress && whitehole.address.isNull() == false &&
           whitehole.sourcePort != 0 && whitehole.bindingNonce != 0;
  }

  bool whiteholeBindingHasExactLease(const Whitehole& whitehole, const RoutableResourceLeaseOwner& owner) const
  {
    if (whiteholeBindingResolved(whitehole) == false || thisBrain == nullptr)
    {
      return false;
    }
    return std::any_of(
        thisBrain->routableResourceLeaseRuntimeState.begin(),
        thisBrain->routableResourceLeaseRuntimeState.end(),
        [&](const RoutableResourceLease& lease) {
          return lease.kind == RoutableResourceLeaseKind::whiteholeAddressPort &&
                 lease.owner == owner && lease.address.equals(whitehole.address) &&
                 lease.sourcePort == whitehole.sourcePort;
        });
  }

  bool statefulWhiteholeTransferMatchesPlan(const ContainerView *container) const
  {
    if (container == nullptr || container->applicationID != plan.config.applicationID ||
        container->deploymentID != plan.config.deploymentID() || container->isStateful == false ||
        container->whiteholes.size() != plan.whiteholes.size())
    {
      return false;
    }

    const RoutableResourceLeaseOwner owner = routableResourceLeaseOwner();
    bool hasTransferredBinding = false;
    for (uint32_t index = 0; index < container->whiteholes.size(); ++index)
    {
      const Whitehole& binding = container->whiteholes[index];
      if (whiteholeDeclarationMatches(binding, plan.whiteholes[index]) == false)
      {
        return false;
      }
      if (whiteholeBindingResolved(binding))
      {
        if (whiteholeBindingHasExactLease(binding, owner) == false)
        {
          return false;
        }
        hasTransferredBinding = true;
      }
      else if (binding.hasAddress || binding.address.isNull() == false ||
               binding.sourcePort != 0 || binding.bindingNonce != 0)
      {
        return false;
      }
    }
    return hasTransferredBinding;
  }

  bool prepareSameMachineStatefulWhiteholeTransfer(
      ContainerView *predecessor,
      ContainerView *successor,
      bool successorOwnsPlacementReservation)
  {
    if (successor != nullptr && successorOwnsPlacementReservation)
    {
      reservedUnlaunchedStatefulWhiteholeTransfers.insert(successor);
    }

    if (predecessor == nullptr || successor == nullptr ||
        predecessor->applicationID != successor->applicationID || predecessor->deploymentID != successor->deploymentID ||
        predecessor->applicationID != plan.config.applicationID || predecessor->deploymentID != plan.config.deploymentID() ||
        predecessor->isStateful == false || successor->isStateful == false ||
        predecessor->shardGroup != successor->shardGroup || successor->whiteholes.empty() == false)
    {
      return false;
    }

    // There is no existing tuple to preserve.  Let an ordinary fresh binding
    // be created only when the predecessor had none.  That holds wherever the
    // successor lands, including a spare machine after the predecessor's
    // host was lost.
    if (predecessor->whiteholes.empty())
    {
      return true;
    }

    // A resolved source tuple belongs to its host; only a successor on that
    // same machine can carry it.
    if (predecessor->machine != successor->machine)
    {
      return false;
    }

    Vector<Whitehole> transferred = plan.whiteholes;
    Vector<bool> matched(plan.whiteholes.size(), false);
    const RoutableResourceLeaseOwner owner = routableResourceLeaseOwner();
    for (const Whitehole& binding : predecessor->whiteholes)
    {
      if (whiteholeBindingResolved(binding) == false || whiteholeBindingHasExactLease(binding, owner) == false)
      {
        return false;
      }
      bool found = false;
      for (uint32_t index = 0; index < plan.whiteholes.size(); ++index)
      {
        if (matched[index] == false && whiteholeDeclarationMatches(binding, plan.whiteholes[index]))
        {
          transferred[index] = binding;
          matched[index] = true;
          found = true;
          break;
        }
      }
      if (found == false)
      {
        return false;
      }
    }

    successor->whiteholes = std::move(transferred);
    if (statefulWhiteholeTransferMatchesPlan(successor) == false) return false;

    pendingStatefulWhiteholeTransfers.insert_or_assign(predecessor, successor);
    retainedStatefulWhiteholeTransfers.insert(successor);
    return true;
  }

  bool completeSameMachineStatefulWhiteholeTransfer(ContainerView *predecessor)
  {
    auto pending = pendingStatefulWhiteholeTransfers.find(predecessor);
    if (pending == pendingStatefulWhiteholeTransfers.end())
    {
      return false;
    }

    ContainerView *successor = pending->second;
    pendingStatefulWhiteholeTransfers.erase(pending);
    bool successorRetainsEveryPredecessorBinding = successor != nullptr;
    if (successorRetainsEveryPredecessorBinding)
    {
      for (const Whitehole& predecessorBinding : predecessor->whiteholes)
      {
        const bool retained = whiteholeBindingResolved(predecessorBinding) &&
          std::any_of(successor->whiteholes.begin(), successor->whiteholes.end(), [&](const Whitehole& successorBinding) {
            return whiteholeDeclarationMatches(predecessorBinding, successorBinding) &&
                   successorBinding.address.equals(predecessorBinding.address) &&
                   successorBinding.sourcePort == predecessorBinding.sourcePort &&
                   successorBinding.bindingNonce == predecessorBinding.bindingNonce;
          });
        if (retained == false)
        {
          successorRetainsEveryPredecessorBinding = false;
          break;
        }
      }
    }
    const bool valid = successor != nullptr && containers.contains(successor) &&
                       retainedStatefulWhiteholeTransfers.contains(successor) &&
                       successor->machine == predecessor->machine &&
                       successor->shardGroup == predecessor->shardGroup &&
                       successor->applicationID == predecessor->applicationID &&
                       successor->deploymentID == predecessor->deploymentID &&
                       successorRetainsEveryPredecessorBinding &&
                       statefulWhiteholeTransferMatchesPlan(successor);
    if (valid == false)
    {
      if (successor != nullptr)
      {
        retainedStatefulWhiteholeTransfers.erase(successor);
        rejectedStatefulWhiteholeTransfers.insert(successor);
      }
      return false;
    }
    return true;
  }

  // A same-machine stateful replacement is registered before its launch bundle
  // is admitted.  If that admission fails, it has never reached a Neuron, so
  // normal destruction would incorrectly send lifecycle work.  Retire only
  // that local view and release a transferred tuple if no canonical peer still
  // claims it.
  bool abandonUnlaunchedStatefulWhiteholeTransfer(ContainerView *container)
  {
    if (container == nullptr || thisBrain == nullptr || container->machine == nullptr ||
        container->state != ContainerState::planned || container->fragment != 0 ||
        containers.contains(container) == false ||
        (retainedStatefulWhiteholeTransfers.contains(container) == false &&
         rejectedStatefulWhiteholeTransfers.contains(container) == false &&
         reservedUnlaunchedStatefulWhiteholeTransfers.contains(container) == false))
    {
      return false;
    }

    for (auto transfer = pendingStatefulWhiteholeTransfers.begin();
         transfer != pendingStatefulWhiteholeTransfers.end();)
    {
      if (transfer->first == container || transfer->second == container)
      {
        transfer = pendingStatefulWhiteholeTransfers.erase(transfer);
      }
      else
      {
        ++transfer;
      }
    }
    retainedStatefulWhiteholeTransfers.erase(container);
    rejectedStatefulWhiteholeTransfers.erase(container);
    const bool releasePlacementReservation =
        reservedUnlaunchedStatefulWhiteholeTransfers.erase(container) > 0;
    waitingOnContainers.erase(container);

    for (const Whitehole& whitehole : container->whiteholes)
    {
      if (whiteholeBindingResolved(whitehole) == false)
      {
        continue;
      }
      bool claimedElsewhere = false;
      for (const auto& [uuid, candidate] : thisBrain->containers)
      {
        (void)uuid;
        // A destroying view still owns its switchboard binding until its
        // destruction acknowledgement reaches containerDestroyed().
        if (candidate == nullptr || candidate == container ||
            candidate->state == ContainerState::destroyed)
        {
          continue;
        }
        for (const Whitehole& candidateBinding : candidate->whiteholes)
        {
          if (candidateBinding.hasAddress && candidateBinding.address.equals(whitehole.address) &&
              candidateBinding.sourcePort == whitehole.sourcePort)
          {
            claimedElsewhere = true;
            break;
          }
        }
        if (claimedElsewhere)
        {
          break;
        }
      }
      if (claimedElsewhere)
      {
        continue;
      }
      Vector<RoutableResourceLeaseOwner> owners = {};
      for (const RoutableResourceLease& lease : thisBrain->routableResourceLeaseRuntimeState)
      {
        if (lease.kind == RoutableResourceLeaseKind::whiteholeAddressPort &&
            lease.address.equals(whitehole.address) && lease.sourcePort == whitehole.sourcePort &&
            routableResourceLeaseOwnersCompatible(lease.owner, routableResourceLeaseOwner()) &&
            std::find(owners.begin(), owners.end(), lease.owner) == owners.end())
        {
          owners.push_back(lease.owner);
        }
      }
      for (const RoutableResourceLeaseOwner& owner : owners)
      {
        releaseWhiteholeAddressPortLease(whitehole, owner);
      }
    }

    if (releasePlacementReservation)
    {
      const ApplicationConfig reserved = resourceConfigForContainer(container);
      releaseContainerPlacementCounts(container);
      prodigyCreditMachineScalarResources(container->machine, reserved, 1);
      prodigyReleaseContainerGPUs(container);
    }
    containers.erase(container);
    while (containersByShardGroup.eraseEntry(container->shardGroup, container))
    {
    }
    container->machine->removeContainerIndexEntry(container->deploymentID, container);
    auto canonical = thisBrain->containers.find(container->uuid);
    if (canonical != thisBrain->containers.end() && canonical->second == container)
    {
      thisBrain->containers.erase(canonical);
    }
    delete container;
    return true;
  }

  void abandonQueuedUnlaunchedStatefulWhiteholeTransfers(void)
  {
    Vector<DeploymentWork *> queued = toSchedule;
    for (DeploymentWork *work : queued)
    {
      if (work == nullptr)
      {
        continue;
      }
      ContainerView *container = work->getBase()->container;
      if (container == nullptr ||
          (retainedStatefulWhiteholeTransfers.contains(container) == false &&
           rejectedStatefulWhiteholeTransfers.contains(container) == false &&
           reservedUnlaunchedStatefulWhiteholeTransfers.contains(container) == false))
      {
        continue;
      }
      cancelDeploymentWork(work);
      (void)abandonUnlaunchedStatefulWhiteholeTransfer(container);
    }
  }

  void cancelStatefulWorkForContainer(ContainerView *container)
  {
    if (!container || !container->plannedWork) return;
    auto *meta = container->plannedWork; auto *work = meta->getBase();
    const bool current = meta == currentlyExecutingWork;
    cancelDeploymentWork(meta);
    // schedule() retains a suspended work object until its own continuation.
    // Detach only the cancelled view; its resume guard cannot dereference it.
    if (current) {
      if (work->container == container) work->container = nullptr;
      if (work->oldContainer == container) work->oldContainer = nullptr;
    }
  }

  // An unprojected fit need not construct four empty vectors per machine.
  static inline const MachineResourcesDelta noResourceDelta = {};

  static uint32_t nFitOnMachine(ApplicationDeployment *deployment, Machine *machine, uint32_t budget, const MachineResourcesDelta& deltas = noResourceDelta, const ApplicationConfig *configOverride = nullptr, bool providerClaim = false, bool reportExclusion = true)
  {
    if (deployment == nullptr || machine == nullptr)
    {
      return 0;
    }

    const ApplicationConfig& config = (configOverride ? *configOverride : deployment->plan.config);

    if (deployment->committedEligibleMachineUUIDs.empty() == false &&
        std::binary_search(deployment->committedEligibleMachineUUIDs.begin(),
                           deployment->committedEligibleMachineUUIDs.end(), machine->uuid) == false)
    {
      return 0;
    }

    if (prodigyMachineMeetsApplicationResourceCriteria(machine, config) == false)
    {
      if (reportExclusion) deployment->noteInternetBenchmarkExclusion(machine, config);
      return 0;
    }

    uint128_t requiredWormholeMachineUUID = 0;
    auto logWormholeReject = [&](const char *reason) -> uint32_t {
      if (deployment == nullptr || machine == nullptr || deployment->plan.wormholes.empty())
      {
        return 0;
      }

      String machineUUIDText = {};
      machineUUIDText.assignItoh(machine->uuid);
      String requiredUUIDText = {};
      requiredUUIDText.assignItoh(requiredWormholeMachineUUID);
      basics_log(
          "wormhole nFitOnMachine reject reason=%s deploymentID=%llu machineUUID=%s requiredMachineUUID=%s state=%d slug=%s private4=%u avail=%d/%d/%d/%d/%u budget=%u deltas=%d/%d/%d/%d/%u wormholes=%u\n",
          (reason ? reason : "unknown"),
          (unsigned long long)deployment->plan.config.deploymentID(),
          machineUUIDText.c_str(),
          requiredUUIDText.c_str(),
          int(machine->state),
          machine->slug.c_str(),
          unsigned(machine->private4),
          int(machine->nLogicalCores_available),
          int(machine->sharedCPUMillis_available),
          int(machine->memoryMB_available),
          int(machine->storageMB_available),
          unsigned(machine->availableGPUCount()),
          unsigned(budget),
          int(deltas.nLogicalCores),
          int(deltas.sharedCPUMillis),
          int(deltas.nMemoryMB),
          int(deltas.nStorageMB),
          unsigned(deltas.gpuMemoryMBs.size()),
          unsigned(deployment->plan.wormholes.size()));
      return 0;
    };

    if (const char* failure = registeredWormholePlacementRejection(deployment->plan, machine, requiredWormholeMachineUUID))
      return logWormholeReject(failure);

    uint128_t requiredWhiteholeMachineUUID = 0;
    auto logWhiteholeReject = [&](const char *reason) -> uint32_t {
      if (deployment == nullptr || machine == nullptr || deployment->plan.whiteholes.empty())
      {
        return 0;
      }

      String machineUUIDText = {};
      machineUUIDText.assignItoh(machine->uuid);
      String requiredUUIDText = {};
      requiredUUIDText.assignItoh(requiredWhiteholeMachineUUID);
      basics_log(
          "whitehole nFitOnMachine reject reason=%s deploymentID=%llu machineUUID=%s requiredMachineUUID=%s state=%d slug=%s private4=%u avail=%d/%d/%d/%d/%u budget=%u deltas=%d/%d/%d/%d/%u whiteholes=%u\n",
          (reason ? reason : "unknown"),
          (unsigned long long)deployment->plan.config.deploymentID(),
          machineUUIDText.c_str(),
          requiredUUIDText.c_str(),
          int(machine->state),
          machine->slug.c_str(),
          unsigned(machine->private4),
          int(machine->nLogicalCores_available),
          int(machine->sharedCPUMillis_available),
          int(machine->memoryMB_available),
          int(machine->storageMB_available),
          unsigned(machine->availableGPUCount()),
          unsigned(budget),
          int(deltas.nLogicalCores),
          int(deltas.sharedCPUMillis),
          int(deltas.nMemoryMB),
          int(deltas.nStorageMB),
          unsigned(deltas.gpuMemoryMBs.size()),
          unsigned(deployment->plan.whiteholes.size()));
      return 0;
    };

    for (const Whitehole& whiteholeTemplate : deployment->plan.whiteholes)
    {
      Whitehole resolvedWhitehole = whiteholeTemplate;
      uint128_t whiteholeMachineUUID = 0;
      if (resolveWhiteholeSourceAddressForScheduling(machine, resolvedWhitehole, &whiteholeMachineUUID) == false)
      {
        requiredWhiteholeMachineUUID = whiteholeMachineUUID;
        return logWhiteholeReject("whitehole-source-resolution");
      }

      if (requiredWhiteholeMachineUUID == 0 && whiteholeMachineUUID != 0)
      {
        requiredWhiteholeMachineUUID = whiteholeMachineUUID;
      }
    }

    // Dedicated cores and shared millicores come out of one pool: a planned
    // shared request shrinks the cores a dedicated container may take, and a
    // planned dedicated core shrinks the shared capacity by the overcommit
    // ratio. Adding each planned delta to its own pool alone let one pass
    // place both against the same free cores.
    const int64_t overcommitPermille = prodigyActiveSharedCPUOvercommitPermille();
    const int64_t sharedCommitted = int64_t(machine->sharedCPUMillisCommitted);
    const int64_t plannedShared = std::max<int64_t>(-sharedCommitted, -int64_t(deltas.sharedCPUMillis));
    const int64_t plannedSharedCores =
        int64_t(prodigyRoundUpDivideU64(uint64_t(sharedCommitted + plannedShared), uint64_t(overcommitPermille))) -
        int64_t(prodigyRoundUpDivideU64(uint64_t(sharedCommitted), uint64_t(overcommitPermille)));
    int64_t nCores = static_cast<int64_t>(machine->nLogicalCores_available) + static_cast<int64_t>(deltas.nLogicalCores) - plannedSharedCores;
    int64_t nSharedCPU = static_cast<int64_t>(machine->sharedCPUMillis_available) + static_cast<int64_t>(deltas.sharedCPUMillis) +
        static_cast<int64_t>(deltas.nLogicalCores) * overcommitPermille;
    int64_t nMemory = static_cast<int64_t>(machine->memoryMB_available) + static_cast<int64_t>(deltas.nMemoryMB);
    int64_t nStorage = static_cast<int64_t>(machine->storageMB_available) + static_cast<int64_t>(deltas.nStorageMB);
    Vector<uint32_t> availableGPUMemoryMBs = machine->availableGPUMemoryMBs;
    prodigyAppendGPUMemoryMBs(availableGPUMemoryMBs, deltas.gpuMemoryMBs);
    std::sort(availableGPUMemoryMBs.begin(), availableGPUMemoryMBs.end());

    uint32_t containerSlotBudget = machine->availableContainerSlotsForScheduling();
    if (containerSlotBudget == 0)
    {
      return logWhiteholeReject("container-slot-budget-exhausted");
    }

    if (budget > containerSlotBudget)
    {
      budget = containerSlotBudget;
    }

    uint64_t uCores = static_cast<uint64_t>(nCores > 0 ? nCores : 0);
    uint64_t uSharedCPU = static_cast<uint64_t>(nSharedCPU > 0 ? nSharedCPU : 0);
    uint64_t uMemory = static_cast<uint64_t>(nMemory > 0 ? nMemory : 0);
    uint64_t uStorage = static_cast<uint64_t>(nStorage > 0 ? nStorage : 0);

    // Only claims for a provisioning machine may estimate capacity. The
    // complete batch is checked against live pools before tickets resume.
    if (!providerClaim || machine->state != MachineState::deploying || machine->hasCurrentStorageInventory())
      budget = machine->storagePoolFit(config, budget, deltas.storageReserved);
    uint32_t fit = nFitOntoResources(deployment, uCores, uSharedCPU, uMemory, uStorage, availableGPUMemoryMBs, budget, &config);
    if (fit == 0 && deployment != nullptr && deployment->plan.whiteholes.empty() == false)
    {
      String machineUUIDText = {};
      machineUUIDText.assignItoh(machine->uuid);
      String requiredUUIDText = {};
      requiredUUIDText.assignItoh(requiredWhiteholeMachineUUID);
      basics_log(
          "whitehole nFitOnMachine reject reason=resource-budget deploymentID=%llu machineUUID=%s requiredMachineUUID=%s effectiveAvail=%llu/%llu/%llu/%llu/%llu required=%u/%u/%u/%u/%u budget=%u containerSlots=%u\n",
          (unsigned long long)deployment->plan.config.deploymentID(),
          machineUUIDText.c_str(),
          requiredUUIDText.c_str(),
          (unsigned long long)uCores,
          (unsigned long long)uSharedCPU,
          (unsigned long long)uMemory,
          (unsigned long long)uStorage,
          (unsigned long long)availableGPUMemoryMBs.size(),
          unsigned(config.nLogicalCores),
          unsigned(applicationRequestedCPUMillis(config)),
          unsigned(config.totalMemoryMB()),
          unsigned(config.totalStorageMB()),
          unsigned(applicationRequiredWholeGPUs(config)),
          unsigned(budget),
          unsigned(containerSlotBudget));
    }

    return fit;
  }

  static const char* registeredWormholePlacementRejection(const DeploymentPlan& plan, Machine *backend,
                                                          uint128_t& ingressOwner)
  {
    ingressOwner = 0;
    if (plan.wormholes.empty()) return nullptr;
    ProdigyRegisteredWormholePlacement ingress = {};
    if (!thisBrain || !prodigyResolveRegisteredWormholePlacement(
                         plan, thisBrain->brainConfig.distributableExternalSubnets, ingress))
      return "registered-routable-prefix-authority-invalid";
    ingressOwner = ingress.owner;
    if (!ingress.owner || ingress.owner == backend->uuid) return nullptr;
    if (!ingress.routed) return "registered-routable-prefix-machine-mismatch";
    Machine *owner = nullptr;
    for (Machine *candidate : thisBrain->machines)
    {
      if (!candidate || candidate->uuid != ingress.owner) continue;
      if (owner) return "registered-routable-prefix-owner-ambiguous";
      owner = candidate;
    }
    if (!prodigyMachineReadyForScheduling(owner)) return "registered-routable-prefix-owner-unavailable";
    if (!thisBrain->hasSwitchboardWormholeForwardingPath(owner, backend))
      return "registered-routable-prefix-forwarding-unavailable";
    return nullptr;
  }

  static bool machineSatisfiesExternalPlacementForDeployment(ApplicationDeployment *deployment, Machine *machine)
  {
    if (!deployment || !machine) return false;
    uint128_t ingressOwner = 0;
    if (registeredWormholePlacementRejection(deployment->plan, machine, ingressOwner)) return false;

    for (const Whitehole& whiteholeTemplate : deployment->plan.whiteholes)
    {
      Whitehole resolvedWhitehole = whiteholeTemplate;
      if (resolveWhiteholeSourceAddressForScheduling(machine, resolvedWhitehole, nullptr) == false)
      {
        return false;
      }
    }

    return true;
  }

  bool waitingOnCompactions = false; // if true, can't use this deployment in further compactions because it's blocked and won't be making progress on any work

  bytell_hash_map<ContainerView *, ContainerState> waitingOnContainers; // when creating or destroying, before we can make scheduling progress
  Vector<DeploymentWork *> toSchedule;
  DeploymentWork *currentlyExecutingWork = nullptr;

  bytell_hash_set<ContainerView *> containers;

  CompoundSuspension schedulingStack;
  bool consumingSchedulingExecution = false;
  CoroutineStack *retiredSchedulingExecution = nullptr;
  CoroutineStack *canaryStack = nullptr;

  ApplicationDeployment *previous = nullptr;
  ApplicationDeployment *next = nullptr;
  // A durable operator cancellation, not normal roll-forward, owns unlinking
  // this deployment and starting its specifically named successor.
  bool operatorCancellationOwnsTransition = false;
  // Routine stateful version change bookkeeping: each predecessor retires
  // behind the exact constructive successor launched for it.
  bytell_hash_map<uint128_t, uint128_t> routineStatefulRetirementSuccessors;
  uint128_t routineStatefulReadyWaiter = 0;
  bool routineStatefulSuccessorFailed = false;
  // Same-container updates (LifecycleOp::updateInPlace).  A member adopted
  // from the predecessor keeps everything needed to return it there until
  // its Neuron reports the outcome.  Members updated in place stay listed so
  // the next member waits for them to be healthy and runtime-ready.
  // The fields of one view that belong to the process serving in it: the
  // predecessor's until the Neuron stops that process, the successor's after.
  struct InPlaceServingSide {
    int32_t remainingSubscriberCapacity = 0;
    bytell_hash_map<uint64_t, Subscription> subscriptions;
    bytell_hash_map<uint64_t, Advertisement> advertisements;
    bytell_hash_set<uint16_t> advertisingOnPorts;
    Vector<Wormhole> wormholes;
    ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;
    StatefulTopology explicitStatefulTopology;
    bool hasCredentialBundle = false;
    CredentialBundle credentialBundle;
    uint16_t runtimeLogicalCores = 0;
    uint32_t runtimeMemoryMB = 0;
    uint32_t runtimeStorageMB = 0;

    void capture(const ContainerView *container)
    {
      remainingSubscriberCapacity = container->remainingSubscriberCapacity;
      subscriptions = container->subscriptions;
      advertisements = container->advertisements;
      advertisingOnPorts = container->advertisingOnPorts;
      wormholes = container->wormholes;
      networkAccess = container->networkAccess;
      explicitStatefulTopology = container->explicitStatefulTopology;
      hasCredentialBundle = container->hasCredentialBundle;
      credentialBundle = container->credentialBundle;
      runtimeLogicalCores = container->runtime_nLogicalCores;
      runtimeMemoryMB = container->runtime_memoryMB;
      runtimeStorageMB = container->runtime_storageMB;
    }

    void apply(ContainerView *container) const
    {
      container->remainingSubscriberCapacity = remainingSubscriberCapacity;
      container->subscriptions = subscriptions;
      container->advertisements = advertisements;
      container->advertisingOnPorts = advertisingOnPorts;
      container->wormholes = wormholes;
      container->networkAccess = networkAccess;
      container->explicitStatefulTopology = explicitStatefulTopology;
      container->hasCredentialBundle = hasCredentialBundle;
      container->credentialBundle = credentialBundle;
      container->runtime_nLogicalCores = runtimeLogicalCores;
      container->runtime_memoryMB = runtimeMemoryMB;
      container->runtime_storageMB = runtimeStorageMB;
    }
  };
  struct InPlaceAdoption {
    uint128_t reservedUpgradeMachine = 0;
    uint64_t predecessorDeploymentID = 0;
    ApplicationConfig predecessorConfig;
    bool runtimeReady = false;
    InPlaceServingSide predecessor;
    InPlaceServingSide successor;
    // The Neuron reported `stopping`: the successor's services are declared
    // on the view and the predecessor's have left the mesh.
    bool servicesSwapped = false;
    // The exact command, kept to ask the Neuron again after a lost outcome.
    // During a rollback it is the command that returns the predecessor.
    String bootstrap;
    int64_t lastIssuedAtMs = 0;
    uint32_t reissues = 0;
    // pending: the Neuron has not reported the outcome.  applied: the new
    // binary runs and must be healthy and runtime ready by healthDueMs.
    // rollingBack: it was not, and the predecessor is being swapped back
    // into the same container.
    enum class Phase : uint8_t { pending, applied, rollingBack };
    Phase phase = Phase::pending;
    int64_t healthDueMs = 0;
    // The rollback's own `stopping` notice withdrew the successor's services.
    bool rollbackServicesSwapped = false;
    // Why the member is being rolled back; every later outcome names it.
    String haltReason;
  };
  bytell_hash_map<uint128_t, InPlaceAdoption> inPlaceAdoptions;
  // A member rolled back to the predecessor in its own container, until its
  // old binary is healthy and runtime ready again (or that deadline fails
  // the rollback by name).  Owned by the successor that rolled it back.
  struct InPlaceRollback {
    uint64_t predecessorDeploymentID = 0;
    int64_t healthDueMs = 0;
    String haltReason;
  };
  bytell_hash_map<uint128_t, InPlaceRollback> inPlaceRollbacks;
  bytell_hash_set<uint128_t> inPlaceUpdatedMembers;
  // Set while the executor itself queues an update, so an immediate refusal
  // does not resume the executor from inside its own step.
  bool inPlaceUpdateQueueing = false;
  // A Brain that took over mid-rollout resumes an interrupted same-container
  // update with that member before any other.
  uint128_t inPlaceRecoveredFirstMember = 0;
  // Why the rollout is waiting rather than taking the next member down;
  // empty when it is not held.  Reported, never persisted.
  String inPlaceRolloutHold;
  // Stateful members waiting for a machine free of their shard group's live
  // members: which group blocks, how many such machines the wait needs, and
  // the reason as reported. Announced once per blocked episode.
  uint32_t separationBlockedShardGroup = UINT32_MAX;
  uint32_t separationMachinesNeeded = 0;
  String separationRolloutHold;
  bool inPlaceRolloutHeldForNeuronVersions = false;
  // Bounds every wait for a Neuron outcome; see inPlaceUpdateOutcomeDeadlineExpired.
  TimeoutPacket inPlaceUpdateOutcomeTimer;
  static inline int64_t inPlaceUpdateOutcomeDeadlineOverrideMs = 0;
  // Bounds the wait for an updated member, and for a rolled-back one, to be
  // healthy and runtime ready; see inPlaceHealthDeadlineExpired.
  TimeoutPacket inPlaceHealthTimer;
  // How long past msTilHealthy the Brain waits for a live process before it
  // judges it: an updated or rolled-back member, or a launch it awaits.
  static constexpr int64_t healthGraceMs = 60'000;
  static inline int64_t inPlaceHealthDeadlineOverrideMs = 0;
  // The authority record carries the absolute expiry; this timer is local to
  // the current master and is rebuilt from recovered inventory on promotion.
  TimeoutPacket lateLaunchHealthTimer;
  // A promoted master has no record of a launch still inside msTilHealthy,
  // nor of a first hold its predecessor had not yet replicated.  It awaits
  // each such launch of an incomplete head deployment from the takeover:
  // msTilHealthy later it holds the launch for the full grace as if its
  // Neuron had reported the deadline.  Local to this master; the expiry by
  // container UUID.
  bytell_hash_map<uint128_t, int64_t> promotionAwaitedLaunches;


  DeploymentPlan plan;

  // Vertical autoscale is an in-place resource modifier over a stable deployment identity.
  // Keep signed deltas relative to the plan's durable floor (its submitted
  // request) so every master scales back down to the same place.
  bool verticalResourceBaseInitialized = false;
  uint32_t verticalResourceBase_nLogicalCores = 0;
  uint32_t verticalResourceBase_memoryMB = 0;
  uint32_t verticalResourceBase_storageMB = 0;
  int32_t verticalAdjustment_nLogicalCores = 0;
  int32_t verticalAdjustment_memoryMB = 0;
  int32_t verticalAdjustment_storageMB = 0;
  bool statefulWorkerTopologyUpgradePending = false;
  StatefulWorkerTopologyUpgradePhase statefulWorkerTopologyUpgradePhase = StatefulWorkerTopologyUpgradePhase::none;
  uint64_t statefulWorkerTopologyUpgradeOperationID = 0;
  uint32_t statefulWorkerTopologyUpgradeSourceWorkerCount = 0;
  uint32_t statefulWorkerTopologyUpgradeTargetWorkerCount = 0;
  uint32_t statefulWorkerTopologyUpgradeSourceEpoch = 0;
  uint32_t statefulWorkerTopologyUpgradeTargetEpoch = 0;
  uint16_t statefulWorkerTopologyUpgradeTargetLogicalCores = 0;
  uint32_t statefulWorkerTopologyUpgradeTargetMemoryMB = 0;
  uint32_t statefulWorkerTopologyUpgradeTargetStorageMB = 0;
  int64_t statefulWorkerTopologyUpgradePhaseChangedAtMs = 0;
  // Green bootstrap progress, sampled at each stall check: the last time any
  // count rose or a green member's recovery advanced, the counts then seen,
  // and, once nothing advanced for a whole stall window, what is missing.
  int64_t statefulWorkerTopologyGreenLastAdvanceMs = 0;
  uint32_t statefulWorkerTopologyGreenSeenObserved = 0;
  uint32_t statefulWorkerTopologyGreenSeenReady = 0;
  uint32_t statefulWorkerTopologyGreenSeenBarrier = 0;
  String statefulWorkerTopologyGreenBootstrapStall;
  bytell_hash_set<uint32_t> statefulWorkerTopologyLockedShardGroups;
  uint16_t deferredStatefulTargetLogicalCores = 0;
  uint32_t deferredStatefulTargetMemoryMB = 0;
  uint32_t deferredStatefulTargetStorageMB = 0;
  int64_t statefulDeferredScaleIntentUpdatedAtMs = 0;

  uint32_t nCrashes = 0;
  // Served-deployment replacements since any member last reported healthy,
  // and the master's own backoff once they pause.  A promoted master starts
  // the backoff again from its first step.
  uint32_t servedReplacementsWithoutHealth = 0;
  uint32_t servedReplacementBackoffStep = 0;
  TimeoutPacket servedReplacementTimer;
  static constexpr int64_t servedReplacementBackoffMinimumMs = 1'000;
  static constexpr int64_t servedReplacementBackoffMaximumMs = 300'000;

  // The first pause is the plan's health deadline (at least a second); each
  // further pause doubles it, up to five minutes.
  int64_t servedReplacementBackoffMs(uint32_t step) const
  {
    int64_t delayMs = std::max<int64_t>(plan.config.msTilHealthy, servedReplacementBackoffMinimumMs);
    for (uint32_t i = 0; i < step && delayMs < servedReplacementBackoffMaximumMs; ++i) delayMs *= 2;
    return std::min(delayMs, servedReplacementBackoffMaximumMs);
  }

  void cancelServedReplacementBackoff(void)
  {
    if (!servedReplacementTimer.isLive()) return;
    if (Ring::getRingFD() > 0) Ring::queueCancelTimeout(&servedReplacementTimer);
    servedReplacementTimer.clear();
  }

  void pauseServedReplacement(void)
  {
    if (servedReplacementTimer.isLive()) return;
    const int64_t delayMs = servedReplacementBackoffMs(servedReplacementBackoffStep);
    servedReplacementBackoffStep += 1;
    servedReplacementTimer.setTimeoutMs(uint64_t(delayMs));
    servedReplacementTimer.dispatcher = this;
    servedReplacementTimer.flags = uint64_t(DeploymentTimeoutFlags::servedReplacementBackoff);
    Ring::queueTimeout(&servedReplacementTimer);
    const uint32_t missing = nTarget() > nDeployed() ? nTarget() - nDeployed() : 0;
    String message = {};
    message.snprintf<"{itoa} of {itoa} members missing: {itoa} replacements with none healthy since; the next replacement attempt is in {itoa} ms"_ctv>(
        uint64_t(missing), uint64_t(nTarget()), uint64_t(servedReplacementsWithoutHealth), uint64_t(delayMs));
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
  }

  // One more attempt per missing slot; failing again pauses for longer.
  void servedReplacementBackoffExpired(void)
  {
    if (state == DeploymentState::failed || state == DeploymentState::decommissioning || next != nullptr ||
        nDeployed() >= nTarget() || thisBrain == nullptr || !thisBrain->canControlNeurons()) return;
    architect(nullptr, false, false, false);
    if (toSchedule.empty()) return;
    if (state == DeploymentState::none || state == DeploymentState::running)
    {
      state = DeploymentState::deploying;
      stateChangedAtMs = Time::now<TimeResolution::ms>();
    }
    schedule(nullptr);
  }

  bytell_hash_map<Machine *, uint32_t> countPerMachine;
  bytell_hash_map<Rack *, uint32_t> countPerRack;

  // Keep cluster report payloads bounded and serialization-safe.
  constexpr static uint32_t maxFailureReports = 64;

  Vector<FailureReport> failureReports;

  // stateful
  uint32_t nShardGroups = 0;
  bytell_hash_subset<uint32_t, ContainerView *> containersByShardGroup;
  bytell_hash_subset<uint32_t, Rack *> racksByShardGroup;

  bool deployingNewShardGroup = false;
  // When the current held stateful grow step was first held; 0 when none is held.
  int64_t statefulShardGrowthHeldSinceMs = 0;

  // end of stateful

  DeploymentState state = DeploymentState::none;
  int64_t stateChangedAtMs = 0;

  // we wait on...
  // 1) new machines so that we can schedule more containers
  // 2) canaries to surive or die over their assigned lifetime
  //			* this we could interrupt... we could just outright kill the canaries. doesn't make any sense to wait for them to deploy fully after either.
  // 3) on containers to be created or destroyed in order to continue making scheduling progress
  // 4) on other deployments to complete compactions for us

  void armShardGroupReadyWhenNewestHealthy(void)
  {
    if (!plan.isStateful || !deployingNewShardGroup || !nShardGroups || !newestShardGroupIsHealthy()) return;
    // Removing these subscriptions authorizes data deletion. Give clients
    // a full grace period after the new group's last healthy transition.
    // Ring supersedes the old ticket if a recovering target restarts it.
    shardTimer.setTimeoutSeconds(15);
    shardTimer.dispatcher = this;
    shardTimer.flags = uint64_t(DeploymentTimeoutFlags::shardGroupReady);
    Ring::queueTimeout(&shardTimer);
  }

  // A member of group N subscribes to the sharding and cousin roles of every
  // prior group until the cull.
  bool statefulPriorGroupService(const ContainerView *container, uint64_t service) const
  {
    if (container == nullptr || !container->isStateful || service == 0) return false;
    for (uint32_t group = 0; group < container->shardGroup; ++group)
    {
      const StatefulMeshRoles roles = statefulMeshRolesForShardGroup(group);
      if (service == roles.sharding || service == roles.cousin) return true;
    }
    return false;
  }

  // A member has served once it reported healthy. A growth recipient reports
  // healthy only when its copy is complete, and from that report on its own
  // seeding subscription starts at scheduled, in the Brain's plan and in the
  // Neuron's. A member launched by older code without that subscription has
  // served if it is restored healthy or ready.
  bool statefulMemberServed(const ContainerView *container, ContainerState restoredState, bool restoredReady) const
  {
    const uint64_t seeding = container->effectiveStatefulMeshRoles(plan).seeding;
    if (auto it = container->subscriptions.find(seeding); seeding != 0 && it != container->subscriptions.end())
      return it->second.startAt == ContainerState::scheduled;
    return restoredState == ContainerState::healthy || restoredReady;
  }

  // Restores a member's shard-growth state from a recorded plan: the
  // follower's replicated plan or the Neuron's upload. A served member keeps
  // no prior group's sharding or cousin subscription: its copy is complete,
  // and a relaunch must not subscribe again and undo the cull that told the
  // prior groups the copy is over. The Neuron's plan still carries those
  // entries after the cull, so they are dropped here, before the caller
  // enters the plan into the mesh. Pairings the member still holds are
  // restored by the caller, so a cull the previous master never ran still
  // reaches the prior groups. Growth was never culled, and is resumed, when
  // a newest-group member that has not served holds such a subscription or
  // any member of that group still holds such a pairing.
  void restoreShardGrowthSubscriptions(ContainerView *container, const ContainerPlan& recorded,
                                       ContainerState restoredState, bool restoredReady)
  {
    if (!plan.isStateful || container == nullptr || !container->isStateful) return;
    const bool served = statefulMemberServed(container, restoredState, restoredReady);
    Vector<uint64_t> prior = {};
    for (const auto& [service, subscription] : container->subscriptions)
    {
      (void)subscription;
      if (statefulPriorGroupService(container, service)) prior.push_back(service);
    }
    bool paired = false;
    for (const auto& [service, pairings] : recorded.subscriptionPairings.map)
    {
      if (!pairings.empty() && statefulPriorGroupService(container, service)) paired = true;
    }
    if (served)
    {
      for (uint64_t service : prior) container->subscriptions.erase(service);
    }
    if (nShardGroups < 2 || container->shardGroup != nShardGroups - 1) return;
    if ((prior.empty() == false && !served) || paired)
    {
      deployingNewShardGroup = true;
      armShardGroupReadyWhenNewestHealthy();
    }
  }

  void cullShardingServices(void)
  {
    // The authority may report completion repeatedly. Only the transition
    // invalidates pre-growth measurements, for every plan. It never consumes
    // a scaler tick.
    if (deployingNewShardGroup) lastShardGrowthObservationMs = Time::now<TimeResolution::ms>();
    deployingNewShardGroup = false;

    for (ContainerView *container : containersByShardGroup[nShardGroups - 1]) // must be the most recent shard group
    {
      for (uint32_t shardGroup = 0; shardGroup < (nShardGroups - 1); ++shardGroup)
      {
        StatefulMeshRoles roles = statefulMeshRolesForShardGroup(shardGroup);

        // cull sharding service pairings (this is the signal to delete the sharded data!!!!!!)
        thisBrain->mesh->stopSubscription(roles.sharding, container, SubscriptionNature::all, true);
        thisBrain->mesh->stopSubscription(roles.cousin, container, SubscriptionNature::all, true);
        // The withdrawal is final: no relaunch or restore may subscribe again.
        container->subscriptions.erase(roles.sharding);
        container->subscriptions.erase(roles.cousin);
      }
      thisBrain->replicateContainerRuntimeStateToFollowers(container);
    }

    dispatchDeferredStatefulScaleIntent();
  }

  // Health here is the acknowledged ContainerState::healthy that nHealthy
  // counts and that gates serving pairings.
  bool shardGroupIsHealthy(uint32_t group, uint32_t *healthy = nullptr, uint32_t *required = nullptr)
  {
    const uint32_t want = desiredReplicaCountForShardGroup(group);
    const auto& members = containersByShardGroup[group];
    const uint32_t have = uint32_t(std::count_if(members.begin(), members.end(), [](const ContainerView *member) {
      return member && member->state == ContainerState::healthy;
    }));
    if (healthy) *healthy = have;
    if (required) *required = want;
    return want && members.size() >= want && have == members.size();
  }

  bool newestShardGroupIsHealthy()
  {
    if (!nShardGroups) return false;
    return shardGroupIsHealthy(nShardGroups - 1);
  }

  // Stateful horizontal growth adds one shard group at a time: the next group
  // is admitted only once the previous one has finished its handoff and every
  // member of every existing group is healthy. reason names what holds it.
  bool statefulShardGroupGrowthReady(String *reason = nullptr)
  {
    if (deployingNewShardGroup)
    {
      if (reason)
      {
        const uint32_t newest = nShardGroups ? nShardGroups - 1 : 0u;
        uint32_t healthy = 0, required = 0;
        (void)shardGroupIsHealthy(newest, &healthy, &required);
        reason->snprintf<"shard group {itoa} is taking over its shard with {itoa} of {itoa} members healthy"_ctv>(newest, healthy, required);
      }
      return false;
    }
    if (statefulWorkerTopologyUpgradePendingForAnyShardGroup())
    {
      if (reason && statefulWorkerTopologyUpgradePhase == StatefulWorkerTopologyUpgradePhase::greenBootstrap)
      {
        // Cutover waits on every green member's own cutover barrier, with no
        // deadline (a seed may take as long as the data needs). Say which
        // part is missing, so a member that never publishes it is visible.
        uint32_t expected = 0, observed = 0, ready = 0, barrier = 0;
        statefulWorkerTopologyGreenBootstrapCounts(expected, observed, ready, barrier);
        reason->snprintf<"a worker topology upgrade is in progress: {itoa} of {itoa} green members launched, {itoa} healthy and runtime-ready, {itoa} reporting the cutover barrier"_ctv>(
            observed, expected, ready, barrier);
      }
      else if (reason) reason->assign("a worker topology upgrade is in progress"_ctv);
      return false;
    }
    if (!waitingOnContainers.empty() || !toSchedule.empty())
    {
      if (reason) reason->snprintf<"{itoa} containers are still being scheduled"_ctv>(uint32_t(waitingOnContainers.size() + toSchedule.size()));
      return false;
    }
    for (uint32_t group = 0; group < nShardGroups; ++group)
    {
      uint32_t healthy = 0, required = 0;
      if (shardGroupIsHealthy(group, &healthy, &required)) continue;
      if (reason) reason->snprintf<"shard group {itoa} has {itoa} of {itoa} members healthy"_ctv>(group, healthy, required);
      return false;
    }
    return true;
  }

  // A required worker topology upgrade that is not armed is reported on every
  // evaluation with its current reason and how long arming has been declined,
  // so a permanent pending or shortfall shows as a stall with an age. The
  // operator gets one progress message per distinct reason.
  String statefulTopologyArmDeclinedReason = {};
  int64_t statefulTopologyArmDeclinedSinceMs = 0;
  int64_t statefulTopologyArmDeclinedAtMs = 0;
  static constexpr int64_t statefulTopologyArmDeclinedRunGapMs = 600'000;

  void reportStatefulTopologyArmDeclined(const String& reason, uint32_t targetCores, int64_t nowMs)
  {
    // A decline after a long quiet gap starts a new run: the upgrade was not
    // required in between.
    if (statefulTopologyArmDeclinedSinceMs == 0 || nowMs - statefulTopologyArmDeclinedAtMs > statefulTopologyArmDeclinedRunGapMs)
    {
      statefulTopologyArmDeclinedSinceMs = nowMs;
      statefulTopologyArmDeclinedReason.clear();
    }
    statefulTopologyArmDeclinedAtMs = nowMs;
    const int64_t declinedSeconds = (nowMs - statefulTopologyArmDeclinedSinceMs) / 1000;
    String name;
    name.snprintf<"stateful.topologyArmDeclined: {}"_ctv>(reason);
    lastScalerStates.emplace_back(name, double(declinedSeconds), nowMs);
    if (statefulTopologyArmDeclinedReason == reason) return;
    statefulTopologyArmDeclinedReason.assign(reason);
    String message;
    message.snprintf<"a worker topology upgrade to {itoa} cores is required but not armed ({itoa}s so far): {}"_ctv>(
        targetCores, uint64_t(declinedSeconds), reason);
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
  }

  void clearStatefulTopologyArmDeclined(void)
  {
    statefulTopologyArmDeclinedReason.clear();
    statefulTopologyArmDeclinedSinceMs = 0;
    statefulTopologyArmDeclinedAtMs = 0;
  }

  // Report a fired grow step that growth is not ready to admit. Nothing is
  // stored: once the hold clears, the next tick admits one group only if the
  // scaler still fires against the metric window of that moment.
  void holdStatefulShardGroupGrowth(String& reason, int64_t nowMs)
  {
    if (statefulShardGrowthHeldSinceMs == 0) statefulShardGrowthHeldSinceMs = nowMs;
    const int64_t heldSeconds = (nowMs - statefulShardGrowthHeldSinceMs) / 1000;
    String name;
    name.snprintf<"stateful.shardGrowthHeld: {}"_ctv>(reason);
    lastScalerStates.emplace_back(name, double(heldSeconds), nowMs);
    String message;
    message.snprintf<"shard group {itoa} growth held for {itoa}s: {}"_ctv>(nShardGroups, uint64_t(heldSeconds), reason);
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
    autoscaleTrace("autoscale shardGrowthHeld deploymentID=%llu shardGroups=%u heldSeconds=%lld reason=%s\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nShardGroups),
                   (long long)heldSeconds,
                   reason.c_str());
  }

  void dispatchTimeout(TimeoutPacket *packet)
  {
    switch (DeploymentTimeoutFlags(packet->flags))
    {
      case DeploymentTimeoutFlags::canariesMinimumLifetime:
        {
          canaryTimerExpired();
          break;
        }
      case DeploymentTimeoutFlags::shardGroupReady:
        {
          // Do not release old data if any member has lost health while the
          // grace period was running.
          if (deployingNewShardGroup == false || newestShardGroupIsHealthy() == false)
          {
            break;
          }

          cullShardingServices();
          break;
        }
      case DeploymentTimeoutFlags::autoscale:
        {
          loadStress(Time::now<TimeResolution::ms>());
          break;
        }
      case DeploymentTimeoutFlags::statefulTopologyRollbackWindow:
        {
          statefulWorkerTopologyUpgradeRollbackWindowExpired();
          break;
        }
      case DeploymentTimeoutFlags::statefulTopologyGreenBootstrapStall:
        {
          statefulWorkerTopologyGreenBootstrapTimer.clear();
          checkStatefulWorkerTopologyGreenBootstrapProgress(Time::now<TimeResolution::ms>());
          break;
        }
      case DeploymentTimeoutFlags::inPlaceUpdateOutcomeDeadline:
        {
          // Expired: no longer queued, so the next deadline queues it again.
          inPlaceUpdateOutcomeTimer.clear();
          inPlaceUpdateOutcomeDeadlineExpired();
          break;
        }
      case DeploymentTimeoutFlags::inPlaceHealthDeadline:
        {
          inPlaceHealthTimer.clear();
          inPlaceHealthDeadlineExpired();
          break;
        }
      case DeploymentTimeoutFlags::lateLaunchHealthDeadline:
        {
          lateLaunchHealthTimer.clear();
          lateLaunchHealthDeadlineExpired();
          break;
        }
      case DeploymentTimeoutFlags::servedReplacementBackoff:
        {
          servedReplacementTimer.clear();
          servedReplacementBackoffExpired();
          break;
        }
    }
  }

  // A machine that has merely gone missing has not been declared failed. A
  // stateful member there owns local storage, so it is held in place as a
  // restarting member: it stops being healthy and its subscribers are told it
  // is gone, but its UUID, placement and storage stay with that machine. When
  // the machine returns, the Brain's state upload replays the member and the
  // Neuron cold-restarts it on the same storage. Only the declared failure
  // bound (hard-reboot watchdog -> hardwareFailure -> durable retirement)
  // replaces it, through the ordinary failed-machine drain.
  //
  // Returns the UUIDs on this machine that are not held (not-yet-running or
  // retiring members, or any member of a deployment being replaced); the
  // caller drains those exactly as before.
  void holdStatefulMembersThroughMachineOutage(Machine *machine, bytell_hash_set<uint128_t>& drainNow)
  {
    drainNow.clear();
    if (machine == nullptr)
    {
      return;
    }
    auto binIt = machine->containersByDeploymentID.find(plan.config.deploymentID());
    if (binIt == machine->containersByDeploymentID.end())
    {
      return;
    }
    Vector<ContainerView *> members;
    for (ContainerView *container : binIt->second) members.push_back(container);
    for (ContainerView *container : members)
    {
      if (container == nullptr) continue;
      const bool holdable = plan.isStateful && isDecommissioning() == false &&
          containers.contains(container) && container->deploymentID == plan.config.deploymentID() &&
          (container->state == ContainerState::healthy || container->state == ContainerState::crashedRestarting);
      if (holdable == false)
      {
        drainNow.insert(container->uuid);
        continue;
      }
      if (container->state == ContainerState::healthy)
      {
        switch (container->lifetime)
        {
          case ApplicationLifetime::canary: if (nHealthyCanary > 0) nHealthyCanary -= 1; break;
          case ApplicationLifetime::base: if (nHealthyBase > 0) nHealthyBase -= 1; break;
          case ApplicationLifetime::surge: if (nHealthySurge > 0) nHealthySurge -= 1; break;
        }
      }
      if (containerUsesStatefulWorkerTopologyUpgradeTarget(container))
      {
        rollbackStatefulWorkerTopologyUpgradeCutover();
      }
      basics_log("hold stateful member through machine outage deploymentID=%llu uuid=%llu machinePrivate4=%u state=%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 (unsigned long long)container->uuid,
                 unsigned(machine->private4),
                 unsigned(container->state));
      container->state = ContainerState::crashedRestarting;
      // Its subscribers learn the endpoint is gone; the same endpoint is
      // reactivated when the member restarts healthy on its machine.
      container->deactivateActivePeerSubscriptionsForRestart();
      container->runtimeReady = false;
      container->clearStatefulTopologyCutoverBarrier();
    }
  }

  // it will first check which deployments were running on that machine
  // there must be some that were not marked for destruction, otherwise this function would've never been called
  void drainMachine(Machine *machine, bool failed, bool scheduledHealthyWaitersOnly = false,
                    const bytell_hash_set<uint128_t> *missingContainerUUIDs = nullptr)
  {
    Vector<ContainerView *> containersToRedeploy;
    Vector<ContainerView *> skippedScheduledContainers;
    Vector<ContainerView *> drainedContainers;
    bytell_hash_set<ContainerView *> seenContainers;

    if (scheduledHealthyWaitersOnly)
    {
      for (const auto& [container, waitState] : waitingOnContainers)
      {
        if (waitState == ContainerState::healthy
            && container != nullptr
            && container->state == ContainerState::scheduled
            && container->machine != nullptr
            && prodigyMachinesShareIdentity(*container->machine, *machine))
        {
          machine->upsertContainerIndexEntry(plan.config.deploymentID(), container);
        }
      }
    }

    auto binIt = machine->containersByDeploymentID.find(plan.config.deploymentID());
    if (binIt == machine->containersByDeploymentID.end())
    {
      co_return;
    }

    auto& bin = binIt->second;
    basics_log("drainMachine deploymentID=%llu machinePrivate4=%u failed=%d binSize=%llu\n",
               (unsigned long long)plan.config.deploymentID(),
               machine->private4,
               int(failed),
               (unsigned long long)bin.size());

    // Detach the selected index entries before any callback can destroy a
    // container. Container destruction removes its machine index entry and can
    // erase this deployment's now-empty outer bin, invalidating bin/it.
    for (auto it = bin.begin(); it != bin.end();)
    {
      ContainerView *container = *it;
      // An authenticated inventory can prove only a subset absent. Reuse the
      // failed-machine lifecycle without draining its reported live owners.
      if (missingContainerUUIDs != nullptr &&
          (container == nullptr || !missingContainerUUIDs->contains(container->uuid)))
      {
        ++it;
        continue;
      }
      if (scheduledHealthyWaitersOnly)
      {
        if (container == nullptr)
        {
          it = bin.erase(it);
          continue;
        }

        auto waitingIt = waitingOnContainers.find(container);
        if (container->state != ContainerState::scheduled || waitingIt == waitingOnContainers.end() || waitingIt->second != ContainerState::healthy)
        {
          ++it;
          continue;
        }
      }

      it = bin.erase(it);
      drainedContainers.push_back(container);
    }

    // No iterator or reference into containersByDeploymentID survives into
    // lifecycle work below; callbacks may now safely change sibling indexes.
    for (ContainerView *container : drainedContainers)
    {
      if (container == nullptr)
      {
        continue;
      }

      if (seenContainers.contains(container))
      {
        continue;
      }
      seenContainers.insert(container);

      // Ignore stale machine index pointers that are no longer part of this
      // deployment's canonical container set.
      if (containers.contains(container) == false)
      {
        continue;
      }

      if (failed) container->runtimeReady = false;

      switch (container->state)
      {
        case ContainerState::planned:
        case ContainerState::scheduled:
        case ContainerState::crashedRestarting:
        case ContainerState::healthy:
          {
            if (failed == false && container->state == ContainerState::scheduled)
            {
              basics_log("drainMachine skip-scheduled-live-redeploy deploymentID=%llu appID=%u uuid=%llu machinePrivate4=%u waitingOnContainers=%llu toSchedule=%llu\n",
                         (unsigned long long)plan.config.deploymentID(),
                         unsigned(plan.config.applicationID),
                         (unsigned long long)container->uuid,
                         unsigned(machine->private4),
                         (unsigned long long)waitingOnContainers.size(),
                         (unsigned long long)toSchedule.size());
              skippedScheduledContainers.push_back(container);
              break;
            }

            if (isDecommissioning()) // this means the new head is actively or waiting to transitioning to itself
            {
              if (failed)
              {
                if (container->state == ContainerState::healthy)
                {
                  switch (container->lifetime)
                  {
                    case ApplicationLifetime::canary:
                      {
                        if (nHealthyCanary > 0)
                        {
                          nHealthyCanary -= 1;
                        }
                        break;
                      }
                    case ApplicationLifetime::base:
                      {
                        if (nHealthyBase > 0)
                        {
                          nHealthyBase -= 1;
                        }
                        break;
                      }
                    case ApplicationLifetime::surge:
                      {
                        if (nHealthySurge > 0)
                        {
                          nHealthySurge -= 1;
                        }
                        break;
                      }
                  }
                }

                destructContainer(container);
                containerDestroyed(container); // container object is destroyed here
              }
              else
              {
                // the master will destroy them soon, let that play out... don't move these
              }
            }
            else
            {
              if (failed && container->state == ContainerState::healthy)
              {
                switch (container->lifetime)
                {
                  case ApplicationLifetime::canary:
                    {
                      if (nHealthyCanary > 0)
                      {
                        nHealthyCanary -= 1;
                      }
                      break;
                    }
                  case ApplicationLifetime::base:
                    {
                      if (nHealthyBase > 0)
                      {
                        nHealthyBase -= 1;
                      }
                      break;
                    }
                  case ApplicationLifetime::surge:
                    {
                      if (nHealthySurge > 0)
                      {
                        nHealthySurge -= 1;
                      }
                      break;
                    }
                }
              }

              if (container->plannedWork) // aka ContainerState::planned + could be LifecycleOp::construct or LifecycleOp::replaceOnMachine
              {
                WorkBase *work = container->plannedWork->getBase();

                switch (work->lifecycle)
                {
                  case LifecycleOp::construct: // only construct has linked work to manage
                    {
                      if (DeploymentWork *linkedMeta = work->prev ?: work->next; linkedMeta)
                      {
                        WorkBase *linkedWork = linkedMeta->getBase();

                        if (failed == false || linkedWork->machine != machine)
                        {
                          // if there is a linked deletion, it's either a previous deployment.... or a compaction so we're being moved to a new machine.. or maybe we were draining a machine
                          // either way both are run on this deployment queue

                          // if the linked deletion is not on this machine, then we need to remove it from its deployment queue
                          // then we'll reschedule it once we reschedule the construction onto a new machine
                          toSchedule.erase(linkedMeta);
                        }
                        else // failed + linked deletion is on this machine
                        {
                          // it could be another deployment that might not run until after we do
                          // so just clear all links. we were run first... otherwise links would've been destroyed.

                          linkedWork->prev = nullptr;
                          linkedWork->next = nullptr;

                          work->prev = nullptr;
                          work->next = nullptr;
                        }
                      }
                    }
                  case LifecycleOp::replaceOnMachine:
                  case LifecycleOp::updateInPlace: // only on the predecessor member, which the executor revalidates
                    {
                      if (failed)
                      {
                        // in spinStateful we transform it into a construct
                      }
                      else
                      {
                        // in spinStateful we split it into a destruct and a construct... moving the construct to another machine
                      }

                      break;
                    }
                  default:
                    break; // others impossible
                }

                toSchedule.erase(container->plannedWork);

                // re-planning to another machine so return the resources
                prodigyCreditMachineScalarResources(machine, plan.config, 1);
                prodigyReleaseContainerGPUs(container);
              }

              switch (container->lifetime)
              {
                case ApplicationLifetime::canary:
                  {
                    if (nDeployedCanary > 0)
                    {
                      nDeployedCanary -= 1;
                    }
                    break;
                  }
                case ApplicationLifetime::base:
                  {
                    if (nDeployedBase > 0)
                    {
                      nDeployedBase -= 1;
                    }

                    break;
                  }
                case ApplicationLifetime::surge:
                  {
                    if (nDeployedSurge > 0)
                    {
                      nDeployedSurge -= 1;
                    }
                    break;
                  }
              }

              containersToRedeploy.push_back(container);
            }

            break;
          }
        case ContainerState::aboutToDestroy:
          {
            // it's possible this is part of an update in place

            // if it's an update in place that means this is the previous deployment

            if (failed)
            {
              destructContainer(container);
              containerDestroyed(container); // container object is destroyed here
            }
            // else let this play out as is

            break;
          }
        case ContainerState::destroying:
          {
            if (failed)
            {
              containerDestroyed(container); // container object is destroyed here
            }

            break;
          }
        // not possible
        case ContainerState::none:
        case ContainerState::destroyed:
          break;
      }
    }

    for (ContainerView *container : skippedScheduledContainers)
    {
      if (containers.contains(container))
      {
        machine->upsertContainerIndexEntry(plan.config.deploymentID(), container);
      }
    }

    if (failed)
    {
      // These processes died with their machine; their views wait for a
      // replacement.  Withdraw every pairing now, rather than when the
      // replacement destroys the view, so no surviving member (and no
      // single-holder promotion) sees a dead member as still paired.
      for (ContainerView *container : containersToRedeploy)
      {
        container->processLost = true;
        if (thisBrain->mesh != nullptr)
        {
          thisBrain->mesh->stopAllSubscriptions(container);
          thisBrain->mesh->stopAllAdvertisments(container);
        }
      }
      for (ContainerView *container : containersToRedeploy) thisBrain->noteSingleHolderMemberChanged(container);
    }

    if (containersToRedeploy.size() > 0)
    {
      respinContainers(std::move(containersToRedeploy), failed);
    }
  }

  // Respin drained or dead members on their own coroutine stack, then
  // continue scheduling.
  void respinContainers(Vector<ContainerView *> containersToRedeploy, bool failed)
  {
    class DrainStack final : public CoroutineStack
    {
      uint32_t consumers = 0;
      bool finished = false;

    public:

      void co_consume(void) override
      {
        consumers += 1;
        CoroutineStack::co_consume();
        consumers -= 1;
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
    DrainStack *coro = new DrainStack();

    bool setCanaryClockAfter = false;

    if (nTargetCanary < nDeployedCanary)
    {
      Ring::queueCancelTimeout(&canaryTimer); // if there are other canaries they get an extended lease
      setCanaryClockAfter = true;
    }

    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          if (plan.isStateful)
          {
            spinStateful(coro, containersToRedeploy, failed);
          }
          else
          {
            spinStateless(coro, containersToRedeploy, failed);
          }
        }))
    {
      nSuspended += 1;
      co_await coro->suspendAtIndex(suspendIndex);
      nSuspended -= 1;
    }

    if (setCanaryClockAfter)
    {
      setCanaryTimeout();
    }

    coro->finish();

    schedule(nullptr);
  }

  void handleContainerStateChange(ContainerView *container, bool notifyContainer)
  {
    // Keep every local mesh edge withdrawn through liveness replay until
    // the verified replacement permits normal predecessor retirement.
    if (container != nullptr && thisBrain != nullptr && thisBrain->mesh != nullptr &&
        thisBrain->statefulReseedPredecessorExcluded(container))
    {
      thisBrain->mesh->stopAllSubscriptions(container);
      thisBrain->mesh->stopAllAdvertisments(container);
      thisBrain->noteSingleHolderMemberChanged(container);
    }
    else
    {
      container->reconcileMeshAgainstState(notifyContainer);
    }
    handleContainerWaiters(container);
  }

  void clearEquivalentHealthyWaiters(ContainerView *container)
  {
    if (container == nullptr || container->state != ContainerState::healthy)
    {
      return;
    }

    bool removed = false;
    for (auto it = waitingOnContainers.begin(); it != waitingOnContainers.end();)
    {
      ContainerView *waitingContainer = it->first;
      if (it->second == ContainerState::healthy && waitingContainer != nullptr && waitingContainer->uuid == container->uuid &&
          containerWormholeRoutesApplied(container))
      {
        it = waitingOnContainers.erase(it);
        removed = true;
        continue;
      }

      ++it;
    }

    if (removed && waitingOnContainers.size() == 0)
    {
      if (schedulingStack.execution)
      {
        consumeSchedulingExecution();
      }
      dispatchDeferredStatefulScaleIntent();
    }
  }

  void containerIsHealthy(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }
    if (container->deploymentID == plan.config.deploymentID())
    {
      servedReplacementsWithoutHealth = 0;
      servedReplacementBackoffStep = 0;
      cancelServedReplacementBackoff();
    }

    PRODIGY_DEBUG_LOG(
                 "deployment containerIsHealthy enter deploymentID=%llu appID=%u uuid=%llu stateBefore=%u waitingBefore=%llu nHealthy=%u/%u/%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 (unsigned long long)container->uuid,
                 unsigned(container->state),
                 (unsigned long long)waitingOnContainers.size(),
                 unsigned(nHealthyBase),
                 unsigned(nHealthyCanary),
                 unsigned(nHealthySurge));
    PRODIGY_DEBUG_FLUSH();

    if (container->state == ContainerState::destroyed || container->state == ContainerState::destroying || container->state == ContainerState::aboutToDestroy)
    {
      return;
    }

    if (container->inPlaceUpdateReceiptPending)
    {
      // Until the Neuron's receipt names the process, a health report can
      // only be from the binary being replaced.
      return;
    }

    if (container->state == ContainerState::healthy)
    {
      if (eraseLateLaunchHealthGrace(container->uuid)) thisBrain->noteLateLaunchHealthGraceChanged();
#if PRODIGY_DEBUG
      basics_log("deployment containerIsHealthy duplicate deploymentID=%llu appID=%u uuid=%llu waitingOnContainers=%llu nHealthy=%u/%u/%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 (unsigned long long)container->uuid,
                 (unsigned long long)waitingOnContainers.size(),
                 unsigned(nHealthyBase),
                 unsigned(nHealthyCanary),
                 unsigned(nHealthySurge));
#endif
      // Duplicate healthy notifications can occur across reconnect races.
      // Keep existing pairings warm without replaying state transitions/counters.
      container->replayActivePairingsToSelf();
      if (container->switchboardAdmissionWithheld)
      {
        // A current process proved healthy after its replica was withdrawn
        // from the new-flow rings (machine loss or Neuron replacement):
        // this is the one place it is re-admitted.
        container->switchboardAdmissionWithheld = false;
        if (plan.isStateful == false || !plan.wormholes.empty())
        {
          thisBrain->sendNeuronOpenSwitchboardWormholes(container, plan.wormholes);
          containerWormholeRoutesSettled(container);
        }
        return;
      }
      clearEquivalentHealthyWaiters(container);
      return;
    }

    // Publish the acknowledged health before callbacks can resume a scheduler
    // and evaluate the complete healthy target.
    container->state = ContainerState::healthy;
    // Health is the only re-admission into other machines' new-flow rings.
    container->switchboardAdmissionWithheld = false;
    // From its first healthy report on, every launch of this member must
    // recover rather than start empty.
    container->initialEmptyStoreAuthorized = false;
    const bool resolvedGrace = eraseLateLaunchHealthGrace(container->uuid);
    if (resolvedGrace) thisBrain->noteLateLaunchHealthGraceChanged();
    const bool resolvedPromotionWait = promotionAwaitedLaunches.erase(container->uuid) > 0;
    noteInPlaceMemberProgress(container);
    container->noteStatefulInPlaceUpdateSettled();
    prodigyTraceContainerStage("brain-healthy", container->deploymentID, container->uuid);
    switch (container->lifetime)
    {
      case ApplicationLifetime::canary:
        {
          nHealthyCanary += 1;
          armCanaryTimeoutWhenCohortIsHealthy();
          break;
        }
      case ApplicationLifetime::base:
        {
          nHealthyBase += 1;
          break;
        }
      case ApplicationLifetime::surge:
        {
          nHealthySurge += 1;
          break;
        }
    }

    handleContainerStateChange(container, true);
    // A member of a new shard group subscribed to its group's seeding role
    // at this first healthy report (the mesh subscribes a subscription whose
    // start equals the new state). From now on its subscription starts at
    // scheduled, so every relaunch keeps its feeders, as every other
    // member's does.
    if (container->isStateful)
    {
      const uint64_t seeding = container->effectiveStatefulMeshRoles(plan).seeding;
      if (auto it = container->subscriptions.find(seeding); seeding != 0 && it != container->subscriptions.end() &&
          it->second.startAt == ContainerState::healthy)
        container->setSubscriptionStart(seeding, ContainerState::scheduled);
    }
    clearEquivalentHealthyWaiters(container);
    container->replayActivePairingsToSelf();
    container->replayActivePairingsToPeers();

#if PRODIGY_DEBUG
    basics_log("deployment containerIsHealthy applied deploymentID=%llu appID=%u uuid=%llu machinePrivate4=%u waitingOnContainers=%llu nHealthy=%u/%u/%u nDeployed=%u/%u/%u\n",
               (unsigned long long)plan.config.deploymentID(),
               unsigned(plan.config.applicationID),
               (unsigned long long)container->uuid,
               unsigned(container->machine ? container->machine->private4 : 0u),
               (unsigned long long)waitingOnContainers.size(),
               unsigned(nHealthyBase),
               unsigned(nHealthyCanary),
               unsigned(nHealthySurge),
               unsigned(nDeployedBase),
               unsigned(nDeployedCanary),
               unsigned(nDeployedSurge));
#endif

    if (state == DeploymentState::deploying)
    {
      String message;

      if (container->lifetime == ApplicationLifetime::canary)
      {
        message.snprintf<"{itoa} canaries are healthy"_ctv>(nHealthyCanary);
      }
      else
      {
        message.snprintf<"{itoa} containers are healthy"_ctv>(nHealthy());
      }

      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }

    PRODIGY_DEBUG_LOG(
                 "deployment containerIsHealthy exit deploymentID=%llu appID=%u uuid=%llu stateAfter=%u waitingAfter=%llu nHealthy=%u/%u/%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 (unsigned long long)container->uuid,
                 unsigned(container->state),
                 (unsigned long long)waitingOnContainers.size(),
                 unsigned(nHealthyBase),
                 unsigned(nHealthyCanary),
                 unsigned(nHealthySurge));
    PRODIGY_DEBUG_FLUSH();

    if (plan.isStateful == false || !plan.wormholes.empty())
    {
      thisBrain->sendNeuronOpenSwitchboardWormholes(container, plan.wormholes);
      // With no target machine to acknowledge, the opening is applied as
      // sent, and no receipt will release the waiters.
      containerWormholeRoutesSettled(container);
      // An opening that could not be built is never sent, so nothing would
      // ever apply it: fail the member instead of holding for ever.
      if (container->wormholeRuntimeRevision.size() != 64 && awaitsContainerWormholeRoutes(container))
      {
        thisBrain->failMemberWithUnappliedWormholeRoutes(container, "wormhole routes could not be prepared"_ctv);
        return;
      }
    }
    if (container->shardGroup == nShardGroups - 1)
    {
      armShardGroupReadyWhenNewestHealthy();
      releaseHeldGrowthReplacements();
    }
    if ((resolvedGrace || resolvedPromotionWait) && state == DeploymentState::none &&
        !thisBrain->deploymentLifecycleRecoveryPending())
    {
      recoverAfterReboot();
    }
    retryReplacementsWithSource(container);
    completeDeploymentAwaitingHealth();
  }

  // Health and runtime readiness can arrive in either order. A capacity
  // notification may already have happened while this group was empty.
  void retryReplacementsWithSource(ContainerView *member)
  {
    if (!pendingReplacementGroups.empty() && containers.contains(member) &&
        member->state == ContainerState::healthy && member->runtimeReady &&
        std::find(pendingReplacementGroups.begin(), pendingReplacementGroups.end(), member->shardGroup) != pendingReplacementGroups.end())
      placePendingReplacements();
  }

  // A scheduler that finished with a counted member not yet healthy left
  // the deployment deploying; the last such member's health completes it.
  bool completionAwaitsHealth = false;
  void completeDeploymentAwaitingHealth(void)
  {
    if (!completionAwaitsHealth || state != DeploymentState::deploying || !waitingOnContainers.empty() ||
        !toSchedule.empty() || schedulingStack.execution != nullptr || nDeployed() < nTarget() || nHealthy() < nTarget() ||
        nHealthyAwaitingWormholeRoutes() > 0) return;
    completionAwaitsHealth = false;
    thisBrain->pushSpinApplicationProgressToMothership(this, "all containers are deployed and healthy"_ctv);
    if (setDeploymentRunning()) thisBrain->spinApplicationFin(this);
  }

  void containerIsRuntimeReady(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    if (container->state == ContainerState::destroyed || container->state == ContainerState::destroying || container->state == ContainerState::aboutToDestroy)
    {
      return;
    }

    if (container->inPlaceUpdateReceiptPending)
    {
      return;
    }

    if (container->runtimeReady == false)
    {
      container->runtimeReady = true;
      prodigyTraceContainerStage("brain-runtime-ready", container->deploymentID, container->uuid);
      container->replayRuntimeReadyPairings();
    }

    commitStatefulWorkerTopologyUpgradeCutover();
    noteInPlaceMemberProgress(container);
    container->noteStatefulInPlaceUpdateSettled();
    if (container->isStateful) thisBrain->deliverStatefulMemberRetirementsTo(container);
    // A restarted or reconnected member relearns a count that grew after its launch.
    if (container->isStateful && nShardGroups > 1) sendStatefulShardGroups(container, nShardGroups);
    // A routine constructive predecessor waits for its successor's readiness,
    // not only its health; health alone does not fire this wait again.
    if (routineStatefulReadyWaiter != 0 && container->uuid == routineStatefulReadyWaiter)
    {
      handleContainerWaiters(container);
    }
    retryReplacementsWithSource(container);
  }

  bool hasInitialServingBatch() const
  {
    return std::any_of(deferredDurableContainerSpins.begin(), deferredDurableContainerSpins.end(),
        [](const auto& spin) { return spin.initialOperationID != 0; });
  }

  // The launch callback and the authority digest must see the same plans.
  // Stage every byte before publishing any of the three private copies.
  bool stageInitialConditionalSlots(uint64_t operation,
                                   const Vector<BrainReplicatedContainerRuntimeState>& states)
  {
    if (!operation || states.size() != 3 || deferredDurableContainerSpins.size() != 3) return false;
    std::array<String, 3> encoded;
    for (unsigned i = 0; i < encoded.size(); ++i)
    {
      const auto& spin = deferredDurableContainerSpins[i];
      const auto& state = states[i];
      if (spin.initialOperationID != operation || spin.containerUUID != state.plan.uuid ||
          spin.replaceContainerUUID || !spin.waitingForServingAuthority || spin.persistenceInFlight ||
          !currentDurableContainerSpin(thisBrain, spin) || spin.machine->uuid != state.machineUUID) return false;
      NeuronContainerBootstrap bootstrap = {};
      if (!BitseryEngine::deserializeSafe(spin.bootstrap, bootstrap) ||
          bootstrap.plan.uuid != spin.containerUUID) return false;
      bootstrap.plan = state.plan;
      if (!BitseryEngine::serialize(encoded[i], bootstrap)) return false;
    }
    for (unsigned i = 0; i < encoded.size(); ++i)
    {
      auto& spin = deferredDurableContainerSpins[i];
      spin.launchPlan = states[i].plan;
      spin.bootstrap = std::move(encoded[i]);
    }
    return true;
  }

  void stageInitialServingBatch()
  {
    if (!thisBrain || deferredDurableContainerSpins.size() != 3) return;
    const uint64_t operation = deferredDurableContainerSpins.front().initialOperationID;
    if (!operation || thisBrain->statefulServingDecisionExists(plan.config.deploymentID())) return;
    Vector<const ContainerPlan *> plans;
    for (const auto& spin : deferredDurableContainerSpins)
    {
      if (spin.initialOperationID != operation || spin.replaceContainerUUID ||
          !currentDurableContainerSpin(thisBrain, spin)) return;
      plans.push_back(&spin.launchPlan);
    }
    (void)thisBrain->stageInitialServingCohort(this, operation, plans);
  }

  bool hasUnsentStatefulServingLaunch(uint128_t uuid, uint128_t machineUUID) const
  {
    if (thisBrain == nullptr) return false;
    for (const auto& pending : deferredDurableContainerSpins)
      if (pending.waitingForServingAuthority && pending.containerUUID == uuid &&
          pending.deploymentID == plan.config.deploymentID() &&
          pending.authorityEpoch == thisBrain->containerLaunchAuthorityEpoch() &&
          pending.machine != nullptr && thisBrain->machines.contains(pending.machine) &&
          pending.machine->uuid == machineUUID) return true;
    return false;
  }

  void resumeDurableContainerSpinsAfterServingAuthority()
  {
    if (thisBrain != nullptr && thisBrain->statefulServingRecoveryReady()) retryDeferredDurableContainerSpins();
  }

  void containerStatefulTopologyCutoverBarrierUpdated(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    commitStatefulWorkerTopologyUpgradeCutover();
  }

  ApplicationDeployment *containerDeploymentOwner(ContainerView *container)
  {
    if (container->deploymentID != plan.config.deploymentID())
    {
      if (previous && previous->plan.config.deploymentID() == container->deploymentID && previous->containers.contains(container))
      {
        return previous;
      }
      if (auto deploymentIt = thisBrain->deployments.find(container->deploymentID); deploymentIt != thisBrain->deployments.end() && deploymentIt->second)
      {
        return deploymentIt->second;
      }
    }
    return this;
  }

  void destructContainer(ContainerView *container, bool cancelWork = true, bool deferWaitersUntilDestroyed = false)
  {
    // A planner-only view never joined the mesh, so it retires no identity.
    if (container->state == ContainerState::none || container->state == ContainerState::planned)
    {
      container->statefulRetirementNeverLaunched = true;
    }

    if (cancelWork && container->plannedWork)
    {
      cancelDeploymentWork(container->plannedWork);
    }

    if (container->state == ContainerState::aboutToDestroy)
    {
      switch (container->lifetime)
      {
        case ApplicationLifetime::canary:
          {
            if (nHealthyCanary > 0)
            {
              nHealthyCanary -= 1;
            }
            break;
          }
        case ApplicationLifetime::base:
          {
            if (nHealthyBase > 0)
            {
              nHealthyBase -= 1;
            }
            break;
          }
        case ApplicationLifetime::surge:
          {
            if (nHealthySurge > 0)
            {
              nHealthySurge -= 1;
            }
            break;
          }
      }
    }

    container->state = ContainerState::destroying;
    if (deferWaitersUntilDestroyed)
    {
      container->reconcileMeshAgainstState(false);
    }
    else
    {
      handleContainerStateChange(container, false);
    }

    Machine *machine = container->machine;
    ApplicationConfig containerConfig = resourceConfigForContainer(container);

    if (container->fragment > 0)
    {
      machine->relinquishContainerFragment(container->fragment);
    }

    prodigyCreditMachineScalarResources(machine, containerConfig, 1);
    prodigyReleaseContainerGPUs(container);

    containers.erase(container);

    if (plan.isStateful)
    {
      while (containersByShardGroup.eraseEntry(container->shardGroup, container))
      {
      }

      noteStatefulClientMemberLeaving(container);
    }
    else
    {
      thisBrain->sendNeuronCloseSwitchboardWormholesToContainer(container);
    }

    if (container->whiteholes.empty() == false)
    {
      thisBrain->sendNeuronCloseSwitchboardWhiteholesToContainer(container);
    }

    machine->removeContainerIndexEntry(container->deploymentID, container);
  }

  void containerDestroyed(ContainerView *container, bool preserveLateLaunchHealthGrace = false)
  {
    // Prevent double-destroy; out-of-band confirmations after a forced local destroy should not re-enter.
    assert(container->state != ContainerState::destroyed && "containerDestroyed called on an already-destroyed container");
    retainedStatefulWhiteholeTransfers.erase(container);
    rejectedStatefulWhiteholeTransfers.erase(container);
    releaseInPlaceUpdateForPermanentDestruction(container);
    const bool resolvedGrace = !preserveLateLaunchHealthGrace && eraseLateLaunchHealthGrace(container->uuid);
    promotionAwaitedLaunches.erase(container->uuid);
    inPlaceUpdatedMembers.erase(container->uuid);
    RoutableResourceLeaseOwner owner = {};
    owner.applicationID = container->applicationID;
    owner.deploymentID = container->deploymentID;
    owner.lineageID = container->applicationID;
    // destructContainer has already sent the old owner's close notification.
    // Keep the exact lease alive only after the successor and its declaration
    // identity have been revalidated; waiter release below can then launch it
    // without a release/reallocate gap.
    const bool transferredWhiteholes = completeSameMachineStatefulWhiteholeTransfer(container);
    if (transferredWhiteholes == false)
    {
      for (const Whitehole& whitehole : container->whiteholes)
      {
        releaseWhiteholeAddressPortLease(whitehole, owner);
      }
    }

    thisBrain->containers.erase(container->uuid);

    container->state = ContainerState::destroyed;
    handleContainerStateChange(container, false);
    // The member's own pairing withdrawals are queued above; its permanent
    // retirement, if this is one, follows them.
    if (container->isStateful && thisBrain != nullptr)
    {
      thisBrain->recordStatefulMemberRetirement(container);
    }
    completeStatefulWorkerTopologyUpgradeIfReady();

    // Recovery temporarily retains raw MeshNode pointers while it joins pairing
    // halves from Neuron inventories. Every container lifetime owner must retire
    // those references after its final state transition and before releasing the
    // canonical view, including scheduler and failure paths that are not
    // state-upload omissions.
    if (thisBrain != nullptr && thisBrain->mesh != nullptr)
    {
      thisBrain->mesh->stopAllSubscriptions(container);
      thisBrain->mesh->stopAllAdvertisments(container);
    }
    delete container;
    if (resolvedGrace) thisBrain->noteLateLaunchHealthGraceChanged();

    if (state == DeploymentState::failed && containers.empty() && waitingOnContainers.empty())
    {
      thisBrain->operatorCancellationContainersTerminated(this);
    }
  }

  void releaseContainerPlacementCounts(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    if (container->machine != nullptr)
    {
      uint32_t& machineCount = countPerMachine[container->machine];
      if (machineCount > 0)
      {
        machineCount -= 1;
      }

      uint32_t& rackCount = countPerRack[container->machine->rack];
      if (rackCount > 0)
      {
        rackCount -= 1;
      }
    }

    switch (container->lifetime)
    {
      case ApplicationLifetime::canary:
        {
          if (nDeployedCanary > 0)
          {
            nDeployedCanary -= 1;
          }
          break;
        }
      case ApplicationLifetime::base:
        {
          if (nDeployedBase > 0)
          {
            nDeployedBase -= 1;
          }
          break;
        }
      case ApplicationLifetime::surge:
        {
          if (nDeployedSurge > 0)
          {
            nDeployedSurge -= 1;
          }
          break;
        }
    }
  }

  // A promoted Brain can inherit a canonical view which a later complete
  // Neuron inventory proves no longer has a process.  Once every machine has
  // attested, discard that view locally without sending lifecycle work to the
  // Neuron and without releasing routable leases which a reported successor
  // may already own.  The recovery owner prunes only truly orphaned leases
  // after all such views have been removed.
  bool discardConfirmedAbsentRecoveredContainer(ContainerView *container)
  {
    if (container == nullptr || thisBrain == nullptr ||
        containers.contains(container) == false || container->machine == nullptr ||
        container->plannedWork != nullptr ||
        container->state == ContainerState::none ||
        container->state == ContainerState::planned ||
        container->state == ContainerState::scheduled ||
        container->state == ContainerState::aboutToDestroy ||
        container->state == ContainerState::destroying ||
        container->state == ContainerState::destroyed)
    {
      return false;
    }

    Machine *machine = container->machine;
    const ApplicationConfig reserved = resourceConfigForContainer(container);

    waitingOnContainers.erase(container);
    for (auto transfer = pendingStatefulWhiteholeTransfers.begin();
         transfer != pendingStatefulWhiteholeTransfers.end();)
    {
      if (transfer->first == container || transfer->second == container)
      {
        transfer = pendingStatefulWhiteholeTransfers.erase(transfer);
      }
      else
      {
        ++transfer;
      }
    }
    retainedStatefulWhiteholeTransfers.erase(container);
    rejectedStatefulWhiteholeTransfers.erase(container);

    if (container->state == ContainerState::healthy)
    {
      switch (container->lifetime)
      {
        case ApplicationLifetime::canary:
          if (nHealthyCanary > 0) --nHealthyCanary;
          break;
        case ApplicationLifetime::base:
          if (nHealthyBase > 0) --nHealthyBase;
          break;
        case ApplicationLifetime::surge:
          if (nHealthySurge > 0) --nHealthySurge;
          break;
      }
    }
    releaseContainerPlacementCounts(container);

    if (thisBrain->mesh != nullptr)
    {
      thisBrain->mesh->stopAllSubscriptions(container);
      thisBrain->mesh->stopAllAdvertisments(container);
    }
    container->subscriptions.clear();
    container->advertisements.clear();
    container->advertisingOnPorts.clear();

    if (container->fragment != 0)
    {
      machine->relinquishContainerFragment(container->fragment);
    }
    prodigyCreditMachineScalarResources(machine, reserved, 1);
    prodigyReleaseContainerGPUs(container);

    containers.erase(container);
    if (plan.isStateful)
    {
      const uint32_t shardGroup = container->shardGroup;
      Rack *rack = machine->rack;
      while (containersByShardGroup.eraseEntry(shardGroup, container))
      {
      }

      // racksByShardGroup is a presence set, so release the recovered
      // container's placement fence only after every other same-shard owner
      // and outstanding machine claim on this rack is gone. Leaving an empty
      // recovered rack behind makes replicaCountForShardGroupOnRack report a
      // phantom member and can prevent the ordinary deficit scheduler from
      // constructing a replacement.
      bool rackStillReserved = false;
      if (rack != nullptr)
      {
        for (ContainerView *remaining : containersByShardGroup[shardGroup])
        {
          if (remaining != nullptr && remaining->machine != nullptr &&
              remaining->machine->rack == rack &&
              remaining->state != ContainerState::destroyed)
          {
            rackStillReserved = true;
            break;
          }
        }
        if (rackStillReserved == false)
        {
          for (Machine *rackMachine : rack->machines)
          {
            if (rackMachine == nullptr)
            {
              continue;
            }
            for (const Machine::Claim& claim : rackMachine->claims)
            {
              if (claim.ticket != nullptr && claim.ticket->deployment == this &&
                  std::find(claim.shardGroups.begin(), claim.shardGroups.end(), shardGroup) !=
                      claim.shardGroups.end())
              {
                rackStillReserved = true;
                break;
              }
            }
            if (rackStillReserved)
            {
              break;
            }
          }
        }
        if (rackStillReserved == false)
        {
          racksByShardGroup[shardGroup].erase(rack);
        }
      }

      // The same client transition as ordinary destruction, except the
      // absent process has no lifecycle acknowledgement to wait for.  A
      // durable serving decision, when present, owns the async change; the
      // single holder itself moves when Brain notes the member gone.
      noteStatefulClientMemberLeaving(container);
    }
    machine->removeContainerIndexEntry(container->deploymentID, container);
    auto canonical = thisBrain->containers.find(container->uuid);
    if (canonical != thisBrain->containers.end() && canonical->second == container)
    {
      thisBrain->containers.erase(canonical);
    }

    container->state = ContainerState::destroyed;
    // A complete inventory proved the process gone; the deficit scheduler
    // builds a new member, so this identity never returns, even when an
    // in-place update was open on it.
    releaseInPlaceUpdateForPermanentDestruction(container);
    if (container->isStateful)
    {
      thisBrain->recordStatefulMemberRetirement(container);
    }
    delete container;
    return true;
  }

  void taskAttemptContainerDone(ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    releaseContainerPlacementCounts(container);
    destructContainer(container);
    containerDestroyed(container);
  }

  void failCanaries(void)
  {
    markCanariesFailed();

    if (canaryStack)
    {
      canaryStack->co_consume();
    }
  }

  void markCanariesFailed(void)
  {
    state = DeploymentState::failed;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    Ring::queueCancelTimeout(&canaryTimer);
  }

  void resumeFailedCanaryRollbackAfterContainerCleanup(void)
  {
    if (canaryStack)
    {
      canaryStack->co_consume();
      return;
    }

    if (waitingOnContainers.empty() && schedulingStack.execution)
    {
      consumeSchedulingExecution();
    }
  }

  void containerFailed(ContainerView *container, int64_t approxTimeMs, int signal, const String& report, bool restarted)
  {
    // A Neuron replays an in-place relaunch's report after every state
    // upload until the member is healthy; one already recorded is not a new
    // failure.
    if (container != nullptr && restarted)
      for (const FailureReport& recorded : failureReports)
        if (recorded.containerUUID == container->uuid && recorded.approxTimeMs == approxTimeMs && recorded.restarted &&
            recorded.signal == signal)
          return;
    // Brain can still hear a Neuron report for a process whose predecessor
    // plan has already been retired. The app-head fallback must never debit
    // a healthy successor for that unowned process.
    if (container == nullptr ||
        (container->deploymentID != plan.config.deploymentID() &&
         (previous == nullptr ||
          previous->plan.config.deploymentID() != container->deploymentID ||
          !previous->containers.contains(container))))
    {
      basics_log("ignored container failure outside deployment lineage deploymentID=%llu containerUUID=%llu containerDeploymentID=%llu\n",
                 (unsigned long long)plan.config.deploymentID(),
                 (unsigned long long)(container ? container->uuid : 0),
                 (unsigned long long)(container ? container->deploymentID : 0));
      return;
    }
    PRODIGY_DEBUG_LOG(
                 "deployment containerFailed debug deploymentID=%llu appID=%u uuid=%llu containerDeploymentID=%llu state=%u lifetime=%u signal=%d restarted=%d containersBefore=%llu waitingBefore=%llu reportBytes=%u\n",
                 (unsigned long long)plan.config.deploymentID(),
                 unsigned(plan.config.applicationID),
                 (unsigned long long)(container ? container->uuid : 0),
                 (unsigned long long)(container ? container->deploymentID : 0),
                 unsigned(container ? container->state : ContainerState::none),
                 unsigned(container ? container->lifetime : ApplicationLifetime::base),
                 signal,
                 int(restarted),
                 (unsigned long long)containers.size(),
                 (unsigned long long)waitingOnContainers.size(),
                 unsigned(report.size()));
    PRODIGY_DEBUG_FLUSH();

    // A Neuron that holds a member's in-place recovery (a per-member storage
    // hold) reports it with prodigyContainerRecoveryHeldSignal. That says
    // nothing about the member's launch health; the late-health grace never
    // claims it. The signal is the only marker: the report text is for people.
    const bool lateHealthReport = signal != prodigyContainerRecoveryHeldSignal;
    const bool wasHeld = lateLaunchHealthGrace(container->uuid) != nullptr;
    const auto waiting = waitingOnContainers.find(container);
    const bool heldAwaitedLaunch = lateHealthReport && wasHeld && canJudgeLateLaunchHealth() &&
        container->deploymentID == plan.config.deploymentID() &&
        (container->state == ContainerState::scheduled || container->state == ContainerState::crashedRestarting) &&
        (waiting == waitingOnContainers.end() || waiting->second == ContainerState::healthy);
    if (heldAwaitedLaunch && signal != prodigyContainerHealthDeadlineSignal) restarted = false;
    // A launch this master awaits only since its promotion is judged like
    // one it launched itself.
    const bool promotionAwaitedLaunch = lateHealthReport && !wasHeld && promotionAwaitedLaunches.contains(container->uuid) &&
        canJudgeLateLaunchHealth() && container->deploymentID == plan.config.deploymentID() &&
        (container->state == ContainerState::scheduled || container->state == ContainerState::crashedRestarting) &&
        (waiting == waitingOnContainers.end() || waiting->second == ContainerState::healthy);
    // The Neuron holds this member's roots for in-place recovery and runs no
    // process for it. Take it out of service like a restarting member and
    // show the hold in its failure report, but never count a crash, kill the
    // UUID or schedule a replacement: its roots stay untouched.
    const bool recoveryHeld = signal == prodigyContainerRecoveryHeldSignal;
    if (recoveryHeld) restarted = true;

    // A Neuron reports a process that missed its msTilHealthy with the
    // process still running.  An updated member is rolled back in its own
    // container and a rolled-back one fails its rollback by name.  A launch
    // this deployment waits on is held out of service, still awaited, for
    // healthGraceMs: a late health report counts it like any other, and only
    // a launch still not healthy at the end of the grace fails the deployment
    // by name, with its process killed and nothing relaunched.  A canary is
    // judged at the deadline.  Any other member is held out of service, not
    // replaced: a slow restart never becomes a replacement loop.
    // One operator message per stalled recovery (the relaunch in place and
    // the stall after it each say so).
    static constexpr std::string_view stalledPrefix = std::string_view("recovery stalled");
    if (report.size() >= stalledPrefix.size() && std::memcmp(report.data(), stalledPrefix.data(), stalledPrefix.size()) == 0)
    {
      String uuid = {};
      uuid.assignItoh(container->uuid);
      String message = {};
      message.snprintf<"member {}: {}"_ctv>(uuid, report);
      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }

    // A held member is never killed, relaunched or replaced by a deadline
    // or a stall, and a stalled last data holder of its group is held for an
    // operator: both stay out of service with their process left running.
    if (signal == prodigyContainerHealthDeadlineSignal &&
        (container->recoveryHeld || stalledLastDataHolder(container, report)))
    {
      if (!container->recoveryHeld)
      {
        String reason = {};
        reason.snprintf<"stalled and is its group's last data holder; held for an operator: {}"_ctv>(report);
        if (reason.size() > prodigyRecoveryProgressReasonMaxBytes) reason.resize(prodigyRecoveryProgressReasonMaxBytes);
        setRecoveryHeld(container, reason, Time::now<TimeResolution::ms>());
      }
      if (eraseLateLaunchHealthGrace(container->uuid)) thisBrain->noteLateLaunchHealthGraceChanged();
      promotionAwaitedLaunches.erase(container->uuid);
      return;
    }

    if (signal == prodigyContainerHealthDeadlineSignal)
    {
      for (ApplicationDeployment *owner = this; owner != nullptr; owner = owner->next)
      {
        auto adoption = owner->inPlaceAdoptions.find(container->uuid);
        if (adoption != owner->inPlaceAdoptions.end() && adoption->second.phase == InPlaceAdoption::Phase::applied &&
            container->deploymentID == owner->plan.config.deploymentID())
        {
          String reason = {};
          reason.snprintf<"stateful in-place update halted: member {}: {}; rolling it back to deployment {itoa} in the same container"_ctv>(
              inPlaceMemberName(container), report, adoption->second.predecessorDeploymentID);
          owner->beginInPlaceRollback(container, reason);
          return;
        }
        if (adoption != owner->inPlaceAdoptions.end() && adoption->second.phase == InPlaceAdoption::Phase::rollingBack)
        {
          // The rollback's own outcome decides this member.
          return;
        }
        if (auto rollback = owner->inPlaceRollbacks.find(container->uuid); rollback != owner->inPlaceRollbacks.end())
        {
          String reason = {};
          reason.snprintf<"{}; its rolled-back binary failed health: {}"_ctv>(rollback->second.haltReason, report);
          owner->failInPlaceRollback(container, reason);
        }
      }
      const auto waitingForHealth = waitingOnContainers.find(container);
      const bool awaitedLaunch = heldAwaitedLaunch || promotionAwaitedLaunch ||
          (container->deploymentID == plan.config.deploymentID() && waitingForHealth != waitingOnContainers.end() &&
           waitingForHealth->second == ContainerState::healthy &&
           (state == DeploymentState::deploying || state == DeploymentState::canaries));
      if (container->lifetime != ApplicationLifetime::canary &&
          (awaitedLaunch == false || holdLateAwaitedLaunch(container)))
      {
        restarted = true;
      }
      if (awaitedLaunch == false && eraseLateLaunchHealthGrace(container->uuid))
      {
        thisBrain->noteLateLaunchHealthGraceChanged();
      }
    }

    if (containerUsesStatefulWorkerTopologyUpgradeTarget(container))
    {
      rollbackStatefulWorkerTopologyUpgradeCutover();
    }

    bool failedCanary = false;

    if (container->state == ContainerState::healthy)
    {
      switch (container->lifetime)
      {
        case ApplicationLifetime::canary:
          {
            if (nHealthyCanary > 0)
            {
              nHealthyCanary -= 1;
            }
            break;
          }
        case ApplicationLifetime::base:
          {
            if (nHealthyBase > 0)
            {
              nHealthyBase -= 1;
            }
            break;
          }
        case ApplicationLifetime::surge:
          {
            if (nHealthySurge > 0)
            {
              nHealthySurge -= 1;
            }
            break;
          }
      }
    }

    uint64_t reportBytes = std::min<uint64_t>(report.size(), 256);

    bool failedBeforeDeployHealthy = false;
    bool servedReplica = false;
    bool replenishServedReplica = false;
    if (container->deploymentID == plan.config.deploymentID())
    {
      ApplicationLifetime lifetime = container->lifetime;

      if (!recoveryHeld)
      {
        container->nCrashes += 1;
        nCrashes += 1; // total crashes across entire deployment
      }

      if (failureReports.size() >= maxFailureReports)
      {
        failureReports.erase(failureReports.begin());
      }

      FailureReport& failureReport = failureReports.emplace_back();
      failureReport.containerUUID = container->uuid;
      failureReport.report = report.substr(0, reportBytes);
      failureReport.approxTimeMs = approxTimeMs;
      failureReport.nthCrash = container->nCrashes;
      failureReport.signal = signal;
      failureReport.restarted = restarted;
      failureReport.wasCanary = (lifetime == ApplicationLifetime::canary);

      failedCanary = !recoveryHeld && lifetime == ApplicationLifetime::canary;
      const bool launchFailed = restarted == false && failedCanary == false &&
          (heldAwaitedLaunch || promotionAwaitedLaunch ||
           (state == DeploymentState::deploying && waitingOnContainers.contains(container)));
      // A deployment that has served is never failed for one member that
      // does not come back: ordinary scheduling replaces it.  Only a first
      // rollout fails by name.  Without any member reporting healthy, each
      // slot is replaced at most twice at once; after that replacement
      // pauses on a capped backoff (servedReplacementBackoffMs) and resumes
      // by itself, so a deployment whose dependency returns recovers.
      servedReplica = launchFailed && previous == nullptr &&
          thisBrain->deploymentMayHaveServed(plan.config.deploymentID());
      failedBeforeDeployHealthy = launchFailed && !servedReplica;
      if (servedReplica)
      {
        replenishServedReplica = servedReplacementsWithoutHealth < std::max<uint32_t>(nTarget(), 1) * 2;
        if (replenishServedReplica)
        {
          servedReplacementsWithoutHealth += 1;
          String uuid = {};
          uuid.assignItoh(container->uuid);
          String message = {};
          message.snprintf<"container {} did not become healthy; deployment {itoa} has served, so it is replaced, not failed"_ctv>(
              uuid, plan.config.deploymentID());
          thisBrain->pushSpinApplicationProgressToMothership(this, message);
        }
      }
    }
    // else a container from the previous deployment failed

    if (failedCanary)
    {
      markCanariesFailed();
      waitingOnContainers.clear();
    }

    const uint32_t failedShardGroup = container->shardGroup;
    const bool replenishCanonicalGraphReplica =
        restarted == false && container->deploymentID == plan.config.deploymentID() &&
        container->lifetime == ApplicationLifetime::base && state == DeploymentState::running &&
        plan.stateful.writerMode == StatefulWriterMode::allMasters &&
        prodigyGraphDeploymentPlanCanonical(plan, false);
    // A running stateless replica that cannot restart must be replaced. Its
    // deployed count has to fall with it, otherwise nDeployed() still equals
    // nTarget() and no scheduling budget ever reopens for the lost slot.
    const bool replenishStatelessReplica =
        restarted == false && container->deploymentID == plan.config.deploymentID() &&
        plan.isStateful == false && state == DeploymentState::running &&
        (container->lifetime == ApplicationLifetime::base || container->lifetime == ApplicationLifetime::surge);

    if (restarted == false)
    {
      const uint128_t failedUUID = container->uuid;
      // The member's process is gone for good, so no same-container update
      // or rollback owns its identity any longer.
      for (ApplicationDeployment *owner = this; owner != nullptr; owner = owner->next)
      {
        auto adoption = owner->inPlaceAdoptions.find(container->uuid);
        if (adoption != owner->inPlaceAdoptions.end() && adoption->second.phase == InPlaceAdoption::Phase::rollingBack)
        {
          String reason = {};
          reason.snprintf<"{}; the member's process failed during its rollback: {}"_ctv>(adoption->second.haltReason, report);
          owner->failInPlaceRollback(container, reason);
        }
        else if (owner->inPlaceRollbacks.contains(container->uuid))
        {
          String reason = {};
          reason.snprintf<"{}; its rolled-back binary failed before serving again: {}"_ctv>(
              owner->inPlaceRollbacks[container->uuid].haltReason, report);
          owner->failInPlaceRollback(container, reason);
        }
        else
        {
          owner->closeInPlaceUpdate(container);
        }
      }

      if (failedBeforeDeployHealthy)
      {
        state = DeploymentState::failed;
        stateChangedAtMs = Time::now<TimeResolution::ms>();
      }

      // A served member's slot is open again whether it is replaced now or
      // after the backoff: the deployment never counts it as deployed.
      if (heldAwaitedLaunch || replenishCanonicalGraphReplica || replenishStatelessReplica || servedReplica)
      {
        releaseContainerPlacementCounts(container);
      }
      else
      {
        countPerMachine[container->machine] -= 1;
        countPerRack[container->machine->rack] -= 1;
      }

      if (plan.isStateful)
      {
        racksByShardGroup[container->shardGroup].erase(container->machine->rack);
      }

      // Terminal failure retires the UUID at the Neuron before removing its
      // view. A health timeout can leave a process live, and an exit can leave
      // a restart pending for the same UUID.
      if (container->machine != nullptr)
      {
        queueSend(container->machine, NeuronTopic::killContainer, container->uuid);
      }

      // let it play "destroying" so that the states line up
      // non restartable container could've had services exposed
      destructContainer(container);
      containerDestroyed(container, failedBeforeDeployHealthy);

      // Fixed (neverShard) all-master graphs keep a constant replica count. If a
      // retained runtime cannot be restarted, retire that exact slot and let
      // ordinary placement construct a fresh same-deployment replica. Its
      // construction strategy is seeding, so it cannot advertise healthy
      // until a surviving peer has supplied the graph.
      if ((replenishCanonicalGraphReplica && canonicalGraphSeedSourceAvailable(failedShardGroup)) ||
          replenishStatelessReplica)
      {
        architect(nullptr, false, false, false);
        if (toSchedule.size() > 0)
        {
          schedule(nullptr);
        }
      }
      else if (replenishServedReplica)
      {
        // The same path a promoted master takes for an underprovisioned
        // deployment it recovers.
        architect(nullptr, false, false, false);
        if (toSchedule.size() > 0)
        {
          if (state == DeploymentState::none)
          {
            state = DeploymentState::deploying;
            stateChangedAtMs = Time::now<TimeResolution::ms>();
          }
          schedule(nullptr);
        }
      }
      else if (servedReplica)
      {
        pauseServedReplacement();
      }

      if (failedCanary)
      {
        resumeFailedCanaryRollbackAfterContainerCleanup();
        return;
      }
      if (failedBeforeDeployHealthy)
      {
        String reason = report.size() ? report : String("container failed before becoming healthy"_ctv);
        if (heldAwaitedLaunch || promotionAwaitedLaunch)
        {
          String uuid = {};
          uuid.assignItoh(failedUUID);
          String named = {};
          named.snprintf<"container {}: {}"_ctv>(uuid, reason);
          reason = std::move(named);
        }
        thisBrain->deploymentFailed(this, plan.config.applicationID, plan.config.deploymentID(), reason, generateReport());
        // Retain the marker up to the terminal result so a takeover can still
        // judge this launch if it sees the preceding authority revision.
        if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
        restorePredecessorAfterFailedSuccessor();
        return;
      }
    }
    else
    {
      container->state = ContainerState::crashedRestarting;
      // Keep the restarting container's own pairing view warm so the next
      // process can seed current dependencies, but do not replay this dead
      // endpoint back out to peers while the old listener is gone. The mesh
      // graph itself stays intact for a process restart, otherwise `any`
      // subscribers get reassigned to a different live advertiser and can
      // keep a stale port after that advertiser restarts.
      container->deactivateActivePeerSubscriptionsForRestart();
      container->replayActivePairingsToSelf();
      container->runtimeReady = false;
      container->clearStatefulTopologyCutoverBarrier();
      // A restarting member is not healthy, so it cannot keep a single-holder
      // role: move it now rather than waiting for the same member to recover.
      thisBrain->noteSingleHolderMemberChanged(container);
      if (!wasHeld && lateLaunchHealthGrace(container->uuid) != nullptr)
      {
        // The replicated hold now owns the launch's deadline.
        promotionAwaitedLaunches.erase(container->uuid);
        thisBrain->noteLateLaunchHealthGraceChanged(this, container->uuid);
        armLateLaunchHealthDeadline();
      }
    }

    if (failedCanary)
    {
      resumeFailedCanaryRollbackAfterContainerCleanup();
    }
  }

  void schedule(CoroutineStack *waiter = nullptr)
  {
    if (thisBrain->deploymentLaunchFenced(plan.config.deploymentID())) co_return;
    // A failed deployment remains owned by its failure path. Late health or
    // credential callbacks must not resume queued construction or destruction.
    if (state == DeploymentState::failed && operatorCancellationOwnsTransition == false)
    {
      co_return;
    }
    if (rejectRefusedRoutineStatefulVersionChange()) co_return;

    String credentialFailure = {};
    if (operatorCancellationOwnsTransition == false &&
        thisBrain->deploymentApiCredentialsAvailableForLaunch(plan, &credentialFailure) == false)
    {
      state = DeploymentState::failed;
      thisBrain->deploymentFailed(
          this,
          plan.config.applicationID,
          plan.config.deploymentID(),
          credentialFailure.size() ? credentialFailure : String("credential policy unavailable for container launch"_ctv),
          generateReport());
      abandonQueuedUnlaunchedStatefulWhiteholeTransfers();
      co_return;
    }

    if (plan.isStateful)
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG( "schedule enter deploymentID=%llu waiter=%p toSchedule=%llu waitingOnContainers=%llu execution=%p\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (void *)waiter,
                   (unsigned long long)toSchedule.size(),
                   (unsigned long long)waitingOnContainers.size(),
                   (void *)schedulingStack.execution);
#endif
    }

    if (schedulingStack.execution != nullptr)
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG( "schedule deferred deploymentID=%llu waiter=%p toSchedule=%llu waitingOnContainers=%llu execution=%p\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (void *)waiter,
                   (unsigned long long)toSchedule.size(),
                   (unsigned long long)waitingOnContainers.size(),
                   (void *)schedulingStack.execution);
#endif
      if (waiter)
      {
        schedulingStack.waiters.push_back(waiter);
      }
      co_return; // we're already suspended processing the scheduling queue
    }

    // Decide from the whole constructive queue before its first launch.
    // A partial group, adoption or successor keeps its ordinary admission.
    uint64_t initialOperationID = 0;
    if (thisBrain->boundedAuthorityEffects() && plan.isStateful &&
        plan.stateful.writerMode == StatefulWriterMode::allMasters && nShardGroups == 1 &&
        !previous && !statefulWorkerTopologyUpgradePending && !deployingNewShardGroup &&
        !thisBrain->deploymentMayHaveServed(plan.config.deploymentID()) &&
        !thisBrain->statefulServingDecisionExists(plan.config.deploymentID()) &&
        toSchedule.size() == 3 && containers.size() == 3 && deferredDurableContainerSpins.empty() &&
        std::all_of(toSchedule.begin(), toSchedule.end(), [](const auto *item) {
          const auto *work = item ? std::get_if<StatefulWork>(item) : nullptr;
          return work && work->container && !work->oldContainer && !work->prev && !work->next &&
              prodigyStatefulConstructionAuthorizesEmptyStore(work->lifecycle, work->data);
        }))
      initialOperationID = generateTopologyUpgradeOperationID();
    LifecycleOp last = LifecycleOp::none;
    bool credentialLaunchFailed = false;
    // The successor paired with the last destruction, and that destruction's
    // machine (destroy-first ordering).
    DeploymentWork *destroyFirstSuccessor = nullptr;
    Machine *destroyFirstMachine = nullptr;

    auto executeWork = [&]<typename T>(T& work) -> void {
      // Coroutine continuations resume after schedule's entry checks.
      if (state == DeploymentState::failed && operatorCancellationOwnsTransition == false)
      {
        cancelDeploymentWork(currentlyExecutingWork);
        credentialLaunchFailed = true;
        return;
      }
      if constexpr (std::is_same_v<T, StatefulWork>) {
        // Destruction carries only oldContainer. A suspended work item is
        // cancelled when its own lifecycle target has been cleared.
        if (!(work.lifecycle == LifecycleOp::destruct ? work.oldContainer : work.container)) return;
      }
      last = work.lifecycle;

      Machine *machine = work.machine;
      // A same-container update declares the successor's services without
      // touching the mesh: the member keeps serving its predecessor services
      // until its process really stops.
      bool deferServiceActivation = false;
      // A same-container update keeps each surviving service on the port its
      // predecessor advertised (prodigyInPlaceInheritedAdvertisementPorts).
      bytell_hash_map<uint64_t, uint16_t> inheritedAdvertisementPorts;

      auto setupContainerServices = [&](ContainerView *container) -> void {
        DataStrategy data = DataStrategy::none;
        if constexpr (std::is_same_v<T, StatefulWork>) data = work.data;
        declareContainerServices(container, std::is_same_v<T, StatefulWork>, data, deferServiceActivation == false,
                                 inheritedAdvertisementPorts);
      };

      switch (work.lifecycle)
      {
        case LifecycleOp::updateInPlace:
          {
            if constexpr (std::is_same_v<T, StatefulWork>)
            {
              // The same container stays: no view, UUID, fragment, address
              // or storage is allocated, and nothing is retired.
              ContainerView *container = work.container;
              String credentialFailure = {};
              if (thisBrain->deploymentApiCredentialsAvailableForLaunch(plan, &credentialFailure) == false)
              {
                failRoutineStatefulVersionChange(credentialFailure.size() ? credentialFailure : String("credential policy unavailable for container launch"_ctv));
                cancelDeploymentWork(currentlyExecutingWork);
                credentialLaunchFailed = true;
                break;
              }
              if (statefulMemberCanUpdateInPlace(container) == false ||
                  adoptPredecessorMemberForInPlaceUpdate(container, work) == false)
              {
                failRoutineStatefulVersionChange(
                    "stateful in-place update refused: the member is no longer a healthy predecessor member that can keep its container"_ctv);
                cancelDeploymentWork(currentlyExecutingWork);
                credentialLaunchFailed = true;
                break;
              }

              ContainerPlan credentialPlan = {};
              if (thisBrain->applyCredentialsToContainerPlan(plan, *container, credentialPlan) == false)
              {
                (void)restoreInPlaceAdoption(container, true);
                failRoutineStatefulVersionChange("credential policy unavailable while building container launch bundle"_ctv);
                cancelDeploymentWork(currentlyExecutingWork);
                credentialLaunchFailed = true;
                break;
              }

              // Declare the successor's services on the view without touching
              // the mesh and build the command from them.  The predecessor's
              // services go back on the view at once: its process keeps
              // serving them until the Neuron reports that it is stopping.
              InPlaceAdoption& adoption = inPlaceAdoptions.find(container->uuid)->second;
              container->subscriptions.clear();
              container->advertisements.clear();
              container->advertisingOnPorts.clear();
              // Every port the predecessor advertised stays reserved while
              // the successor's services are declared, so a new service draws
              // a fresh port that collides with none of them.
              inheritedAdvertisementPorts = prodigyInPlaceInheritedAdvertisementPorts(
                  adoption.predecessor.advertisements, plan.advertisements);
              for (const auto& [service, advertisement] : adoption.predecessor.advertisements)
              {
                container->advertisingOnPorts.insert(advertisement.port);
              }
              container->remainingSubscriberCapacity = plan.minimumSubscriberCapacity;
              container->wormholes = plan.wormholes;
              container->networkAccess = plan.networkAccess;
              if (prodigyGraphDeploymentPlanCanonical(plan, true))
              {
                configureGraphCatchupTopology(container);
              }
              deferServiceActivation = true;
              setupContainerServices(container);
              deferServiceActivation = false;
              inheritedAdvertisementPorts.clear();
              container->advertisingOnPorts.clear();
              for (const auto& [service, advertisement] : container->advertisements)
              {
                container->advertisingOnPorts.insert(advertisement.port);
              }

              ApplicationConfig containerConfig = resourceConfigForContainer(container);
              container->runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(containerConfig));
              container->runtime_memoryMB = containerConfig.totalMemoryMB();
              container->runtime_storageMB = containerConfig.totalStorageMB();
              ContainerPlan containerPlan = container->generatePlan(plan, nShardGroups, &containerConfig);
              if (containerPlan.isStateful)
              {
                prodigyPopulateDefaultStatefulTopology(containerPlan.statefulTopology, containerPlan.shardGroup, containerPlan.config);
              }
              // The new process has signalled nothing, and the pairings on the
              // view still belong to the old process: they are re-keyed when
              // it stops.  Its current pairings follow its `stopping` notice
              // (sendInPlaceStartupPairings).
              containerPlan.runtimeReady = false;
              containerPlan.subscriptionPairings = {};
              containerPlan.advertisementPairings = {};
              containerPlan.hasCredentialBundle = credentialPlan.hasCredentialBundle;
              containerPlan.credentialBundle = std::move(credentialPlan.credentialBundle);
              container->hasCredentialBundle = containerPlan.hasCredentialBundle;
              container->credentialBundle = containerPlan.credentialBundle;
              container->hasPendingCredentialBundle = false;
              container->pendingCredentialBundle = {};
              adoption.successor.capture(container);
              adoption.predecessor.apply(container);

              NeuronContainerBootstrap bootstrap;
              bootstrap.plan = std::move(containerPlan);
              bootstrap.metricPolicy = deriveNeuronMetricPolicyForDeployment(plan);
              if (machine == nullptr ||
                  thisBrain->prepareStatefulServingLaunch(this, container, bootstrap.plan, machine->uuid) !=
                      BrainBase::StatefulServingLaunchAdmission::ready)
              {
                (void)restoreInPlaceAdoption(container, true);
                failRoutineStatefulVersionChange(
                    "stateful in-place update refused: serving authority does not admit the member's new plan"_ctv);
                cancelDeploymentWork(currentlyExecutingWork);
                credentialLaunchFailed = true;
                break;
              }
              String buffer;
              BitseryEngine::serialize(buffer, bootstrap);

              // The member must be healthy and runtime-ready in its new
              // binary before the executor takes another member down.
              waitingOnContainers.insert_or_assign(container, ContainerState::healthy);
              container->plannedWork = nullptr;
              inPlaceUpdateQueueing = true;
              queueContainerInPlaceUpdate(container, std::move(buffer));
              inPlaceUpdateQueueing = false;

              if (state == DeploymentState::failed)
              {
                cancelDeploymentWork(currentlyExecutingWork);
                credentialLaunchFailed = true;
              }
            }
            break;
          }
        case LifecycleOp::replaceOnMachine:
        case LifecycleOp::construct:
          {
            ContainerView *container = work.container;
            const bool retainsStatefulWhiteholeTransfer = retainedStatefulWhiteholeTransfers.contains(container);
            const bool canAbandonUnlaunchedStatefulWhiteholeTransfer =
                retainsStatefulWhiteholeTransfer || rejectedStatefulWhiteholeTransfers.contains(container) ||
                reservedUnlaunchedStatefulWhiteholeTransfers.contains(container);
            String credentialFailure = {};
            if (thisBrain->deploymentApiCredentialsAvailableForLaunch(plan, &credentialFailure) == false)
            {
              state = DeploymentState::failed;
              thisBrain->deploymentFailed(
                  this,
                  plan.config.applicationID,
                  plan.config.deploymentID(),
                  credentialFailure.size() ? credentialFailure : String("credential policy unavailable for container launch"_ctv),
                  generateReport());
              cancelDeploymentWork(currentlyExecutingWork);
              if (canAbandonUnlaunchedStatefulWhiteholeTransfer)
              {
                (void)abandonUnlaunchedStatefulWhiteholeTransfer(container);
              }
              credentialLaunchFailed = true;
              break;
            }

            ContainerPlan credentialPlan = {};
            if (thisBrain->applyCredentialsToContainerPlan(plan, *container, credentialPlan) == false)
            {
              state = DeploymentState::failed;
              thisBrain->deploymentFailed(
                  this,
                  plan.config.applicationID,
                  plan.config.deploymentID(),
                  "credential policy unavailable while building container launch bundle"_ctv,
                  generateReport());
              cancelDeploymentWork(currentlyExecutingWork);
              if (canAbandonUnlaunchedStatefulWhiteholeTransfer)
              {
                (void)abandonUnlaunchedStatefulWhiteholeTransfer(container);
              }
              credentialLaunchFailed = true;
              break;
            }

            if (rejectedStatefulWhiteholeTransfers.contains(container) ||
                (retainsStatefulWhiteholeTransfer && statefulWhiteholeTransferMatchesPlan(container) == false))
            {
              retainedStatefulWhiteholeTransfers.erase(container);
              rejectedStatefulWhiteholeTransfers.insert(container);
              state = DeploymentState::failed;
              thisBrain->deploymentFailed(
                  this,
                  plan.config.applicationID,
                  plan.config.deploymentID(),
                  "stateful recovery Whitehole binding transfer no longer matches its declared source identity"_ctv,
                  generateReport());
              cancelDeploymentWork(currentlyExecutingWork);
              (void)abandonUnlaunchedStatefulWhiteholeTransfer(container);
              credentialLaunchFailed = true;
              break;
            }

            // From here the ordinary scheduled-container lifecycle owns the
            // reservation and is responsible for releasing it.
            reservedUnlaunchedStatefulWhiteholeTransfers.erase(container);

            ContainerView *replacingContainer = nullptr;

            if (work.lifecycle == LifecycleOp::replaceOnMachine)
            {
              replacingContainer = work.oldContainer;
            }

            container->state = ContainerState::scheduled;
            container->remainingSubscriberCapacity = plan.minimumSubscriberCapacity;

            container->fragment = machine->getContainerFragment(thisBrain->containerFragmentReservations(machine->uuid));
            if (container->fragment == 0)
            {
              basics_log("container fragment allocation returned reserved fragment zero\n");
              exit(EXIT_FAILURE);
            }
            container->setMeshAddress(container_network_subnet6, thisBrain->brainConfig.datacenterFragment, machine->fragment, container->fragment);
            container->addresses.clear();
            container->addresses.emplace_back(container->meshAddress, uint8_t(128));
            container->wormholes = plan.wormholes;
            container->networkAccess = plan.networkAccess;

            if (retainsStatefulWhiteholeTransfer == false)
            {
              container->whiteholes = plan.whiteholes;
            }
            RoutableResourceLeaseOwner whiteholeLeaseOwner = routableResourceLeaseOwner();
            // A failed cold replay can trigger a second empty inventory before
            // the returning host is promoted. Its existing scheduled stateful
            // owner still needs bindings on this direct construction path.
            const bool bindOwnedRecovery = container->isStateful && machine->state != MachineState::healthy;
            for (Whitehole& whitehole : container->whiteholes)
            {
              if (retainsStatefulWhiteholeTransfer && whiteholeBindingResolved(whitehole))
              {
                continue;
              }
              whitehole.hasAddress = false;
              whitehole.address = {};
              whitehole.sourcePort = 0;
              whitehole.bindingNonce = 0;

              if (resolveWhiteholeSourceAddressForScheduling(machine, whitehole, nullptr, container, &whiteholeLeaseOwner, bindOwnedRecovery) == false || whitehole.hasAddress == false || allocateWhiteholeSourcePort(whitehole) == false || reserveWhiteholeAddressPortLease(whitehole, whiteholeLeaseOwner) == false)
              {
                whitehole.hasAddress = false;
                whitehole.address = {};
                whitehole.sourcePort = 0;
                whitehole.bindingNonce = 0;
              }
            }

            uint128_t replaceContainerUUID = 0;
            if (replacingContainer)
            {
              replaceContainerUUID = replacingContainer->uuid;
              // The existing destruction waiter is the durable owner for an
              // in-place replacement.  Mark it before services are built so
              // Mesh excludes only this same-host predecessor until the
              // replacement receipt either retires or releases it.
              replacingContainer->destructionWaiterDeploymentID = plan.config.deploymentID();
              // Retained-storage recovery: the predecessor's UUID never
              // returns, and its retirement names this container.
              replacingContainer->statefulRetirementReplacementUUID = container->uuid;
            }

            if constexpr (std::is_same_v<T, StatefulWork>)
            {
              if (prodigyGraphDeploymentPlanCanonical(plan, true)) {
                configureGraphCatchupTopology(container);
              }
              // Only a member built from nothing may start empty, and only
              // until it first reports healthy.
              container->initialEmptyStoreAuthorized =
                  prodigyStatefulConstructionAuthorizesEmptyStore(work.lifecycle, work.data);
            }
            setupContainerServices(container);
            if (const auto *move = thisBrain->memberRelocation(container->deploymentID);
                move && move->replacementContainerUUID == container->uuid)
            {
              // Keep ordinary moves dormant. An enrolled replacement can pair
              // at health without taking its live predecessor's slot.
              auto client = container->advertisements.find(container->effectiveStatefulMeshRoles(plan).client);
              if (client != container->advertisements.end())
              {
                auto found = thisBrain->containers.find(move->relocationSourceUUID);
                auto *source = found == thisBrain->containers.end() ? nullptr : found->second;
                const bool standby = move->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember &&
                    thisBrain->conditionalSlotApplications.contains(plan.config.applicationID) &&
                    thisBrain->conditionalStandbyRevision(plan.config.applicationID) && source && containers.contains(source) &&
                    source->state == ContainerState::healthy && source->runtimeReady && source->shardGroup == container->shardGroup &&
                    prodigyConditionalRelocationStandby(*move, source->explicitStatefulTopology, container->explicitStatefulTopology);
                client->second.startAt = standby ? ContainerState::healthy : ContainerState::none;
              }
            }

            ApplicationConfig containerConfig = resourceConfigForContainer(container);
            container->runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(containerConfig));
            container->runtime_memoryMB = containerConfig.totalMemoryMB();
            container->runtime_storageMB = containerConfig.totalStorageMB();
            pinStatefulLaunchTopology(container, containerConfig);
            if (container->isStateful && !initialOperationID &&
                !container->explicitStatefulTopology.hasConditionalSlotExtension())
              container->explicitStatefulTopology.conditionalSlotRevision =
                  thisBrain->conditionalStandbyRevision(plan.config.applicationID);
            ContainerPlan containerPlan = container->generatePlan(plan, nShardGroups, &containerConfig);
            if (containerPlan.isStateful)
            {
              prodigyPopulateDefaultStatefulTopology(containerPlan.statefulTopology, containerPlan.shardGroup, containerPlan.config);
            }
            containerPlan.hasCredentialBundle = credentialPlan.hasCredentialBundle;
            containerPlan.credentialBundle = std::move(credentialPlan.credentialBundle);
            container->hasCredentialBundle = containerPlan.hasCredentialBundle;
            container->credentialBundle = containerPlan.credentialBundle;
            container->hasPendingCredentialBundle = false;
            container->pendingCredentialBundle = {};
            NeuronContainerMetricPolicy metricPolicy = deriveNeuronMetricPolicyForDeployment(plan);

            NeuronContainerBootstrap bootstrap;
            bootstrap.plan = std::move(containerPlan);
            bootstrap.metricPolicy = metricPolicy;
            container->holdPlanPairings(bootstrap.plan);

            String buffer;
            BitseryEngine::serialize(buffer, bootstrap);
            queueDurableContainerSpin(
                machine,
                container->uuid,
                replaceContainerUUID,
                std::move(buffer),
                bootstrap.plan, initialOperationID);

            if (state == DeploymentState::failed)
            {
              cancelDeploymentWork(currentlyExecutingWork);
              credentialLaunchFailed = true;
              break;
            }

#if PRODIGY_DEBUG
            PRODIGY_DEBUG_LOG( "schedule spinContainer deploymentID=%llu appID=%u machinePrivate4=%u containerUUID=%llu replaceUUID=%llu state=%d waitingBefore=%llu\n",
                         (unsigned long long)plan.config.deploymentID(),
                         unsigned(plan.config.applicationID),
                         (machine ? unsigned(machine->private4) : 0u),
                         (unsigned long long)container->uuid,
                         (unsigned long long)replaceContainerUUID,
                         int(state),
                         (unsigned long long)waitingOnContainers.size());
#endif

            if (container->whiteholes.empty() == false)
            {
              thisBrain->sendNeuronOpenSwitchboardWhiteholes(container, container->whiteholes);
            }

            if (plan.config.type == ApplicationType::task)
            {
              thisBrain->noteTaskAttemptAssigned(plan, *container);
            }
            else
            {
              waitingOnContainers.insert_or_assign(container, ContainerState::healthy);
            }
            if constexpr (std::is_same_v<T, StatefulWork>)
            {
              // Bind a constructive pair: its predecessor may retire only
              // behind this exact successor, and only if it obtains data
              // from its peers rather than starting empty.
              StatefulWork *linked = work.next ? std::get_if<StatefulWork>(work.next) : nullptr;
              if (work.lifecycle == LifecycleOp::construct && linked != nullptr &&
                  linked->lifecycle == LifecycleOp::destruct && linked->oldContainer != nullptr)
              {
                // The predecessor's eventual retirement notice follows this
                // successor's pairings.
                linked->oldContainer->statefulRetirementReplacementUUID = container->uuid;
              }
              if (work.lifecycle == LifecycleOp::construct && linked != nullptr &&
                  linked->lifecycle == LifecycleOp::destruct && linked->oldContainer != nullptr &&
                  work.data != DataStrategy::genesis && work.data != DataStrategy::none &&
                  routineStatefulVersionChange())
              {
                routineStatefulRetirementSuccessors.insert_or_assign(linked->oldContainer->uuid, container->uuid);
              }
            }
            container->plannedWork = nullptr;
            if (replacingContainer)
            {
              replacingContainer->plannedWork = nullptr;
            }

            break;
          }
        case LifecycleOp::destruct:
          {
            // we get 1 container to destroy
            ContainerView *container = work.oldContainer;
            assert(container != nullptr && "LifecycleOp::destruct requires oldContainer");

            if (container->plannedWork)
            {
              cancelDeploymentWork(container->plannedWork);
            }

            ApplicationDeployment *destructionOwner = containerDeploymentOwner(container);

            // A destruction scheduled ahead of its replacement links forward
            // to that still-queued construction. (A constructive pair links
            // back instead; its successor was recorded when it launched, and
            // that executed work may already be recycled.)
            if (DeploymentWork *linked = work.next; linked != nullptr)
            {
              WorkBase *linkedWork = linked->getBase();
              if (linkedWork != nullptr && linkedWork->lifecycle == LifecycleOp::construct &&
                  linkedWork->container != nullptr && linkedWork->container != container)
              {
                container->statefulRetirementReplacementUUID = linkedWork->container->uuid;
              }
            }

            container->destructionWaiterDeploymentID = plan.config.deploymentID();
            const bool drainTCP = choosePlannedStopDrain(destructionOwner, container);
            if (drainTCP)
            {
              // Every application drains the same way. Keep placement,
              // pairings, ports and the exact process alive until every router
              // has withdrawn new admissions; Neuron then stops it and kills it
              // if it has not exited within prodigyStatelessStopTimeoutSeconds.
              waitingOnContainers.insert_or_assign(container, ContainerState::destroyed);
              container->plannedWork = nullptr;
              thisBrain->sendNeuronOpenSwitchboardWormholes(container, container->wormholes);
            }
            else
            {
              destructionOwner->destructContainer(container, false);
              queueSend(machine, NeuronTopic::killContainer, container->uuid);
              waitingOnContainers.insert_or_assign(container, ContainerState::destroyed);
              container->plannedWork = nullptr;
            }

            break;
          }
        case LifecycleOp::none:
          break;
      }

      if constexpr (std::is_same_v<T, StatelessWork>)
      {
        if (work.ticket)
        {
          completeCompactionTicketWork(work.ticket);
        }
      }
    };

    CoroutineStack *coro = new CoroutineStack();

    schedulingStack.execution = coro;

    if (waiter)
    {
      schedulingStack.waiters.push_back(waiter);
    }

  drainSchedulingQueue:
    for (auto it = toSchedule.begin(); it != toSchedule.end(); it = toSchedule.erase(it))
    {
      DeploymentWork *workAnon = *it;
      currentlyExecutingWork = workAnon;
      if (StatelessWork *work = std::get_if<StatelessWork>(workAnon))
      {
        if (work->ticket && work->ticket->orchestrator == this)
        {
          if (work->ticket->pendingCompactions.size() > 0) // we need to wait for other deployments to complete compaction work for us before we can continue
          {
            waitingOnCompactions = true;
            work->ticket->waitingOnCompactions = true;
            nSuspended += 1;
            co_await coro->suspend();
            nSuspended -= 1;
          }

          // compactions complete
          waitingOnCompactions = false;
          delete work->ticket;
        }
        else
        {
          if (last != LifecycleOp::none && last != work->lifecycle)
          {
            // wait for confirmations
            nSuspended += 1;
            co_await coro->suspend();
            nSuspended -= 1;
          }

          executeWork(*work);
        }
      }
      else if (StatefulWork *work = std::get_if<StatefulWork>(workAnon))
      {
        // we always start with updates in place, then one or more of those isn't possible
        // we alternate between creation and destructions

        bool waitForConfirmation = false;
        switch (last)
        {
          case LifecycleOp::construct:
            {
              // Initial stateful bring-up can require multiple constructive siblings
              // to exist before any one replica becomes healthy. Launch the whole
              // constructive set, then wait on health after the queue drains.
              waitForConfirmation = (work->lifecycle != LifecycleOp::construct);
              break;
            }
          case LifecycleOp::updateInPlace:
          case LifecycleOp::replaceOnMachine:
            {
              waitForConfirmation = true;
              break;
            }
          case LifecycleOp::destruct:
            {
              // Destroy-first pairing: a successor that takes its paired
              // predecessor's machine starts only once that predecessor is
              // destroyed, so the machine never runs both.
              // The executed destruction's work is already released, so
              // its pairing was recorded before it ran.
              waitForConfirmation = workAnon == destroyFirstSuccessor && work->container != nullptr &&
                  work->container->machine == destroyFirstMachine;
              break;
            }
          case LifecycleOp::none:
            {
              break;
            }
        }

        if (waitForConfirmation)
        {
          nSuspended += 1;
          co_await coro->suspend();
          nSuspended -= 1;
        }

        // A routine stateful version change re-checks its policy before every
        // step: a dead successor or an unhealthy remaining member stops the
        // rollout before another member goes down, and a predecessor retires
        // only behind its own healthy, runtime-ready successor.
        String routineRefusal = {};
        if (state != DeploymentState::failed && routineStatefulVersionChange())
        {
          // A member updated in place serves again only once it is healthy
          // and runtime-ready in its new binary; only then may the next one
          // go down.
          while (work->lifecycle == LifecycleOp::updateInPlace && state != DeploymentState::failed &&
                 routineStatefulSuccessorFailed == false)
          {
            ContainerView *notReady = inPlaceUpdatedMemberNotReady();
            if (notReady == nullptr) break;
            routineStatefulReadyWaiter = notReady->uuid;
            waitingOnContainers.insert_or_assign(notReady, ContainerState::healthy);
            nSuspended += 1;
            co_await coro->suspend();
            nSuspended -= 1;
            routineStatefulReadyWaiter = 0;
          }
          // No member goes down for a same-container update while any
          // connected Neuron runs an older Prodigy than this Brain.  The
          // rollout stays pending, reported, and resumes when the last one
          // registers at the current version.
          while (work->lifecycle == LifecycleOp::updateInPlace && state != DeploymentState::failed &&
                 routineStatefulSuccessorFailed == false && holdInPlaceRolloutForNeuronVersions())
          {
            nSuspended += 1;
            co_await coro->suspend();
            nSuspended -= 1;
          }
          routineRefusal = routineStatefulVersionChangeRefusal(
              (work->lifecycle == LifecycleOp::updateInPlace || work->lifecycle == LifecycleOp::replaceOnMachine)
                  ? work->oldContainer : nullptr);
          while (routineRefusal.empty() && work->lifecycle == LifecycleOp::destruct)
          {
            ContainerView *successor = nullptr;
            RoutineStatefulRetirementGate gate = routineStatefulRetirementGate(work->oldContainer, successor, routineRefusal);
            if (gate != RoutineStatefulRetirementGate::waitForSuccessor) break;
            routineStatefulReadyWaiter = successor->uuid;
            waitingOnContainers.insert_or_assign(successor, ContainerState::healthy);
            nSuspended += 1;
            co_await coro->suspend();
            nSuspended -= 1;
            routineStatefulReadyWaiter = 0;
            if (state == DeploymentState::failed) break;
            routineRefusal = routineStatefulVersionChangeRefusal();
          }
        }

        if (routineRefusal.size() > 0)
        {
          restoreAbandonedRoutineStatefulPredecessors();
          failRoutineStatefulVersionChange(routineRefusal);
          cancelDeploymentWork(currentlyExecutingWork);
          credentialLaunchFailed = true;
        }
        else
        {
          if (work->lifecycle == LifecycleOp::destruct && work->oldContainer != nullptr)
          {
            // Only now does a reserved donor leave service. destructContainer
            // accounts for its healthy slot when it sees aboutToDestroy.
            if (work->oldContainer->state == ContainerState::healthy)
              work->oldContainer->state = ContainerState::aboutToDestroy;
            routineStatefulRetirementSuccessors.erase(work->oldContainer->uuid);
            destroyFirstSuccessor = work->next;
            destroyFirstMachine = work->oldContainer->machine;
          }
          executeWork(*work);
        }
      }

      if (credentialLaunchFailed)
      {
        currentlyExecutingWork = nullptr;
        Vector<DeploymentWork *> abandonedWork = toSchedule;
        toSchedule.erase(workAnon);
        relinquishDeploymentWork(workAnon);
        for (DeploymentWork *abandoned : abandonedWork)
        {
          if (abandoned != workAnon)
          {
            cancelDeploymentWork(abandoned);
          }
        }
        break;
      }

      currentlyExecutingWork = nullptr;
      relinquishDeploymentWork(workAnon);
    }

    if (initialOperationID)
    {
      initialOperationID = 0;
      if (!credentialLaunchFailed) stageInitialServingBatch();
    }
    if (waitingOnContainers.size() > 0)
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG( "schedule waiting deploymentID=%llu waitingOnContainers=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   (unsigned long long)waitingOnContainers.size());
#endif
      nSuspended += 1;
      co_await coro->suspend();
      nSuspended -= 1;
    }
    // A recovered constructive transition may have a healthy successor but
    // no queued deletion for one or more still-owned predecessor members.
    // Rejoin the ordinary scheduler and its terminal ACK wait.
    if (state == DeploymentState::deploying && plan.isStateful && previous &&
        nTarget() > 0 && nDeployed() >= nTarget() && nHealthy() >= nTarget())
    {
      const uint64_t predecessorID = previous->plan.config.deploymentID();
      Vector<ContainerView *> unplanned;
      for (ContainerView *container : previous->containers)
      {
        if (container == nullptr || container->machine == nullptr ||
            container->deploymentID != predecessorID ||
            container->applicationID != plan.config.applicationID ||
            container->plannedWork != nullptr ||
            container->state == ContainerState::aboutToDestroy ||
            container->state == ContainerState::destroying ||
            container->state == ContainerState::destroyed) continue;
        unplanned.push_back(container);
      }
      for (ContainerView *container : unplanned) scheduleStatefulDestruction(container);
    }
    // A successor that found no machine free of its group's live members
    // waited. Each retired predecessor can free one; place the waiting
    // successors on ready machines now. No progress leaves them waiting.
    if (state == DeploymentState::deploying && plan.isStateful && previous && toSchedule.empty() &&
        waitingOnContainers.empty() && nTarget() > 0 && nDeployed() < nTarget() &&
        std::any_of(previous->containers.begin(), previous->containers.end(), [](const ContainerView *container) {
          return container != nullptr && container->plannedWork == nullptr && !routineStatefulMemberRetiring(container);
        }))
    {
      architect(nullptr, false, false, false);
    }
    if (toSchedule.empty() == false)
    {
      last = LifecycleOp::none;
      goto drainSchedulingQueue;
    }

    for (CoroutineStack *waiter : schedulingStack.waiters)
    {
      waiter->co_consume();
    }

    schedulingStack.waiters.clear();
    schedulingStack.execution = nullptr;
    if (consumingSchedulingExecution)
    {
      retiredSchedulingExecution = coro;
    }
    else
    {
      delete coro;
    }

    if (operatorCancellationOwnsTransition &&
        containers.empty() && waitingOnContainers.empty() &&
        schedulingStack.execution == nullptr && retiredSchedulingExecution == nullptr &&
        consumingSchedulingExecution == false)
    {
      thisBrain->operatorCancellationContainersTerminated(this);
    }

    if (state == DeploymentState::deploying)
    {
      if (plan.config.type != ApplicationType::task &&
          nDeployed() < nTarget())
      {
        co_return;
      }
      // Nothing is awaited, yet a member counted as deployed is not
      // healthy: the deployment is not complete and is never reported so.
      if (plan.config.type != ApplicationType::task && nHealthy() < nTarget())
      {
        String message = {};
        message.snprintf<"{itoa} of {itoa} members are healthy; the deployment is not complete"_ctv>(
            uint64_t(nHealthy()), uint64_t(nTarget()));
        thisBrain->pushSpinApplicationProgressToMothership(this, message);
        completionAwaitsHealth = true;
        co_return;
      }
      // Healthy is not reachable: the deployment is up for external clients
      // only once every healthy member's wormhole routes are applied.
      if (plan.config.type != ApplicationType::task && nHealthyAwaitingWormholeRoutes() > 0)
      {
        String message = {};
        describeHealthyAwaitingWormholeRoutes(message);
        thisBrain->pushSpinApplicationProgressToMothership(this, message);
        completionAwaitsHealth = true;
        co_return;
      }

      if (plan.config.type == ApplicationType::task)
      {
        thisBrain->pushSpinApplicationProgressToMothership(this, "task attempt dispatched"_ctv);
      }
      else
      {
        thisBrain->pushSpinApplicationProgressToMothership(this, "all containers are deployed and healthy"_ctv);
      }
      if (setDeploymentRunning() && plan.config.type != ApplicationType::task)
        thisBrain->spinApplicationFin(this);
    }

    if (isDecommissioning())
    {
      rollForward();
    }
  }

  // A routine stateful version change follows its plan.  A worker-topology
  // upgrade and an operator cancellation own their own durable handoff
  // protocols and remain the preferred paths when they apply; they are not
  // routine and identify themselves below.  Every other same-application
  // version change of a live stateful predecessor is routine:
  //
  // - stateful.allowUpdateInPlace: each member that fits on its own machine is
  //   updated in place: it keeps its container (UUID, network identity,
  //   cgroup, storage) and only its binary is replaced.  It persists its
  //   state on shutdown and catches up from its siblings on restart.  The
  //   serial executor waits for each updated member to be healthy and
  //   runtime-ready before the next member goes down, so at most one member
  //   is down at a time.  prodigy/container.inplace.update.h
  // - moveConstructively: every other member is replaced constructively, one
  //   member at a time.  The successor seeds from the surviving members and
  //   its predecessor retires only after that exact successor is healthy and
  //   runtime-ready.
  // - neither (or in place only, for a member that cannot update in place):
  //   refused.  Destroying a stateful member before its successor holds the
  //   data is not a supported replacement.
  //
  // A predecessor that is not observed healthy, a successor that dies before
  // becoming healthy, and any retirement that is not covered by a healthy
  // runtime-ready successor fail the deployment closed without taking
  // another member down.
  bool routineStatefulVersionLineage(void) const
  {
    return plan.isStateful && previous != nullptr && previous->plan.isStateful &&
        plan.config.applicationID == previous->plan.config.applicationID &&
        plan.config.versionID != previous->plan.config.versionID &&
        !statefulWorkerTopologyUpgradePending && !previous->statefulWorkerTopologyUpgradePending &&
        !operatorCancellationOwnsTransition && !previous->operatorCancellationOwnsTransition;
  }

  bool routineStatefulVersionChange(void) const
  {
    if (!routineStatefulVersionLineage())
    {
      return false;
    }

    // Until the predecessor has reached the terminal destroyed state, it may
    // still own storage or serve a route.
    return std::any_of(previous->containers.begin(), previous->containers.end(),
                       [](const ContainerView *container) {
                         return container != nullptr && container->state != ContainerState::destroyed;
                       });
  }

  static bool routineStatefulMemberRetiring(const ContainerView *container)
  {
    return container->state == ContainerState::aboutToDestroy ||
        container->state == ContainerState::destroying ||
        container->state == ContainerState::destroyed;
  }

  // Empty when the routine transition may take its next step. `replacing` is
  // the predecessor an in-place step is about to take down; every other live
  // predecessor must still be healthy.  Runtime inventory can be stale across
  // a controller restart, so a predecessor that has not been observed healthy
  // never authorizes taking another member down.
  String routineStatefulVersionChangeRefusal(const ContainerView *replacing = nullptr) const
  {
    String reason = {};
    if (!routineStatefulVersionChange()) return reason;
    if (!plan.stateful.allowUpdateInPlace && !plan.moveConstructively)
    {
      reason.assign("stateful version change refused: the plan allows neither update in place nor constructive replacement, so a member would be retired before its successor holds its data"_ctv);
      return reason;
    }
    if (routineStatefulSuccessorFailed)
    {
      reason.assign("stateful version change halted: a successor member failed before becoming healthy, so no further member is taken down"_ctv);
      return reason;
    }
    for (const ContainerView *container : previous->containers)
    {
      if (container == nullptr || container == replacing || routineStatefulMemberRetiring(container)) continue;
      // The member whose update a former master left in flight is the one
      // already down; it is updated first.
      if (inPlaceRecoveredFirstMember != 0 && container->uuid == inPlaceRecoveredFirstMember) continue;
      if (container->state != ContainerState::healthy)
      {
        reason.snprintf<"stateful version change refused: predecessor member {itoa} is in state {itoa}, not healthy; replacing another member would take more than one member down"_ctv>(
            uint64_t(container->uuid), uint64_t(container->state));
        return reason;
      }
    }
    return reason;
  }

  // After a placement pass: `unplaced` are the members it could not place on
  // a known machine, `placedFromClaims` those it placed on claimed machines,
  // and `refusedBySeparation` the groups some machine refused only because it
  // already hosts a live member of that group. Members stay waiting; this
  // only reports the wait, and logs and announces it once per blocked group.
  void noteShardGroupSeparationHold(const Vector<uint32_t>& unplaced, const Vector<uint32_t>& placedFromClaims,
                                    const Vector<uint32_t>& refusedBySeparation)
  {
    Vector<uint32_t> remaining = unplaced;
    for (uint32_t shardGroup : placedFromClaims)
    {
      if (auto it = std::find(remaining.begin(), remaining.end(), shardGroup); it != remaining.end())
      {
        remaining.erase(it);
      }
    }

    uint32_t blockedShardGroup = UINT32_MAX;
    uint32_t machinesNeeded = 0;
    for (uint32_t shardGroup : remaining)
    {
      if (std::find(refusedBySeparation.begin(), refusedBySeparation.end(), shardGroup) == refusedBySeparation.end())
      {
        continue;
      }

      // One machine takes at most one member of a group.
      uint32_t members = uint32_t(std::count(remaining.begin(), remaining.end(), shardGroup));
      if (members > machinesNeeded)
      {
        machinesNeeded = members;
        blockedShardGroup = shardGroup;
      }
    }

    if (blockedShardGroup == UINT32_MAX)
    {
      separationBlockedShardGroup = UINT32_MAX;
      separationMachinesNeeded = 0;
      separationRolloutHold.clear();
      return;
    }

    const bool announce = separationBlockedShardGroup != blockedShardGroup;
    separationBlockedShardGroup = blockedShardGroup;
    separationMachinesNeeded = machinesNeeded;
    separationRolloutHold.clear();
    separationRolloutHold.snprintf<"blocked: no machine without a member of shard group {itoa}; {itoa} more machines free of it needed"_ctv>(
        blockedShardGroup, machinesNeeded);
    if (announce)
    {
      std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                   static_cast<unsigned long long>(plan.config.deploymentID()), separationRolloutHold.c_str());
      thisBrain->pushSpinApplicationProgressToMothership(this, separationRolloutHold);
    }
  }

  void failRoutineStatefulVersionChange(String reason)
  {
    if (state == DeploymentState::failed) return;
    std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                 static_cast<unsigned long long>(plan.config.deploymentID()), reason.c_str());
    state = DeploymentState::failed;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    thisBrain->deploymentFailed(this, plan.config.applicationID, plan.config.deploymentID(),
                                reason, generateReport());
  }

  bool rejectRefusedRoutineStatefulVersionChange()
  {
    String refusal = routineStatefulVersionChangeRefusal();
    if (refusal.empty()) return false;
    failRoutineStatefulVersionChange(refusal);
    return true;
  }

  enum class RoutineStatefulRetirementGate : uint8_t {
    retire,
    waitForSuccessor,
    refuse
  };

  // A routine predecessor retires only behind the exact constructive successor
  // the executor launched for it, once that successor is healthy and
  // runtime-ready.  Without such a successor, a predecessor may retire only
  // when this deployment's own healthy, runtime-ready members already cover
  // its full target (a recovered transition whose links were lost).  A plan
  // that would retire predecessors ahead of their successors, including a
  // whole-set replacement, never satisfies either condition.
  RoutineStatefulRetirementGate routineStatefulRetirementGate(
      ContainerView *predecessor, ContainerView *&successor, String& reason)
  {
    successor = nullptr;
    if (!routineStatefulVersionChange() || predecessor == nullptr || !previous->containers.contains(predecessor))
      return RoutineStatefulRetirementGate::retire;

    if (auto linked = routineStatefulRetirementSuccessors.find(predecessor->uuid);
        linked != routineStatefulRetirementSuccessors.end())
    {
      auto canonical = thisBrain->containers.find(linked->second);
      ContainerView *candidate = canonical == thisBrain->containers.end() ? nullptr : canonical->second;
      if (candidate == nullptr || !containers.contains(candidate) || routineStatefulMemberRetiring(candidate))
      {
        reason.snprintf<"stateful version change halted: the constructive successor of member {itoa} is gone, so that member is retained"_ctv>(
            uint64_t(predecessor->uuid));
        return RoutineStatefulRetirementGate::refuse;
      }
      if (candidate->state == ContainerState::healthy && candidate->runtimeReady)
        return RoutineStatefulRetirementGate::retire;
      successor = candidate;
      return RoutineStatefulRetirementGate::waitForSuccessor;
    }

    bool covered = nTarget() > 0 && nHealthy() >= nTarget();
    ContainerView *notReady = nullptr;
    for (ContainerView *container : containers)
    {
      if (!covered) break;
      if (container == nullptr || container->state == ContainerState::destroyed) continue;
      if (container->state != ContainerState::healthy) covered = false;
      else if (!container->runtimeReady && notReady == nullptr) notReady = container;
    }
    if (covered && notReady != nullptr)
    {
      successor = notReady;
      return RoutineStatefulRetirementGate::waitForSuccessor;
    }
    if (covered) return RoutineStatefulRetirementGate::retire;
    reason.snprintf<"stateful version change refused: member {itoa} would be retired before a healthy runtime-ready successor holds its data; replacement must be in place or constructive, one member at a time"_ctv>(
        uint64_t(predecessor->uuid));
    return RoutineStatefulRetirementGate::refuse;
  }

  // Abandoning queued routine work must not leave a still-serving predecessor
  // marked for retirement: its planned destruction never ran.
  void restoreAbandonedRoutineStatefulPredecessors(void)
  {
    if (previous == nullptr) return;
    for (DeploymentWork *meta : toSchedule)
    {
      StatefulWork *work = meta ? std::get_if<StatefulWork>(meta) : nullptr;
      if (work == nullptr || work->lifecycle != LifecycleOp::destruct || work->oldContainer == nullptr) continue;
      ContainerView *container = work->oldContainer;
      if (previous->containers.contains(container) && container->state == ContainerState::aboutToDestroy)
        container->state = ContainerState::healthy;
    }
  }

  // A member keeps its container only when nothing the container owns would
  // change.  Whitehole bindings and GPU devices stay with the container, and
  // the Neuron refuses any change of identity, ownership or isolation mode.
  // A healthy member, or the one whose update a former master left in
  // flight: its Neuron may have stopped the old process already.
  bool inPlaceMemberStateEligible(const ContainerView *container) const
  {
    return container->state == ContainerState::healthy ||
        (container->uuid == inPlaceRecoveredFirstMember && inPlaceRecoveredFirstMember != 0 &&
         container->state == ContainerState::scheduled);
  }

  bool reservedUpgradeEligible(const ContainerView *member) const
  {
    if (!thisBrain || !previous || !member || !member->uuid || !member->machine ||
        !plan.stateful.allowUpdateInPlace || !member->isStateful || !member->runtimeReady ||
        member->deploymentID != previous->plan.config.deploymentID() ||
        member->applicationID != plan.config.applicationID ||
        member->deploymentID == plan.config.deploymentID()) return false;
    auto found = thisBrain->containers.find(member->uuid);
    if (found == thisBrain->containers.end() || found->second != member ||
        !member->machine->containersByDeploymentID.hasEntryFor(member->deploymentID, found->second)) return false;
    const auto current = previous->resourceConfigForContainer(member);
    return current.filesystemMB == previous->plan.config.filesystemMB &&
           current.storageMB == previous->plan.config.storageMB &&
           member->runtime_storageMB == current.totalStorageMB() &&
           member->machine->canFundInPlaceUpgrade(current, plan.config);
  }

  // Do not send or replay a funded update on an unverified replacement
  // stream. The existing inventory/receipt path can retry the same command.
  bool inPlaceCommandSupported(ContainerView *member, const InPlaceAdoption& adoption) const
  {
    return !adoption.reservedUpgradeMachine ||
           (member && member->machine && member->machine->uuid == adoption.reservedUpgradeMachine &&
            member->machine->canFundInPlaceUpgrade(adoption.predecessorConfig, plan.config));
  }

  bool statefulMemberCanUpdateInPlace(const ContainerView *container) const
  {
    if (previous == nullptr || container == nullptr || container->machine == nullptr ||
        inPlaceMemberStateEligible(container) == false || container->fragment == 0 || container->isStateful == false)
    {
      return false;
    }
    const ApplicationConfig& current = previous->plan.config;
    if (container->whiteholes.empty() == false || plan.whiteholes.empty() == false)
    {
      return false;
    }
    if (applicationRequiredWholeGPUs(plan.config) != applicationRequiredWholeGPUs(current) ||
        applicationRequiredGPUMemoryMB(plan.config) > applicationRequiredGPUMemoryMB(current))
    {
      return false;
    }
    if (plan.config.runAsID != current.runAsID ||
        applicationUsesSharedCPUs(plan.config) != applicationUsesSharedCPUs(current) ||
        plan.config.nLogicalCores != current.nLogicalCores ||
        applicationRequestedCPUMillis(plan.config) != applicationRequestedCPUMillis(current) ||
        plan.config.isolatedChildMemoryMB != current.isolatedChildMemoryMB ||
        plan.config.isolatedChildCgroups != current.isolatedChildCgroups ||
        (plan.config.backgroundChildMemoryPercent == 0) != (current.backgroundChildMemoryPercent == 0))
    {
      return false;
    }
    if ((plan.config.storageMB == 0) != (current.storageMB == 0) || plan.config.storageMB < current.storageMB)
    {
      return false;
    }
    return true;
  }

  // Moves a live predecessor member into this deployment for a same-container
  // update.  UUID, fragment, mesh address, machine and storage stay as they
  // are.  The member keeps serving its predecessor services: the mesh is not
  // touched until its Neuron reports that the process is stopping.
  // Declares this deployment's services on a view: the plan's own, then the
  // generated ones.  `activate` puts the services that start at `scheduled`
  // on the mesh at once; a same-container update declares them without
  // touching the mesh.  A service named in `inheritedPorts` keeps that port.
  void declareContainerServices(ContainerView *container, bool isStateful, DataStrategy data, bool activate,
                                const bytell_hash_map<uint64_t, uint16_t>& inheritedPorts)
  {
    auto setupAdvertisement = [&](uint64_t service, ContainerState startAt, ContainerState stopAt, uint16_t port = 0, ServiceUserCapacity userCapacity = {}) -> void {
      if (port == 0)
      {
        if (auto inherited = inheritedPorts.find(service); inherited != inheritedPorts.end())
        {
          port = inherited->second;
        }
        else
        {
          port = container->getRandomAdvertisementPort(); // assign dynamically
        }
      }

      Advertisement advertisement(service, startAt, stopAt, port);
      advertisement.userCapacity = userCapacity;
      container->advertisements.emplace(service, advertisement);
      container->advertisingOnPorts.insert(port);

      if (startAt == ContainerState::scheduled && activate)
      {
        thisBrain->mesh->advertise(service, container, port, false);
      }
    };

    auto setupSubscription = [&](uint64_t service, ContainerState startAt, ContainerState stopAt, SubscriptionNature nature) -> void {
      container->subscriptions.emplace(service, Subscription(service, startAt, stopAt, nature));

      if (startAt == ContainerState::scheduled && activate)
      {
        thisBrain->mesh->subscribe(service, container, nature, false);
      }
    };

    ProdigyContainerServiceDefinitionContext definitionContext = {};
    definitionContext.isStateful = isStateful;
    if (isStateful)
    {
      definitionContext.roles = container->effectiveStatefulMeshRoles(plan);
      definitionContext.topology = container->effectiveStatefulTopology(plan);
      // Every member declares its group's client role and gets its port at
      // launch; a single holder is enforced by the mesh gate.
      definitionContext.advertiseClient = definitionContext.roles.client != 0;
      definitionContext.dataStrategy = data;
      definitionContext.nShardGroups = nShardGroups;
      if (data == DataStrategy::sharding)
      {
        for (uint32_t shardGroup = 0; shardGroup < (nShardGroups - 1); ++shardGroup)
        {
          definitionContext.priorShardRoles.push_back(statefulMeshRolesForShardGroup(shardGroup));
        }
      }
    }

    ProdigyContainerServiceDefinitions definitions = {};
    if (prodigyBuildContainerServiceDefinitions(plan, definitionContext, definitions) == false)
    {
      basics_log("schedule could not build container service definitions deploymentID=%llu appID=%u\n",
                 (unsigned long long)plan.config.deploymentID(), unsigned(plan.config.applicationID));
      return;
    }
    // Preserve the established mesh activation order: explicit services,
    // then generated advertisements, then generated subscriptions.
    for (uint32_t index = 0; index < plan.subscriptions.size(); ++index)
    {
      const Subscription& subscription = definitions.subscriptions[index];
      setupSubscription(subscription.service, subscription.startAt, subscription.stopAt, subscription.nature);
    }
    for (const Advertisement& advertisement : definitions.advertisements)
    {
      setupAdvertisement(advertisement.service, advertisement.startAt, advertisement.stopAt, advertisement.port, advertisement.userCapacity);
    }
    for (uint32_t index = plan.subscriptions.size(); index < definitions.subscriptions.size(); ++index)
    {
      const Subscription& subscription = definitions.subscriptions[index];
      setupSubscription(subscription.service, subscription.startAt, subscription.stopAt, subscription.nature);
    }
  }

  bool adoptPredecessorMemberForInPlaceUpdate(ContainerView *container, StatefulWork& work)
  {
    ApplicationDeployment *source = previous;
    if (thisBrain == nullptr || source == nullptr || container == nullptr || container->machine == nullptr ||
        source->containers.contains(container) == false ||
        container->deploymentID != source->plan.config.deploymentID() ||
        inPlaceMemberStateEligible(container) == false || container->isStateful == false ||
        inPlaceAdoptions.contains(container->uuid) ||
        (work.reservedUpgradeMachine &&
         (work.machine != container->machine || work.oldContainer != container ||
          work.reservedUpgradeMachine != container->machine->uuid || !reservedUpgradeEligible(container))))
    {
      return false;
    }

    Machine *machine = container->machine;
    const uint32_t shardGroup = container->shardGroup;
    InPlaceAdoption record = {};
    record.reservedUpgradeMachine = work.reservedUpgradeMachine;
    record.predecessorDeploymentID = source->plan.config.deploymentID();
    record.predecessorConfig = source->resourceConfigForContainer(container);
    record.runtimeReady = container->runtimeReady;
    record.predecessor.capture(container);

    // Leave the predecessor without retiring anything: its health count and
    // reservation end here, and its client role is not passed to a sibling.
    if (container->state == ContainerState::healthy) switch (container->lifetime)
    {
      case ApplicationLifetime::canary:
      {
        if (source->nHealthyCanary > 0) source->nHealthyCanary -= 1;
        break;
      }
      case ApplicationLifetime::base:
      {
        if (source->nHealthyBase > 0) source->nHealthyBase -= 1;
        break;
      }
      case ApplicationLifetime::surge:
      {
        if (source->nHealthySurge > 0) source->nHealthySurge -= 1;
        break;
      }
    }
    source->waitingOnContainers.erase(container);
    source->releaseContainerPlacementCounts(container);
    source->containers.erase(container);
    while (source->containersByShardGroup.eraseEntry(shardGroup, container))
    {
    }
    prodigyCreditMachineScalarResources(machine, record.predecessorConfig, 1);

    machine->removeContainerIndexEntry(record.predecessorDeploymentID, container);
    container->deploymentID = plan.config.deploymentID();
    machine->upsertContainerIndexEntry(container->deploymentID, container);
    containers.insert(container);
    containersByShardGroup.insert(shardGroup, container);

    // This deployment's planned reservation now belongs to the member.
    work.inPlaceReservationHeld = false;
    container->inPlaceUpdateReceiptPending = true;
    container->statefulInPlaceUpdateOpen = true;
    inPlaceUpdatedMembers.insert(container->uuid);
    inPlaceAdoptions.insert_or_assign(container->uuid, std::move(record));
    if (inPlaceRecoveredFirstMember == container->uuid) inPlaceRecoveredFirstMember = 0;
    return true;
  }

  // The Neuron is stopping the old process: withdraw its services now and
  // declare the successor's on the same view, as for a launch.
  void applyInPlaceSuccessorServices(ContainerView *container, InPlaceAdoption& adoption)
  {
    if (adoption.servicesSwapped) return;
    adoption.servicesSwapped = true;
    // The old process is stopping and takes its pairings with it.
    container->releaseHeldPairings();
    if (thisBrain != nullptr && thisBrain->mesh != nullptr)
    {
      thisBrain->mesh->stopAllSubscriptions(container);
      thisBrain->mesh->stopAllAdvertisments(container);
    }
    adoption.successor.apply(container);
    container->state = ContainerState::scheduled;
    container->runtimeReady = false;
    // A quarantine was reported by the process that is stopping: the new one
    // reports its own, under the successor's identity.
    container->statefulReseedControlGeneration = 0;
    container->statefulReseedAuthorityEpoch = 0;
    container->statefulReseedCrashCount = 0;
    container->reconcileMeshAgainstState(false);
  }

  // The new process starts after the old one has stopped, so its startup plan
  // carries the pairings the swap just keyed, never the old process's.  The
  // same command, with the member's current pairings, reaches its Neuron
  // before it starts the new binary; one that arrives later is superseded by
  // the replay at the new process's runtime readiness.
  void sendInPlaceStartupPairings(ContainerView *container, InPlaceAdoption& adoption)
  {
    if (container == nullptr || container->machine == nullptr || adoption.bootstrap.size() == 0) return;
    NeuronContainerBootstrap bootstrap;
    if (BitseryEngine::deserializeSafe(adoption.bootstrap, bootstrap) == false || bootstrap.plan.uuid != container->uuid) return;
    container->populateActivePairings(bootstrap.plan);
    bootstrap.plan.runtimeReady = false;
    // The new process starts holding exactly these.
    container->holdPlanPairings(bootstrap.plan);
    String buffer;
    BitseryEngine::serialize(buffer, bootstrap);
    adoption.bootstrap = buffer;
    if (inPlaceCommandSupported(container, adoption))
      queueSend(container->machine, NeuronTopic::updateContainerInPlace, container->uuid, adoption.bootstrap);
  }

  // The same-container update a member is part of, if any.
  const InPlaceAdoption *inPlaceAdoptionFor(const ContainerView *container) const
  {
    if (container == nullptr) return nullptr;
    auto found = inPlaceAdoptions.find(container->uuid);
    return found == inPlaceAdoptions.end() ? nullptr : &found->second;
  }

  // The durable record of an in-flight same-container update, replicated with
  // the master authority so a Brain that takes over resolves it first.
  void recordPersistedInPlaceUpdate(ContainerView *container, const InPlaceAdoption& adoption)
  {
    if (thisBrain == nullptr || container == nullptr || container->machine == nullptr) return;
    ProdigyStatefulInPlaceUpdateOperation operation = {};
    operation.successorDeploymentID = plan.config.deploymentID();
    operation.predecessorDeploymentID = adoption.predecessorDeploymentID;
    operation.containerUUID = container->uuid;
    operation.machineUUID = container->machine->uuid;
    operation.issuedAtMs = Time::now<TimeResolution::ms>();
    prodigyUpsertStatefulInPlaceUpdateOperation(thisBrain->statefulInPlaceUpdateRuntimeState, operation);
  }

  void clearPersistedInPlaceUpdate(uint128_t uuid)
  {
    if (thisBrain == nullptr) return;
    if (prodigyEraseStatefulInPlaceUpdateOperation(thisBrain->statefulInPlaceUpdateRuntimeState, uuid))
    {
      thisBrain->commitStatefulInPlaceUpdateRuntimeStateAsync({});
    }
  }

  // Returns a member whose binary was not replaced to its predecessor, in the
  // same container.  `stillServing` means the old process never stopped.
  bool restoreInPlaceAdoption(ContainerView *container, bool stillServing)
  {
    if (container == nullptr)
    {
      return false;
    }
    auto found = inPlaceAdoptions.find(container->uuid);
    if (found == inPlaceAdoptions.end())
    {
      return false;
    }
    InPlaceAdoption record = std::move(found->second);
    inPlaceAdoptions.erase(found);
    inPlaceUpdatedMembers.erase(container->uuid);
    container->inPlaceUpdateReceiptPending = false;
    // Refused: the old binary keeps serving in the same container.
    container->statefulInPlaceUpdateOpen = false;
    waitingOnContainers.erase(container);
    clearPersistedInPlaceUpdate(container->uuid);

    ApplicationDeployment *source = previous;
    Machine *machine = container->machine;
    if (source == nullptr || source->plan.config.deploymentID() != record.predecessorDeploymentID ||
        containers.contains(container) == false || machine == nullptr)
    {
      return false;
    }

    // Health is never counted for this deployment while the receipt is
    // pending, so only membership and the reservation move back.
    const uint32_t shardGroup = container->shardGroup;
    containers.erase(container);
    while (containersByShardGroup.eraseEntry(shardGroup, container))
    {
    }
    prodigyCreditMachineScalarResources(machine, plan.config, 1);
    if (nDeployedBase > 0) nDeployedBase -= 1;
    prodigyDebitMachineScalarResources(machine, record.predecessorConfig, 1);

    if (record.servicesSwapped && thisBrain != nullptr && thisBrain->mesh != nullptr)
    {
      thisBrain->mesh->stopAllSubscriptions(container);
      thisBrain->mesh->stopAllAdvertisments(container);
    }
    record.predecessor.apply(container);

    machine->removeContainerIndexEntry(container->deploymentID, container);
    container->deploymentID = record.predecessorDeploymentID;
    machine->upsertContainerIndexEntry(container->deploymentID, container);
    source->containers.insert(container);
    source->containersByShardGroup.insert(shardGroup, container);
    source->countPerMachine[machine] += 1;
    source->countPerRack[machine->rack] += 1;
    switch (container->lifetime)
    {
      case ApplicationLifetime::canary:
      {
        source->nDeployedCanary += 1;
        break;
      }
      case ApplicationLifetime::base:
      {
        source->nDeployedBase += 1;
        break;
      }
      case ApplicationLifetime::surge:
      {
        source->nDeployedSurge += 1;
        break;
      }
    }

    if (record.servicesSwapped == false)
    {
      // The old process never stopped and never left the mesh: it serves
      // exactly as before, so only its health count returns.
      if (container->state == ContainerState::healthy)
      {
        switch (container->lifetime)
        {
          case ApplicationLifetime::canary: source->nHealthyCanary += 1; break;
          case ApplicationLifetime::base: source->nHealthyBase += 1; break;
          case ApplicationLifetime::surge: source->nHealthySurge += 1; break;
        }
      }
      if (thisBrain != nullptr) thisBrain->noteSingleHolderMemberChanged(container);
      return true;
    }

    // Re-declare the predecessor's services at their standing state.  A
    // member that never stopped is healthy again at once; a restarted old
    // binary is re-admitted by its own health report.
    container->state = ContainerState::scheduled;
    container->runtimeReady = false;
    container->reconcileMeshAgainstState(false);
    if (stillServing)
    {
      container->runtimeReady = record.runtimeReady;
      source->containerIsHealthy(container);
    }
    return true;
  }

  // Stop the rollout before another member goes down.
  void haltInPlaceRollout(ContainerView *container, const String& reason)
  {
    routineStatefulSuccessorFailed = true;
    failRoutineStatefulVersionChange(reason);
    if (container != nullptr) waitingOnContainers.erase(container);
    if (inPlaceUpdateQueueing == false && waitingOnContainers.empty() && schedulingStack.execution)
    {
      consumeSchedulingExecution();
    }
  }

  // How a member is named in every in-place halt and rollback reason.
  static String inPlaceMemberName(const ContainerView *container)
  {
    String name = {};
    if (container == nullptr)
    {
      name.assign("(gone)"_ctv);
      return name;
    }
    String uuid = {};
    uuid.assignItoh(container->uuid);
    name.snprintf<"of shard group {itoa} (container {})"_ctv>(uint64_t(container->shardGroup), uuid);
    return name;
  }

  int64_t inPlaceHealthDeadlineMs(const ApplicationConfig& config) const
  {
    if (inPlaceHealthDeadlineOverrideMs > 0) return inPlaceHealthDeadlineOverrideMs;
    return int64_t(config.msTilHealthy) + healthGraceMs;
  }

  void armInPlaceHealthDeadline(void)
  {
    if (Ring::getRingFD() <= 0) return;
    int64_t soonest = INT64_MAX;
    for (const auto& [uuid, adoption] : inPlaceAdoptions)
      if (adoption.phase == InPlaceAdoption::Phase::applied) soonest = std::min(soonest, adoption.healthDueMs);
    for (const auto& [uuid, rollback] : inPlaceRollbacks) soonest = std::min(soonest, rollback.healthDueMs);
    if (soonest == INT64_MAX) return;
    const int64_t delayMs = std::max<int64_t>(1, soonest - Time::now<TimeResolution::ms>());
    // A live timespec means the timer is queued (its expiry clears it), so
    // read that before setting the new delay: an update of a timer that is
    // not queued is a no-op, and the deadline would never fire.
    const bool queued = inPlaceHealthTimer.isLive();
    inPlaceHealthTimer.setTimeoutMs(uint64_t(delayMs));
    inPlaceHealthTimer.dispatcher = this;
    inPlaceHealthTimer.flags = uint64_t(DeploymentTimeoutFlags::inPlaceHealthDeadline);
    if (queued) Ring::queueUpdateTimeout(&inPlaceHealthTimer);
    else Ring::queueTimeout(&inPlaceHealthTimer);
  }

  // Whether a same-container update or its rollback still owns the member's
  // identity: in flight, applied but not serving yet, being rolled back, or
  // rolled back but not serving yet.  Each of those is replicated.
  bool inPlaceUpdateOwnsMember(const ContainerView *container) const
  {
    if (container == nullptr) return false;
    if (container->inPlaceUpdateReceiptPending || inPlaceAdoptions.contains(container->uuid) ||
        inPlaceRollbacks.contains(container->uuid)) return true;
    if (thisBrain == nullptr) return false;
    for (const ProdigyStatefulInPlaceUpdateOperation& operation : thisBrain->statefulInPlaceUpdateRuntimeState)
      if (operation.containerUUID == container->uuid) return true;
    return false;
  }

  // An in-place update never retires a member; destroying the member for
  // good always does, even mid-update.  Before a permanent destruction the
  // update (here, and a rollback its successor tracks) is closed, so the
  // destruction records the member's retirement.
  void releaseInPlaceUpdateForPermanentDestruction(ContainerView *container)
  {
    for (ApplicationDeployment *owner = this; owner != nullptr; owner = owner->next)
    {
      owner->closeInPlaceUpdate(container);
    }
  }

  // Every terminal end of a same-container update other than serving again
  // comes through here, before anything destroys the member: the update no
  // longer owns its identity, so a later destruction is that member's
  // retirement and emits the member-retired signal.
  void closeInPlaceUpdate(ContainerView *container)
  {
    if (container == nullptr) return;
    inPlaceAdoptions.erase(container->uuid);
    inPlaceRollbacks.erase(container->uuid);
    container->inPlaceUpdateReceiptPending = false;
    container->statefulInPlaceUpdateOpen = false;
    clearPersistedInPlaceUpdate(container->uuid);
    if (thisBrain != nullptr) thisBrain->noteSingleHolderMemberChanged(container);
  }

  // A rollback that cannot return the member to serving fails the deployment
  // by name, even when the halt that started it already failed it.
  void failInPlaceRollback(ContainerView *container, const String& reason)
  {
    const bool alreadyFailed = state == DeploymentState::failed;
    closeInPlaceUpdate(container);
    String text = reason;
    std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                 static_cast<unsigned long long>(plan.config.deploymentID()), text.c_str());
    haltInPlaceRollout(container, reason);
    if (alreadyFailed && thisBrain != nullptr)
    {
      thisBrain->deploymentFailed(this, plan.config.applicationID, plan.config.deploymentID(), reason, generateReport());
    }
  }

  // The command that swaps the predecessor's artifact back into the member's
  // container: the predecessor's plan for the same container, its services
  // and credentials, with no pairings and no readiness (they follow the
  // rollback's `stopping` notice, as for the update).  Storage never shrinks
  // in place, so the member keeps the volume it has.
  bool buildInPlaceRollbackBootstrap(ContainerView *container, InPlaceAdoption& adoption, String& out, String& failure)
  {
    ApplicationDeployment *source = previous;
    if (thisBrain == nullptr || container == nullptr || container->machine == nullptr || source == nullptr ||
        source->plan.config.deploymentID() != adoption.predecessorDeploymentID)
    {
      failure.assign("the predecessor deployment is gone"_ctv);
      return false;
    }
    InPlaceServingSide current = {};
    current.capture(container);
    const ApplicationConfig running = resourceConfigForContainer(container);
    ApplicationConfig config = adoption.predecessorConfig;
    config.storageMB = std::max(config.storageMB, running.storageMB);
    const bool runtimeReady = container->runtimeReady;
    adoption.predecessor.apply(container);
    container->runtimeReady = false;
    ContainerPlan containerPlan = container->generatePlan(source->plan, source->nShardGroups, &config);
    current.apply(container);
    container->runtimeReady = runtimeReady;
    if (containerPlan.isStateful)
    {
      prodigyPopulateDefaultStatefulTopology(containerPlan.statefulTopology, containerPlan.shardGroup, containerPlan.config);
    }
    containerPlan.runtimeReady = false;
    containerPlan.subscriptionPairings = {};
    containerPlan.advertisementPairings = {};
    containerPlan.hasCredentialBundle = adoption.predecessor.hasCredentialBundle;
    containerPlan.credentialBundle = adoption.predecessor.credentialBundle;
    if (thisBrain->prepareStatefulServingLaunch(source, container, containerPlan, container->machine->uuid) !=
        BrainBase::StatefulServingLaunchAdmission::ready)
    {
      failure.assign("serving authority does not admit the predecessor's plan"_ctv);
      return false;
    }
    NeuronContainerBootstrap bootstrap;
    bootstrap.plan = std::move(containerPlan);
    bootstrap.metricPolicy = deriveNeuronMetricPolicyForDeployment(source->plan);
    out.clear();
    BitseryEngine::serialize(out, bootstrap);
    return true;
  }

  // An updated member that is not healthy and runtime ready by its deadline
  // halts the rollout by name, then is rolled back the way an update is
  // applied: the predecessor's artifact goes back into the same container
  // and its binary restarts there.
  void beginInPlaceRollback(ContainerView *container, const String& reason)
  {
    auto found = inPlaceAdoptions.find(container->uuid);
    if (found == inPlaceAdoptions.end()) return;
    InPlaceAdoption& adoption = found->second;
    adoption.haltReason = reason;
    String text = reason;
    std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                 static_cast<unsigned long long>(plan.config.deploymentID()), text.c_str());
    haltInPlaceRollout(container, reason);

    found = inPlaceAdoptions.find(container->uuid);
    if (found == inPlaceAdoptions.end()) return;
    String bootstrap = {};
    String failure = {};
    if (buildInPlaceRollbackBootstrap(container, found->second, bootstrap, failure) == false)
    {
      String failed = {};
      failed.snprintf<"{}; the rollback could not be issued: {}"_ctv>(reason, failure);
      failInPlaceRollback(container, failed);
      return;
    }
    InPlaceAdoption& rolling = found->second;
    // Health the new binary reached no longer counts: it is being replaced.
    if (container->state == ContainerState::healthy)
    {
      switch (container->lifetime)
      {
        case ApplicationLifetime::canary: if (nHealthyCanary > 0) nHealthyCanary -= 1; break;
        case ApplicationLifetime::base: if (nHealthyBase > 0) nHealthyBase -= 1; break;
        case ApplicationLifetime::surge: if (nHealthySurge > 0) nHealthySurge -= 1; break;
      }
      container->state = ContainerState::scheduled;
      container->runtimeReady = false;
      container->reconcileMeshAgainstState(false);
    }
    rolling.phase = InPlaceAdoption::Phase::rollingBack;
    rolling.rollbackServicesSwapped = false;
    rolling.bootstrap = bootstrap;
    rolling.reissues = 0;
    rolling.lastIssuedAtMs = Time::now<TimeResolution::ms>();
    container->inPlaceUpdateReceiptPending = true;
    waitingOnContainers.erase(container);
    if (container->machine != nullptr && inPlaceCommandSupported(container, rolling))
    {
      queueSend(container->machine, NeuronTopic::updateContainerInPlace, container->uuid, rolling.bootstrap);
    }
    armInPlaceUpdateOutcomeDeadline();
    if (thisBrain != nullptr) thisBrain->pushSpinApplicationProgressToMothership(this, reason);
  }

  // Whether a Neuron receipt naming `reportedDeploymentID` for this member
  // answers the rollback this deployment is running.
  bool inPlaceRollbackTargets(const ContainerView *container, uint64_t reportedDeploymentID) const
  {
    if (container == nullptr) return false;
    auto found = inPlaceAdoptions.find(container->uuid);
    return found != inPlaceAdoptions.end() && found->second.phase == InPlaceAdoption::Phase::rollingBack &&
        found->second.predecessorDeploymentID == reportedDeploymentID;
  }

  // The Neuron's outcome for a rollback.  `stopping` withdraws the new
  // binary's services and sends the predecessor's current pairings;
  // `applied` returns the member to the predecessor, where its old binary
  // must be healthy and runtime ready within its own deadline.  Any other
  // outcome fails the deployment by name.
  void containerInPlaceRollbackReceipt(ContainerView *container, ContainerInPlaceUpdateResult result, const String& report)
  {
    if (container == nullptr || container->inPlaceUpdateReceiptPending == false ||
        container->deploymentID != plan.config.deploymentID() || containers.contains(container) == false)
    {
      return;
    }
    auto found = inPlaceAdoptions.find(container->uuid);
    if (found == inPlaceAdoptions.end() || found->second.phase != InPlaceAdoption::Phase::rollingBack) return;
    InPlaceAdoption& adoption = found->second;

    if (result == ContainerInPlaceUpdateResult::stopping)
    {
      if (adoption.rollbackServicesSwapped) return;
      adoption.rollbackServicesSwapped = true;
      container->releaseHeldPairings();
      if (thisBrain != nullptr && thisBrain->mesh != nullptr)
      {
        thisBrain->mesh->stopAllSubscriptions(container);
        thisBrain->mesh->stopAllAdvertisments(container);
      }
      adoption.predecessor.apply(container);
      container->state = ContainerState::scheduled;
      container->runtimeReady = false;
      container->statefulReseedControlGeneration = 0;
      container->statefulReseedAuthorityEpoch = 0;
      container->statefulReseedCrashCount = 0;
      container->reconcileMeshAgainstState(false);
      sendInPlaceStartupPairings(container, adoption);
      return;
    }

    const String haltReason = adoption.haltReason;
    const uint64_t predecessorDeploymentID = adoption.predecessorDeploymentID;
    if (result == ContainerInPlaceUpdateResult::applied)
    {
      const uint128_t uuid = container->uuid;
      Machine *machine = container->machine;
      if (restoreInPlaceAdoption(container, false) == false)
      {
        String reason = {};
        reason.snprintf<"{}; the rolled-back member could not be returned to deployment {itoa}"_ctv>(
            haltReason, predecessorDeploymentID);
        failInPlaceRollback(container, reason);
        return;
      }
      // The replicated record stays until the old binary serves again.
      if (thisBrain != nullptr && machine != nullptr)
      {
        ProdigyStatefulInPlaceUpdateOperation operation = {};
        operation.successorDeploymentID = plan.config.deploymentID();
        operation.predecessorDeploymentID = predecessorDeploymentID;
        operation.containerUUID = uuid;
        operation.machineUUID = machine->uuid;
        operation.issuedAtMs = Time::now<TimeResolution::ms>();
        prodigyUpsertStatefulInPlaceUpdateOperation(thisBrain->statefulInPlaceUpdateRuntimeState, operation);
        thisBrain->commitStatefulInPlaceUpdateRuntimeStateAsync({});
      }
      InPlaceRollback& rollback = inPlaceRollbacks[uuid];
      rollback.predecessorDeploymentID = predecessorDeploymentID;
      rollback.healthDueMs = Time::now<TimeResolution::ms>() +
          inPlaceHealthDeadlineMs(previous != nullptr ? previous->plan.config : plan.config);
      rollback.haltReason = haltReason;
      armInPlaceHealthDeadline();
      String progress = {};
      progress.snprintf<"{}; the member runs deployment {itoa} again in the same container"_ctv>(haltReason, predecessorDeploymentID);
      std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                   static_cast<unsigned long long>(plan.config.deploymentID()), progress.c_str());
      return;
    }

    String reason = {};
    switch (result)
    {
      case ContainerInPlaceUpdateResult::refused:
        reason.snprintf<"{}; its rollback to deployment {itoa} was refused and the new binary still runs: {}"_ctv>(
            haltReason, predecessorDeploymentID, report);
        break;
      case ContainerInPlaceUpdateResult::rolledBack:
        reason.snprintf<"{}; its rollback to deployment {itoa} failed and the new binary was restarted: {}"_ctv>(
            haltReason, predecessorDeploymentID, report);
        break;
      default:
        reason.snprintf<"{}; its rollback to deployment {itoa} failed and neither binary runs; its storage is retained: {}"_ctv>(
            haltReason, predecessorDeploymentID, report);
        break;
    }
    failInPlaceRollback(container, reason);
  }

  // A member's health or readiness changed: an updated member that serves
  // again ends its update, and a rolled-back one ends its rollback.
  void noteInPlaceMemberProgress(ContainerView *container)
  {
    if (container == nullptr || container->state != ContainerState::healthy || container->runtimeReady == false ||
        container->inPlaceUpdateReceiptPending)
    {
      return;
    }
    for (ApplicationDeployment *owner = this; owner != nullptr; owner = owner->next)
    {
      if (auto found = owner->inPlaceAdoptions.find(container->uuid);
          found != owner->inPlaceAdoptions.end() && found->second.phase == InPlaceAdoption::Phase::applied &&
          container->deploymentID == owner->plan.config.deploymentID())
      {
        owner->inPlaceAdoptions.erase(found);
        owner->clearPersistedInPlaceUpdate(container->uuid);
      }
      if (auto found = owner->inPlaceRollbacks.find(container->uuid);
          found != owner->inPlaceRollbacks.end() && container->deploymentID == found->second.predecessorDeploymentID)
      {
        String progress = {};
        progress.snprintf<"{}; rolled back: the member is healthy and runtime ready in deployment {itoa} again"_ctv>(
            found->second.haltReason, found->second.predecessorDeploymentID);
        std::fprintf(stderr, "Prodigy deployment %llu: %s\n",
                     static_cast<unsigned long long>(owner->plan.config.deploymentID()), progress.c_str());
        owner->inPlaceRollbacks.erase(found);
        owner->clearPersistedInPlaceUpdate(container->uuid);
        if (thisBrain != nullptr) thisBrain->pushSpinApplicationProgressToMothership(owner, progress);
      }
    }
  }

  auto lateLaunchHealthGracePosition(uint128_t uuid)
  {
    auto& graces = thisBrain->lateLaunchHealthGraces;
    return std::lower_bound(graces.begin(), graces.end(), uuid,
        [](const ProdigyLateLaunchHealthGrace& grace, uint128_t id) { return grace.containerUUID < id; });
  }

  ProdigyLateLaunchHealthGrace *lateLaunchHealthGrace(uint128_t uuid)
  {
    auto found = lateLaunchHealthGracePosition(uuid);
    if (found != thisBrain->lateLaunchHealthGraces.end() && found->containerUUID == uuid &&
        found->deploymentID == plan.config.deploymentID()) return &*found;
    return nullptr;
  }

  bool eraseLateLaunchHealthGrace(uint128_t uuid)
  {
    auto found = lateLaunchHealthGracePosition(uuid);
    auto& graces = thisBrain->lateLaunchHealthGraces;
    if (found == graces.end() || found->containerUUID != uuid || found->deploymentID != plan.config.deploymentID()) return false;
    graces.erase(found);
    armLateLaunchHealthDeadline();
    return true;
  }

  bool clearLateLaunchHealthGraces(void)
  {
    promotionAwaitedLaunches.clear();
    auto& graces = thisBrain->lateLaunchHealthGraces;
    const uint64_t deploymentID = plan.config.deploymentID();
    const auto end = std::remove_if(graces.begin(), graces.end(),
        [deploymentID](const auto& grace) { return grace.deploymentID == deploymentID; });
    if (end == graces.end()) return false;
    graces.erase(end, graces.end());
    cancelLateLaunchHealthDeadline();
    return true;
  }

  bool canJudgeLateLaunchHealth(void) const
  {
    return state == DeploymentState::none || state == DeploymentState::deploying || state == DeploymentState::canaries;
  }

  // Recovery progress and held members (contract-recovery-progress.md).
  // A launch that reports progress is judged by its stall bound, not by
  // the total time it takes; a held member is never judged at all.
  bool deployWaitingOnHeldMember = false;
  bytell_hash_set<uint128_t> heldMemberBlockReported;

  static ContainerView *firstRecoveryHeldMember(const bytell_hash_set<ContainerView *>& members)
  {
    for (ContainerView *member : members)
      if (member != nullptr && member->recoveryHeld && member->state != ContainerState::destroyed) return member;
    return nullptr;
  }

  ContainerView *recoveryHeldMember(void) const
  {
    if (ContainerView *held = firstRecoveryHeldMember(containers)) return held;
    return previous != nullptr ? firstRecoveryHeldMember(previous->containers) : nullptr;
  }

  // An operation a held member blocks (an in-place update, a constructive
  // retirement, topology arming, shard growth, a vertical step) waits and
  // reports "held member <uuid>: <reason>" once per member.
  bool heldMemberBlocks(std::string_view operation)
  {
    ContainerView *held = recoveryHeldMember();
    if (held == nullptr)
    {
      heldMemberBlockReported.clear();
      return false;
    }
    if (!heldMemberBlockReported.contains(held->uuid) && thisBrain != nullptr)
    {
      heldMemberBlockReported.insert(held->uuid);
      String uuid = {};
      uuid.assignItoh(held->uuid);
      String what = {};
      what.assign(operation);
      String message = {};
      message.snprintf<"{} waits: held member {}: {}"_ctv>(what, uuid, held->recoveryHeldReason);
      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }
    return true;
  }

  // The deadline a launch is judged at: never for a held member; for one
  // still advancing, the stall bound from its last advance.
  int64_t recoveryAdjustedDueMs(uint128_t uuid, int64_t dueAtMs) const
  {
    if (thisBrain == nullptr) return dueAtMs;
    auto found = thisBrain->containers.find(uuid);
    if (found == thisBrain->containers.end() || found->second == nullptr) return dueAtMs;
    const ContainerView *member = found->second;
    if (member->recoveryHeld) return INT64_MAX;
    if (!member->recoveryProgressReported) return dueAtMs;
    return std::max(dueAtMs, member->recoveryLastAdvanceMs + prodigyRecoveryStallMs(plan.config));
  }

  void setRecoveryHeld(ContainerView *container, const String& reason, int64_t nowMs)
  {
    if (container->recoveryHeld && container->recoveryHeldReason == reason) return;
    if (!container->recoveryHeld) container->recoveryHeldSinceMs = nowMs;
    container->recoveryHeld = true;
    container->recoveryHeldReason = reason;
    if (thisBrain == nullptr) return;
    thisBrain->replicateContainerRuntimeStateToFollowers(container);
    String uuid = {};
    uuid.assignItoh(container->uuid);
    String message = {};
    message.snprintf<"member {} is held: {}; operator action required"_ctv>(uuid, reason);
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
  }

  void clearRecoveryHeld(ContainerView *container)
  {
    if (!container->recoveryHeld) return;
    container->recoveryHeld = false;
    container->recoveryHeldReason.clear();
    container->recoveryHeldSinceMs = 0;
    heldMemberBlockReported.erase(container->uuid);
    if (thisBrain == nullptr) return;
    thisBrain->replicateContainerRuntimeStateToFollowers(container);
    String uuid = {};
    uuid.assignItoh(container->uuid);
    String message = {};
    message.snprintf<"member {} is no longer held"_ctv>(uuid);
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
    armLateLaunchHealthDeadline();
    // Restored health and readiness can both precede the hold release.
    // Neither report needs to repeat when the seed becomes usable.
    retryReplacementsWithSource(container);
    if (statefulWorkerTopologyUpgradePending) resumeStatefulTopologyRetirement();
    // A rollout that waited on this member resumes.
    for (ApplicationDeployment *version = this; version != nullptr; version = version->next)
    {
      if (version->deployWaitingOnHeldMember && version->recoveryHeldMember() == nullptr)
      {
        version->deployWaitingOnHeldMember = false;
        version->deploy();
        break;
      }
    }
  }

  // NeuronTopic::containerRecoveryProgress. Not durable except held; the
  // Neuron replays its latest frame to a new master.
  void noteRecoveryProgress(ContainerView *container, const ProdigyRecoveryProgress& frame, int64_t lastAdvanceMs)
  {
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    if (frame.held())
    {
      setRecoveryHeld(container, frame.reason, nowMs);
      return;
    }
    clearRecoveryHeld(container);
    const ProdigyRecoveryProgress previousFrame = container->recoveryProgress;
    const bool hadFrame = container->recoveryProgressReported;
    container->recoveryProgress = frame;
    container->recoveryProgressReported = true;
    container->recoveryLastAdvanceMs = lastAdvanceMs > 0 ? lastAdvanceMs : nowMs;
    // One message per phase change and per 10% step of a known total.
    const auto decile = [](const ProdigyRecoveryProgress& progress) -> uint64_t {
      return progress.total ? std::min<uint64_t>(progress.value, progress.total) * 10 / progress.total : 0;
    };
    if (thisBrain != nullptr &&
        (!hadFrame || previousFrame.phase != frame.phase || (frame.total && decile(frame) != decile(previousFrame))))
    {
      String uuid = {};
      uuid.assignItoh(container->uuid);
      String message = {};
      if (frame.total)
        message.snprintf<"member {} recovering: {} {itoa} of {itoa} ({itoa}%)"_ctv>(
            uuid, String(prodigyRecoveryPhaseName(frame.phase)), frame.value, frame.total,
            std::min<uint64_t>(frame.value, frame.total) * 100 / frame.total);
      else
        message.snprintf<"member {} recovering: {} {itoa}"_ctv>(uuid, String(prodigyRecoveryPhaseName(frame.phase)), frame.value);
      thisBrain->pushSpinApplicationProgressToMothership(this, message);
    }
    armLateLaunchHealthDeadline();
  }

  // A stalled stateful member with no healthy sibling in its group may be
  // the last holder of its group's acknowledged data: an empty replacement
  // could recover nothing from anyone. It is held for an operator instead.
  bool stalledLastDataHolder(const ContainerView *container, const String& report)
  {
    static constexpr std::string_view stalled = std::string_view("recovery stalled");
    if (!plan.isStateful || container == nullptr || !container->isStateful || report.size() < stalled.size() ||
        std::memcmp(report.data(), stalled.data(), stalled.size()) != 0) return false;
    bool healthySibling = false;
    containersByShardGroup.forEntries(container->shardGroup, [&](ContainerView *member) {
      healthySibling = healthySibling || (member != nullptr && member != container && !member->processLost &&
                                          member->state == ContainerState::healthy);
    });
    return !healthySibling;
  }

  // A repeated Neuron report cannot extend an existing grace period.
  bool holdLateAwaitedLaunch(ContainerView *container)
  {
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    auto& graces = thisBrain->lateLaunchHealthGraces;
    auto found = lateLaunchHealthGracePosition(container->uuid);
    if (found != graces.end() && found->containerUUID == container->uuid)
      return found->deploymentID == container->deploymentID && nowMs < found->dueAtMs;
    if (graces.size() >= prodigyLateLaunchHealthGraceMaximumRecords)
    {
      // Records naming a deployment that no longer exists cannot be resolved
      // by any owner; they never hold the cap against a live launch.
      if (!thisBrain->pruneOrphanLateLaunchHealthGraces() || graces.size() >= prodigyLateLaunchHealthGraceMaximumRecords)
        return false;
      found = lateLaunchHealthGracePosition(container->uuid);
    }
    graces.insert(found, ProdigyLateLaunchHealthGrace{container->uuid, container->deploymentID, nowMs + healthGraceMs});
    return true;
  }

  void reportLateLaunchHealthGrace(uint128_t member)
  {
    const auto *grace = lateLaunchHealthGrace(member);
    if (grace == nullptr) return;
    const int64_t remainingMs = grace->dueAtMs - Time::now<TimeResolution::ms>();
    if (remainingMs <= 0) return;
    String uuid = {};
    uuid.assignItoh(member);
    String message = {};
    message.snprintf<"container {} did not report healthy within {itoa} ms; holding it out of service for up to {itoa} ms more"_ctv>(
        uuid, uint64_t(plan.config.msTilHealthy), uint64_t(remainingMs));
    thisBrain->pushSpinApplicationProgressToMothership(this, message);
  }

  void cancelLateLaunchHealthDeadline(void)
  {
    if (!lateLaunchHealthTimer.isLive() || Ring::getRingFD() <= 0) return;
    Ring::queueCancelTimeout(&lateLaunchHealthTimer);
    lateLaunchHealthTimer.clear();
  }

  void armLateLaunchHealthDeadline(void)
  {
    if (Ring::getRingFD() <= 0 || !thisBrain->canControlNeurons()) return;
    int64_t soonest = INT64_MAX;
    for (const auto& grace : thisBrain->lateLaunchHealthGraces)
      if (grace.deploymentID == plan.config.deploymentID())
        soonest = std::min(soonest, recoveryAdjustedDueMs(grace.containerUUID, grace.dueAtMs));
    for (const auto& [uuid, dueAtMs] : promotionAwaitedLaunches) soonest = std::min(soonest, recoveryAdjustedDueMs(uuid, dueAtMs));
    if (soonest == INT64_MAX)
    {
      cancelLateLaunchHealthDeadline();
      return;
    }
    // Expiries are wall-clock; never sleep longer than one grace, so a clock
    // step cannot leave a hold unjudged.
    const int64_t delayMs = std::clamp<int64_t>(soonest - Time::now<TimeResolution::ms>(), 1, healthGraceMs);
    const bool queued = lateLaunchHealthTimer.isLive();
    lateLaunchHealthTimer.setTimeoutMs(uint64_t(delayMs));
    lateLaunchHealthTimer.dispatcher = this;
    lateLaunchHealthTimer.flags = uint64_t(DeploymentTimeoutFlags::lateLaunchHealthDeadline);
    if (queued) Ring::queueUpdateTimeout(&lateLaunchHealthTimer);
    else Ring::queueTimeout(&lateLaunchHealthTimer);
  }

  ContainerView *lateLaunchHealthMember(uint128_t uuid)
  {
    auto found = thisBrain->containers.find(uuid);
    if (found == thisBrain->containers.end() || found->second == nullptr ||
        found->second->deploymentID != plan.config.deploymentID() || !containers.contains(found->second)) return nullptr;
    return found->second;
  }

  // Whether this deployment is a rollout a promoted master must finish
  // judging: the newest of its application, materialized with state none,
  // and either still replacing a predecessor or with no member serving yet.
  // Deployment state is not replicated, so a running deployment that had
  // lost every member, or was replacing one, cannot be told apart and is
  // judged the same way.  A plan with no msTilHealthy sets no health
  // deadline at its Neuron, so there is no launch deadline to inherit.
  bool lateLaunchHealthRecoveryOwnsLaunches(void) const
  {
    if (next != nullptr || state != DeploymentState::none || plan.config.type == ApplicationType::task ||
        plan.config.msTilHealthy == 0) return false;
    if (previous != nullptr) return true;
    for (const ContainerView *member : containers)
      if (member != nullptr && member->deploymentID == plan.config.deploymentID() && member->state == ContainerState::healthy)
        return false;
    return true;
  }

  // Restore what a promoted master needs to judge every launch it awaits:
  // the waiter for each recorded hold, each not-yet-healthy launch of an
  // incomplete head deployment, and the timer.  Judges nothing.
  void restoreLateLaunchHealthWaiters(void)
  {
    if (thisBrain == nullptr || !thisBrain->canControlNeurons() || thisBrain->deploymentLifecycleRecoveryPending() ||
        !canJudgeLateLaunchHealth()) return;
    const uint64_t deploymentID = plan.config.deploymentID();
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    bool clamped = false;
    for (auto& grace : thisBrain->lateLaunchHealthGraces)
    {
      if (grace.deploymentID != deploymentID) continue;
      // The expiry was recorded on another master's clock.  One running
      // behind it must not extend the hold past a full grace from now.
      if (grace.dueAtMs > nowMs + healthGraceMs)
      {
        grace.dueAtMs = nowMs + healthGraceMs;
        clamped = true;
      }
      ContainerView *member = lateLaunchHealthMember(grace.containerUUID);
      if (member != nullptr && (member->state == ContainerState::scheduled || member->state == ContainerState::crashedRestarting) &&
          !waitingOnContainers.contains(member))
        waitingOnContainers.insert_or_assign(member, ContainerState::healthy);
    }
    if (clamped) thisBrain->noteLateLaunchHealthGraceChanged();
    if (lateLaunchHealthRecoveryOwnsLaunches())
    {
      for (ContainerView *member : containers)
      {
        if (member == nullptr || member->deploymentID != deploymentID ||
            (member->state != ContainerState::scheduled && member->state != ContainerState::crashedRestarting) ||
            lateLaunchHealthGrace(member->uuid) != nullptr || inPlaceUpdateOwnsMember(member)) continue;
        if (!promotionAwaitedLaunches.contains(member->uuid))
          promotionAwaitedLaunches.insert_or_assign(member->uuid, nowMs + int64_t(plan.config.msTilHealthy));
        if (!waitingOnContainers.contains(member)) waitingOnContainers.insert_or_assign(member, ContainerState::healthy);
      }
    }
    armLateLaunchHealthDeadline();
  }

  void recoverLateLaunchHealthGraces(void)
  {
    if (!thisBrain->canControlNeurons() || thisBrain->deploymentLifecycleRecoveryPending()) return;
    if (!canJudgeLateLaunchHealth())
    {
      if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
      return;
    }
    restoreLateLaunchHealthWaiters();
    // The same decision path handles a deadline that expired during takeover.
    lateLaunchHealthDeadlineExpired();
  }

  void lateLaunchHealthDeadlineExpired(void)
  {
    if (thisBrain == nullptr || !thisBrain->canControlNeurons() || thisBrain->deploymentLifecycleRecoveryPending()) return;
    if (!canJudgeLateLaunchHealth())
    {
      if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
      return;
    }
    const uint64_t deploymentID = plan.config.deploymentID();
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    auto& graces = thisBrain->lateLaunchHealthGraces;
    Vector<uint128_t> overdue = {};
    bool pruned = false;
    for (auto it = graces.begin(); it != graces.end();)
    {
      if (it->deploymentID != deploymentID)
      {
        ++it;
        continue;
      }
      ContainerView *member = lateLaunchHealthMember(it->containerUUID);
      if (member == nullptr)
      {
        // The complete inventory no longer has an awaited launch that had
        // already reported its first deadline. There is no live view to kill.
        String uuid = {};
        uuid.assignItoh(it->containerUUID);
        String reason = {};
        reason.snprintf<"container {} disappeared before becoming healthy"_ctv>(uuid);
        state = DeploymentState::failed;
        stateChangedAtMs = nowMs;
        thisBrain->deploymentFailed(this, plan.config.applicationID, deploymentID, reason, generateReport());
        if (clearLateLaunchHealthGraces()) thisBrain->noteLateLaunchHealthGraceChanged();
        restorePredecessorAfterFailedSuccessor();
        return;
      }
      const auto waiting = waitingOnContainers.find(member);
      if ((member->state != ContainerState::scheduled && member->state != ContainerState::crashedRestarting) ||
          (waiting != waitingOnContainers.end() && waiting->second != ContainerState::healthy))
      {
        it = graces.erase(it);
        pruned = true;
        continue;
      }
      if (nowMs >= recoveryAdjustedDueMs(it->containerUUID, it->dueAtMs)) overdue.push_back(it->containerUUID);
      ++it;
    }
    if (pruned) thisBrain->noteLateLaunchHealthGraceChanged();
    // A launch awaited since this master's takeover that is still not
    // healthy msTilHealthy later is held for the full grace, exactly as its
    // Neuron's deadline report would have held it.
    Vector<uint128_t> promotionOverdue = {};
    for (auto it = promotionAwaitedLaunches.begin(); it != promotionAwaitedLaunches.end();)
    {
      ContainerView *member = lateLaunchHealthMember(it->first);
      if (member == nullptr || lateLaunchHealthGrace(it->first) != nullptr ||
          (member->state != ContainerState::scheduled && member->state != ContainerState::crashedRestarting))
      {
        it = promotionAwaitedLaunches.erase(it);
        continue;
      }
      if (nowMs >= recoveryAdjustedDueMs(it->first, it->second)) promotionOverdue.push_back(it->first);
      ++it;
    }
    for (uint128_t uuid : promotionOverdue)
    {
      ContainerView *member = lateLaunchHealthMember(uuid);
      if (member == nullptr || !promotionAwaitedLaunches.contains(uuid)) continue;
      String report = {};
      report.snprintf<"container did not report healthy within {itoa} ms of this Brain taking over deployment {itoa}"_ctv>(
          uint64_t(plan.config.msTilHealthy), deploymentID);
      containerFailed(member, nowMs, prodigyContainerHealthDeadlineSignal, report, false);
      if (state == DeploymentState::failed) return;
    }
    for (uint128_t uuid : overdue)
    {
      ContainerView *member = lateLaunchHealthMember(uuid);
      if (member == nullptr || lateLaunchHealthGrace(uuid) == nullptr) continue;
      String report = {};
      report.snprintf<"container did not report healthy within {itoa} ms of starting deployment {itoa}, nor in the {itoa} ms grace after it"_ctv>(
          uint64_t(plan.config.msTilHealthy), deploymentID, uint64_t(healthGraceMs));
      containerFailed(member, nowMs, prodigyContainerHealthDeadlineSignal, report, false);
    }
    armLateLaunchHealthDeadline();
  }

  // Neither wait after `applied` is open-ended: an updated member not
  // serving by its deadline is rolled back, and a rolled-back one not
  // serving by its own deadline fails the deployment by name.
  void inPlaceHealthDeadlineExpired(void)
  {
    if (thisBrain == nullptr) return;
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    Vector<ContainerView *> overdue = {};
    Vector<ContainerView *> overdueRollbacks = {};
    for (const auto& [uuid, adoption] : inPlaceAdoptions)
    {
      if (adoption.phase != InPlaceAdoption::Phase::applied || nowMs < adoption.healthDueMs) continue;
      auto found = thisBrain->containers.find(uuid);
      if (found != thisBrain->containers.end() && found->second != nullptr) overdue.push_back(found->second);
    }
    for (const auto& [uuid, rollback] : inPlaceRollbacks)
    {
      if (nowMs < rollback.healthDueMs) continue;
      auto found = thisBrain->containers.find(uuid);
      if (found != thisBrain->containers.end() && found->second != nullptr) overdueRollbacks.push_back(found->second);
    }
    for (ContainerView *member : overdue)
    {
      String missing = {};
      if (member->state == ContainerState::healthy) missing.assign("runtime ready"_ctv);
      else missing.assign("healthy"_ctv);
      String reason = {};
      reason.snprintf<"stateful in-place update halted: member {} did not become {} within {itoa} ms of running deployment {itoa}; rolling it back to deployment {itoa} in the same container"_ctv>(
          inPlaceMemberName(member), missing,
          uint64_t(inPlaceHealthDeadlineMs(plan.config)), plan.config.deploymentID(),
          inPlaceAdoptions[member->uuid].predecessorDeploymentID);
      beginInPlaceRollback(member, reason);
    }
    for (ContainerView *member : overdueRollbacks)
    {
      auto rollback = inPlaceRollbacks.find(member->uuid);
      if (rollback == inPlaceRollbacks.end()) continue;
      String reason = {};
      reason.snprintf<"{}; its rolled-back binary was not healthy and runtime ready within {itoa} ms"_ctv>(
          rollback->second.haltReason,
          uint64_t(inPlaceHealthDeadlineMs(previous != nullptr ? previous->plan.config : plan.config)));
      failInPlaceRollback(member, reason);
    }
    armInPlaceHealthDeadline();
  }

  // A Brain that took over holds the replicated record of an applied update
  // whose member is not serving yet, but not its in-memory adoption.  The
  // adoption is rebuilt from the predecessor's plan, the member keeping its
  // ports, and the deadline starts again here.
  void recoverAppliedInPlaceUpdate(ContainerView *member, const ProdigyStatefulInPlaceUpdateOperation& operation)
  {
    InPlaceAdoption record = {};
    record.predecessorDeploymentID = operation.predecessorDeploymentID;
    record.servicesSwapped = true;
    record.phase = InPlaceAdoption::Phase::applied;
    record.healthDueMs = Time::now<TimeResolution::ms>() + inPlaceHealthDeadlineMs(plan.config);
    record.successor.capture(member);
    ApplicationDeployment *source = previous;
    if (source != nullptr && source->plan.config.deploymentID() == operation.predecessorDeploymentID)
    {
      record.predecessorConfig = source->resourceConfigForContainer(member);
      // After promotion the transient work is gone. Without independent
      // room for rollback, re-establish the exact recorded machine proof.
      const auto image = record.predecessorConfig.filesystemMB;
      if (!member->machine || member->machine->uuid != operation.machineUUID ||
          member->machine->storageMB_available < int64_t(image) ||
          member->machine->storageCapacity.artifactMB < member->machine->storageReserved.artifactMB + image)
        record.reservedUpgradeMachine = operation.machineUUID;
      member->subscriptions.clear();
      member->advertisements.clear();
      member->advertisingOnPorts.clear();
      bytell_hash_map<uint64_t, uint16_t> inherited = prodigyInPlaceInheritedAdvertisementPorts(
          record.successor.advertisements, source->plan.advertisements);
      for (const auto& [service, advertisement] : record.successor.advertisements) member->advertisingOnPorts.insert(advertisement.port);
      member->remainingSubscriberCapacity = source->plan.minimumSubscriberCapacity;
      member->wormholes = source->plan.wormholes;
      member->networkAccess = source->plan.networkAccess;
      source->declareContainerServices(member, true, DataStrategy::changelog, false, inherited);
      member->advertisingOnPorts.clear();
      for (const auto& [service, advertisement] : member->advertisements) member->advertisingOnPorts.insert(advertisement.port);
      record.predecessor.capture(member);
      record.successor.apply(member);
    }
    else
    {
      record.predecessor = record.successor;
    }
    inPlaceAdoptions.insert_or_assign(member->uuid, std::move(record));
    armInPlaceHealthDeadline();
  }

  // The Neuron's exact outcome for a same-container update.  Every outcome
  // other than `applied` stops the rollout before another member goes down.
  void containerInPlaceUpdateReceipt(ContainerView *container, ContainerInPlaceUpdateResult result, const String& report)
  {
    if (container == nullptr || container->inPlaceUpdateReceiptPending == false ||
        container->deploymentID != plan.config.deploymentID() || containers.contains(container) == false)
    {
      return;
    }
    auto adoption = inPlaceAdoptions.find(container->uuid);

    if (result == ContainerInPlaceUpdateResult::stopping)
    {
      if (adoption != inPlaceAdoptions.end() && adoption->second.servicesSwapped == false)
      {
        applyInPlaceSuccessorServices(container, adoption->second);
        sendInPlaceStartupPairings(container, adoption->second);
      }
      return;
    }

    if (result == ContainerInPlaceUpdateResult::applied)
    {
      // The new binary runs in the same container.  Its own health and
      // readiness reports follow this receipt on the same control stream.
      // A lost `stopping` notice is completed here.
      // The replicated record and the adoption stay until the new binary is
      // healthy and runtime ready (noteInPlaceMemberProgress), so the
      // deadline below and a rollback survive a Brain failover.
      container->inPlaceUpdateReceiptPending = false;
      if (adoption != inPlaceAdoptions.end())
      {
        applyInPlaceSuccessorServices(container, adoption->second);
        adoption->second.phase = InPlaceAdoption::Phase::applied;
        adoption->second.healthDueMs = Time::now<TimeResolution::ms>() + inPlaceHealthDeadlineMs(plan.config);
        armInPlaceHealthDeadline();
      }
      else
      {
        clearPersistedInPlaceUpdate(container->uuid);
      }
      return;
    }

    const uint128_t uuid = container->uuid;
    // A Neuron that stopped the old process and then rolled back on its own,
    // or ran neither binary, starts whatever runs next with no pairings.
    if (adoption != inPlaceAdoptions.end() && adoption->second.servicesSwapped) container->releaseHeldPairings();
    String reason = {};
    if (result == ContainerInPlaceUpdateResult::failed)
    {
      // Neither binary runs.  The member stays in this deployment with its
      // storage retained; the Neuron's terminal failure report retires it.
      if (adoption != inPlaceAdoptions.end()) applyInPlaceSuccessorServices(container, adoption->second);
      closeInPlaceUpdate(container);
      reason.snprintf<"stateful in-place update failed: member {itoa} could not run its new or previous binary; its storage is retained: {}"_ctv>(
          uint64_t(uuid), report);
    }
    else
    {
      const bool stillServing = (result == ContainerInPlaceUpdateResult::refused);
      if (restoreInPlaceAdoption(container, stillServing) == false)
      {
        reason.snprintf<"stateful in-place update of member {itoa} was not applied and the member could not be returned to its predecessor: {}"_ctv>(
            uint64_t(uuid), report);
      }
      else if (stillServing)
      {
        reason.snprintf<"stateful in-place update refused: member {itoa} still runs its previous binary in the same container: {}"_ctv>(
            uint64_t(uuid), report);
      }
      else
      {
        reason.snprintf<"stateful in-place update rolled back: member {itoa} runs its previous binary again in the same container: {}"_ctv>(
            uint64_t(uuid), report);
      }
    }

    haltInPlaceRollout(container, reason);
  }

  // Persist the adopted member and its in-flight update before its Neuron can
  // act on it, as a constructive launch persists its new view first.
  void queueContainerInPlaceUpdate(ContainerView *container, String bootstrap)
  {
    BrainBase *brain = thisBrain;
    if (brain == nullptr || container == nullptr || container->machine == nullptr)
    {
      return;
    }
    auto adoption = inPlaceAdoptions.find(container->uuid);
    if (adoption == inPlaceAdoptions.end())
    {
      return;
    }
    const uint64_t deploymentID = plan.config.deploymentID();
    const uint128_t uuid = container->uuid;
    const std::weak_ptr<uint8_t> lifetime = brain->persistenceLifetime;
    const auto pendingMember = [brain, lifetime, deploymentID, uuid, epoch = brain->containerLaunchAuthorityEpoch(),
                                machine = container->machine]() -> std::pair<ApplicationDeployment *, ContainerView *> {
      if (lifetime.expired() || !epoch || brain->containerLaunchAuthorityEpoch() != epoch) return {};
      auto deploymentIt = brain->deployments.find(deploymentID);
      auto containerIt = brain->containers.find(uuid);
      if (deploymentIt == brain->deployments.end() || containerIt == brain->containers.end()) return {};
      ApplicationDeployment *deployment = deploymentIt->second;
      ContainerView *member = containerIt->second;
      if (!deployment || deployment->state == DeploymentState::failed || !member ||
          member->deploymentID != deploymentID || !member->inPlaceUpdateReceiptPending ||
          member->machine != machine || !deployment->containers.contains(member)) return {};
      return {deployment, member};
    };
    const auto admission = brain->updateSelfPersistenceAdmission();
    if (admission == BrainBase::UpdateSelfPersistenceAdmission::backpressured)
    {
      // Keep the old process serving while the writer drains. Recheck the
      // same adoption on the next Ring turn before requesting durability.
      if (brain->deferPersistenceBackpressureContinuation([pendingMember, bootstrap = std::move(bootstrap)]() mutable {
            auto [deployment, member] = pendingMember();
            if (member) deployment->queueContainerInPlaceUpdate(member, std::move(bootstrap));
          })) return;
    }
    if (admission != BrainBase::UpdateSelfPersistenceAdmission::admitted)
    {
      containerInPlaceUpdateReceipt(container, ContainerInPlaceUpdateResult::refused,
          "runtime state persistence is not admitting writes, so the member keeps its previous binary"_ctv);
      return;
    }
    // Inventory can arrive during persistence. Publish the replayable
    // command only after the exact member record has committed.
    recordPersistedInPlaceUpdate(container, adoption->second);
    // A member awaiting its update receipt cannot hold a single-holder
    // advertisement.  Its move commits before the update's own record on the
    // ordered writer, so the new holder is paired before this member stops.
    brain->noteSingleHolderMemberChanged(container);
    brain->commitStatefulInPlaceUpdateRuntimeStateAsync([pendingMember, uuid, bootstrap = std::move(bootstrap)](bool durable) mutable {
      auto [deployment, member] = pendingMember();
      if (!member) return;
      if (durable == false)
      {
        deployment->containerInPlaceUpdateReceipt(member, ContainerInPlaceUpdateResult::refused,
            "the adopted member could not be persisted before its update"_ctv);
        return;
      }
      auto adoption = deployment->inPlaceAdoptions.find(uuid);
      if (adoption == deployment->inPlaceAdoptions.end()) return;
      adoption->second.bootstrap = std::move(bootstrap);
      adoption->second.lastIssuedAtMs = Time::now<TimeResolution::ms>();
      if (deployment->inPlaceCommandSupported(member, adoption->second))
        deployment->queueSend(member->machine, NeuronTopic::updateContainerInPlace, uuid, adoption->second.bootstrap);
      deployment->armInPlaceUpdateOutcomeDeadline();
    });
  }

  // Ask the Neuron again for the outcome of the same command.  The Neuron
  // answers from its own record (prodigy/container.inplace.update.h), so this
  // never runs an update twice.
  void reissueInPlaceUpdate(ContainerView *container)
  {
    if (container == nullptr || container->inPlaceUpdateReceiptPending == false || container->machine == nullptr)
    {
      return;
    }
    auto adoption = inPlaceAdoptions.find(container->uuid);
    if (adoption == inPlaceAdoptions.end() || adoption->second.bootstrap.size() == 0)
    {
      return;
    }
    if (!inPlaceCommandSupported(container, adoption->second)) return;
    adoption->second.reissues += 1;
    adoption->second.lastIssuedAtMs = Time::now<TimeResolution::ms>();
    queueSend(container->machine, NeuronTopic::updateContainerInPlace, container->uuid, adoption->second.bootstrap);
    armInPlaceUpdateOutcomeDeadline();
  }

  // A fresh inventory from the member's Neuron decides an outcome the Brain
  // may have missed while the control stream was down.  Returns true when the
  // ordinary inventory replay must leave this view untouched, because the
  // Neuron still reports the predecessor's plan for a pending update.
  bool reconcileInPlaceUpdateFromInventory(ContainerView *container, uint64_t reportedDeploymentID)
  {
    if (container == nullptr || container->inPlaceUpdateReceiptPending == false ||
        containers.contains(container) == false)
    {
      return false;
    }
    if (auto rollback = inPlaceAdoptions.find(container->uuid);
        rollback != inPlaceAdoptions.end() && rollback->second.phase == InPlaceAdoption::Phase::rollingBack)
    {
      if (reportedDeploymentID == rollback->second.predecessorDeploymentID)
      {
        containerInPlaceRollbackReceipt(container, ContainerInPlaceUpdateResult::applied,
            "the Neuron's inventory reports the predecessor deployment"_ctv);
        return false;
      }
      if (reportedDeploymentID == plan.config.deploymentID())
      {
        reissueInPlaceUpdate(container);
        return true;
      }
      return false;
    }
    if (reportedDeploymentID == plan.config.deploymentID())
    {
      containerInPlaceUpdateReceipt(container, ContainerInPlaceUpdateResult::applied,
          "the Neuron's inventory reports the requested deployment"_ctv);
      return false;
    }
    auto adoption = inPlaceAdoptions.find(container->uuid);
    if (adoption != inPlaceAdoptions.end() && reportedDeploymentID == adoption->second.predecessorDeploymentID)
    {
      // Not applied yet: still running, already rolled back or refused, or
      // never received.  The Neuron's answer to the same command says which.
      reissueInPlaceUpdate(container);
      return true;
    }
    return false;
  }

  int64_t inPlaceUpdateOutcomeDeadlineMs(void) const
  {
    if (inPlaceUpdateOutcomeDeadlineOverrideMs > 0) return inPlaceUpdateOutcomeDeadlineOverrideMs;
    // Artifact download, verification and staging, the graceful stop and the
    // start of the new binary.
    return int64_t(15) * 60 * 1000 + int64_t(plan.config.sTilKillable) * 1000;
  }

  void armInPlaceUpdateOutcomeDeadline(void)
  {
    if (inPlaceUpdateOutcomeTimer.isLive() || Ring::getRingFD() <= 0)
    {
      return;
    }
    inPlaceUpdateOutcomeTimer.setTimeoutMs(uint64_t(inPlaceUpdateOutcomeDeadlineMs()));
    inPlaceUpdateOutcomeTimer.dispatcher = this;
    inPlaceUpdateOutcomeTimer.flags = uint64_t(DeploymentTimeoutFlags::inPlaceUpdateOutcomeDeadline);
    Ring::queueTimeout(&inPlaceUpdateOutcomeTimer);
  }

  // No pending update waits forever: one overdue command is asked again, and
  // a second deadline without any outcome halts the rollout.  The member then
  // stays where it is; the Neuron's next inventory places it.
  void inPlaceUpdateOutcomeDeadlineExpired(void)
  {
    if (thisBrain == nullptr)
    {
      return;
    }
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    const int64_t deadlineMs = inPlaceUpdateOutcomeDeadlineMs();
    Vector<ContainerView *> overdue = {};
    bool stillPending = false;
    for (auto& [uuid, adoption] : inPlaceAdoptions)
    {
      auto found = thisBrain->containers.find(uuid);
      if (found == thisBrain->containers.end() || found->second == nullptr ||
          found->second->inPlaceUpdateReceiptPending == false || adoption.bootstrap.size() == 0)
      {
        continue;
      }
      if (nowMs - adoption.lastIssuedAtMs >= deadlineMs) overdue.push_back(found->second);
      else stillPending = true;
    }
    for (ContainerView *member : overdue)
    {
      auto adoption = inPlaceAdoptions.find(member->uuid);
      if (adoption == inPlaceAdoptions.end()) continue;
      if (adoption->second.reissues == 0)
      {
        reissueInPlaceUpdate(member);
        stillPending = true;
        continue;
      }
      if (adoption->second.phase == InPlaceAdoption::Phase::rollingBack)
      {
        String reason = {};
        reason.snprintf<"{}; its rollback reported no outcome within {itoa} ms after being asked again"_ctv>(
            adoption->second.haltReason, uint64_t(deadlineMs));
        failInPlaceRollback(member, reason);
        continue;
      }
      inPlaceAdoptions.erase(adoption);
      member->inPlaceUpdateReceiptPending = false;
      clearPersistedInPlaceUpdate(member->uuid);
      String reason = {};
      reason.snprintf<"stateful in-place update of member {itoa} reported no outcome within {itoa} ms after being asked again"_ctv>(
          uint64_t(member->uuid), uint64_t(deadlineMs));
      haltInPlaceRollout(member, reason);
    }
    if (stillPending) armInPlaceUpdateOutcomeDeadline();
  }

  // A Brain that took over mid-rollout has the replicated record of any
  // in-flight update but not its in-memory adoption.  The fresh Neuron
  // inventory says where the member is now: in this deployment means the
  // update was applied; in the predecessor means it was not (yet), and that
  // member is updated first so the Neuron can answer the same command; absent
  // means the member was lost.  Returns false when the rollout halted.
  bool reconcileRecoveredInPlaceUpdates(void)
  {
    if (thisBrain == nullptr)
    {
      return true;
    }
    Vector<ProdigyStatefulInPlaceUpdateOperation> mine = {};
    for (const ProdigyStatefulInPlaceUpdateOperation& operation : thisBrain->statefulInPlaceUpdateRuntimeState)
    {
      if (operation.successorDeploymentID == plan.config.deploymentID() &&
          inPlaceAdoptions.contains(operation.containerUUID) == false)
      {
        mine.push_back(operation);
      }
    }
    for (const ProdigyStatefulInPlaceUpdateOperation& operation : mine)
    {
      auto found = thisBrain->containers.find(operation.containerUUID);
      ContainerView *member = found == thisBrain->containers.end() ? nullptr : found->second;
      if (member != nullptr && member->deploymentID == plan.config.deploymentID() && containers.contains(member))
      {
        // Applied: the next member waits until it is healthy and ready.
        member->inPlaceUpdateReceiptPending = false;
        member->statefulInPlaceUpdateOpen = true;
        inPlaceUpdatedMembers.insert(member->uuid);
        if (member->state == ContainerState::healthy && member->runtimeReady)
        {
          clearPersistedInPlaceUpdate(member->uuid);
          member->noteStatefulInPlaceUpdateSettled();
          continue;
        }
        // Not serving yet: the update still owns the member, and the
        // deadline for its new binary starts again under this master.  If
        // a rollback was in flight, the deadline issues the same command
        // again and the Neuron answers it from its own record.
        recoverAppliedInPlaceUpdate(member, operation);
        continue;
      }
      if (member != nullptr && previous != nullptr &&
          member->deploymentID == operation.predecessorDeploymentID && previous->containers.contains(member) &&
          state == DeploymentState::failed)
      {
        // Rolled back after this deployment halted: the old binary must be
        // healthy and runtime ready again within its deadline.
        if (member->state == ContainerState::healthy && member->runtimeReady)
        {
          clearPersistedInPlaceUpdate(member->uuid);
          continue;
        }
        member->statefulInPlaceUpdateOpen = true;
        InPlaceRollback& rollback = inPlaceRollbacks[member->uuid];
        rollback.predecessorDeploymentID = operation.predecessorDeploymentID;
        rollback.healthDueMs = Time::now<TimeResolution::ms>() + inPlaceHealthDeadlineMs(previous->plan.config);
        rollback.haltReason.snprintf<"stateful in-place update of member {} was rolled back to deployment {itoa} before a Brain failover"_ctv>(
            inPlaceMemberName(member), operation.predecessorDeploymentID);
        armInPlaceHealthDeadline();
        continue;
      }
      if (member != nullptr && previous != nullptr &&
          member->deploymentID == operation.predecessorDeploymentID && previous->containers.contains(member))
      {
        inPlaceRecoveredFirstMember = member->uuid;
        continue;
      }
      clearPersistedInPlaceUpdate(operation.containerUUID);
      String reason = {};
      reason.snprintf<"stateful in-place update halted: member {itoa} was not found where its interrupted update left it"_ctv>(
          uint64_t(operation.containerUUID));
      haltInPlaceRollout(member, reason);
      return false;
    }
    return true;
  }

  // Version gate for same-container rollouts: none starts or continues while
  // any connected Neuron runs an older Prodigy than this Brain.  The rollout
  // stays pending and resumes when the last one is current.
  bool holdInPlaceRolloutForNeuronVersions(void)
  {
    String reason = {};
    if (thisBrain == nullptr)
    {
      return false;
    }
    if (thisBrain->neuronsBehindBinaryVersion(&reason) == false)
    {
      if (inPlaceRolloutHeldForNeuronVersions)
      {
        inPlaceRolloutHeldForNeuronVersions = false;
        inPlaceRolloutHold.clear();
        thisBrain->pushSpinApplicationProgressToMothership(this, "in-place rollout resumed: every connected Neuron is current"_ctv);
      }
      return false;
    }
    String hold = {};
    hold.snprintf<"waiting for Neuron upgrades before updating members in place: {}"_ctv>(reason);
    if (inPlaceRolloutHeldForNeuronVersions == false || inPlaceRolloutHold.equal(hold) == false)
    {
      inPlaceRolloutHold = hold;
      inPlaceRolloutHeldForNeuronVersions = true;
      basics_log("deployment %llu %s\n", (unsigned long long)plan.config.deploymentID(), hold.c_str());
      thisBrain->pushSpinApplicationProgressToMothership(this, hold);
    }
    return true;
  }

  // Called when a Neuron registers: an executor held at the version gate
  // re-checks it.  Only the gate sets the hold, so the executor is suspended
  // there whenever the hold is set.
  void resumeInPlaceRolloutHeldForNeuronVersions(void)
  {
    if (inPlaceRolloutHeldForNeuronVersions == false || schedulingStack.execution == nullptr ||
        consumingSchedulingExecution || waitingOnContainers.empty() == false)
    {
      return;
    }
    if (state == DeploymentState::failed || thisBrain == nullptr || thisBrain->neuronsBehindBinaryVersion(nullptr) == false)
    {
      consumeSchedulingExecution();
    }
    else
    {
      // Still behind: refresh which Neurons the report names.
      (void)holdInPlaceRolloutForNeuronVersions();
    }
  }

  // The next in-place member waits until every member already updated in
  // place is healthy and runtime-ready (caught up with its siblings).
  ContainerView *inPlaceUpdatedMemberNotReady(void) const
  {
    if (thisBrain == nullptr)
    {
      return nullptr;
    }
    for (uint128_t uuid : inPlaceUpdatedMembers)
    {
      auto found = thisBrain->containers.find(uuid);
      if (found == thisBrain->containers.end() || found->second == nullptr)
      {
        continue;
      }
      ContainerView *member = found->second;
      if (containers.contains(member) == false || member->deploymentID != plan.config.deploymentID())
      {
        continue;
      }
      if (member->inPlaceUpdateReceiptPending || member->state != ContainerState::healthy || member->runtimeReady == false)
      {
        return member;
      }
    }
    return nullptr;
  }

  // map over machines, including potential compactions
  // this calculates a deployment of an application over a cluster, including transitioning from the last version(s) to this most recent
  void architect(CoroutineStack *coro, bool onlyMeasure, bool allowCompactionForScheduling = true, bool allowNewMachinesForScheduling = true)
  {
    if (!onlyMeasure && rejectRefusedRoutineStatefulVersionChange()) co_return;
    if (plan.isStateful)
    {
      prodigyLogDeployHeapSnapshot(
          "architect-begin",
          plan.config.deploymentID(),
          plan.config.applicationID,
          toSchedule.size(),
          waitingOnContainers.size(),
          containers.size(),
          nShardGroups,
          nTargetBase,
          nDeployed(),
          nHealthy(),
          uint64_t(onlyMeasure),
          uint64_t(previous != nullptr));
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG("architect stateful head=%llu previous=%llu isStateful=%d allowUpdateInPlace=%d shards=%u target=%u deployed=%u healthy=%u previousContainers=%u\n",
                        (unsigned long long)plan.config.deploymentID(),
                        (unsigned long long)(previous ? previous->plan.config.deploymentID() : 0),
                        int(plan.isStateful), int(plan.stateful.allowUpdateInPlace),
                        unsigned(nShardGroups), unsigned(nTarget()), unsigned(nDeployed()),
                        unsigned(nHealthy()), unsigned(previous ? previous->containers.size() : 0));
#endif
    }

    auto replacementFit = [&](ContainerView *container, const MachineResourcesDelta& existing, MachineResourcesDelta& credited) -> uint32_t {
      if (previous == nullptr || container == nullptr || container->machine == nullptr ||
          previous->containers.contains(container) == false || container->plannedWork != nullptr)
        return 0;
      Machine *machine = container->machine;
      auto indexed = machine->containersByDeploymentID.find(previous->plan.config.deploymentID());
      if (indexed == machine->containersByDeploymentID.end() ||
          std::find(indexed->second.begin(), indexed->second.end(), container) == indexed->second.end())
        return 0;
      credited = existing;
      // Only local serialized exchange can place a second equal root in
      // the permanent reservation. Its steady charge stays with the member.
      ApplicationConfig reusable = previous->plan.config;
      if (!reservedUpgradeEligible(container)) reusable.filesystemMB = 0;
      prodigyApplyPlannedMachineScalarDelta(credited, reusable, -1);
      prodigyAppendGPUMemoryMBs(credited.gpuMemoryMBs, container->assignedGPUMemoryMBs);
      prodigyAppendAssignedGPUDevices(credited.gpuDevices, container->assignedGPUDevices);
      return nFitOnMachine(this, machine, 1, credited);
    };

    // A routine plan that permits only in-place replacement must be able to
    // update every live member in place. Otherwise the generic placer below
    // would pair a destroy-first relocation with an empty successor.
    if (!onlyMeasure && !plan.moveConstructively && routineStatefulVersionChange())
    {
      for (ContainerView *container : previous->containers)
      {
        if (container == nullptr || container->plannedWork != nullptr || routineStatefulMemberRetiring(container)) continue;
        MachineResourcesDelta credited;
        if (container->machine == nullptr ||
            BrainBase::neuronControlStreamActive(container->machine) == false ||
            statefulMemberCanUpdateInPlace(container) == false ||
            replacementFit(container, MachineResourcesDelta {}, credited) == 0)
        {
          String refusal = {};
          refusal.snprintf<"stateful version change refused: member {itoa} cannot be updated in place on its machine and the plan does not allow constructive replacement"_ctv>(
              uint64_t(container->uuid));
          failRoutineStatefulVersionChange(refusal);
          co_return;
        }
      }
    }

    Vector<std::pair<ContainerView *, ContainerView *>> recoveredReplacements;
    const bool hasUnownedStatefulReservation = plan.isStateful && std::any_of(
        containers.begin(), containers.end(), [](const ContainerView *container) {
          return container && container->state == ContainerState::planned &&
              container->fragment == 0 && !container->runtimeReady && !container->plannedWork;
        });
    if (hasUnownedStatefulReservation)
    {
      // A restored reservation already owns its UUID and scalar/GPU accounting.
      // Rebind its lost work only at the normal healthy-predecessor handoff;
      // measurement and partial cohorts must not allocate a second replacement.
      if (onlyMeasure || !collectRecoveredUnlaunchedStatefulReplacements(recoveredReplacements) ||
          previous->nTarget() == 0 || previous->nHealthy() != previous->nTarget() ||
          previous->nDeployed() != previous->nTarget()) co_return;
      rebuildRecoveredContainerCounts();
    }

    Vector<uint32_t> shardsForCreation; // only stateful
    Vector<uint32_t> awaitingSeed;

    bytell_hash_map<Machine *, MachineResourcesDelta> initialMachineResources; // used when measuring to revert
    bytell_hash_map<Machine *, MachineResourcesDelta> deltasByMachine; // we can't add back deletion resources until after the container is destroyed
    bytell_hash_set<Machine *> deletedOnMachines;

    auto logInitialMachineResources = [&](Machine *machine) -> void {
      if (initialMachineResources.contains(machine) == false)
      {
        MachineResourcesDelta& resources = initialMachineResources[machine];
        resources.nLogicalCores = machine->nLogicalCores_available;
        resources.sharedCPUMillis = machine->sharedCPUMillis_available;
        resources.nMemoryMB = machine->memoryMB_available;
        resources.nStorageMB = machine->storageMB_available;
        resources.storageReserved = machine->storageReserved;
        resources.isolatedLogicalCoresCommitted = machine->isolatedLogicalCoresCommitted;
        resources.sharedCPUMillisCommitted = machine->sharedCPUMillisCommitted;
        resources.gpuMemoryMBs = machine->availableGPUMemoryMBs;
        for (uint32_t index : machine->availableGPUHardwareIndexes)
        {
          if (index < machine->hardware.gpus.size())
          {
            resources.gpuDevices.push_back(prodigyAssignedGPUDeviceFromHardware(machine->hardware.gpus[index]));
          }
        }
      }
    };

    bytell_hash_set<ContainerView *> containersToDestroy;
    if (previous && previous->containers.size() > 0)
    {
      containersToDestroy = previous->containers;
    }
    for (const auto& [source, reservation] : recoveredReplacements)
    {
      toSchedule.push_back(planStatefulReplaceOnMachine(source, reservation));
      containersToDestroy.erase(source);
    }

    // by the time we get to architect, by the time this new deployment is deploying, all previous work from the last deployment has completed
    // so all previous containers are healthy

    // there's no point in even attempting in-place updates for stateless
    if (plan.isStateful)
    {
      if (nShardGroups > 0)
      {
        for (uint32_t cursor = nShardGroups; cursor > 0; cursor--)
        {
          uint32_t n = cursor - 1;

          // if this were called by evaluateAfterNewMaster, we might have some containers that exist
          uint32_t existing = containersByShardGroup[n].size();
          uint32_t desired = desiredReplicaCountForShardGroup(n);
          if (existing < desired)
          {
            // Capacity alone cannot reconstruct data after a takeover. Do
            // not let a missing serving group fall through to genesis.
            if (recordUnplacedReplacementSlots && !previous && recoveryNeedsSeed() && !statefulSeedSourceAvailable(n))
              awaitingSeed.insert(awaitingSeed.end(), desired - existing, n);
            else
              shardsForCreation.insert(shardsForCreation.end(), desired - existing, n);
          }
        }
      }

      if (containersToDestroy.size() > 0)
      {
        if (plan.stateful.allowUpdateInPlace) // even if moveConstructively were true, this would override that for any that can be done in place
        {
          for (auto it = containersToDestroy.begin(); it != containersToDestroy.end();)
          {
            ContainerView *container = *it;

            Machine *machine = container->machine;
            const bool controlActive = BrainBase::neuronControlStreamActive(machine);
            MachineResourcesDelta credited;
            const uint32_t fit = controlActive ? replacementFit(container, deltasByMachine[machine], credited) : 0;
#if PRODIGY_DEBUG
            PRODIGY_DEBUG_LOG("stateful inplace candidate deploymentID=%llu head=%llu previous=%llu oldContainer=%llu host=%u controlActive=%d runtimeReady=%d nFit=%u\n",
                              (unsigned long long)plan.config.deploymentID(),
                              (unsigned long long)plan.config.deploymentID(),
                              (unsigned long long)(previous ? previous->plan.config.deploymentID() : 0),
                              (unsigned long long)container->uuid,
                              machine ? unsigned(machine->private4) : 0u,
                              int(controlActive), machine ? int(machine->runtimeReady) : 0, unsigned(fit));
#endif
            if (controlActive == false)
            {
              it++;
              continue;
            }

            // An in-place update keeps the member's own container; a member
            // whose container would have to change is not updated in place.
            if (statefulMemberCanUpdateInPlace(container) == false)
            {
              it++;
              continue;
            }

            if (fit > 0)
            {
              // The member keeps its GPU devices: credit only the
              // predecessor's scalar reservation.
              const bool funded = reservedUpgradeEligible(container);
              ApplicationConfig reusable = previous->plan.config;
              if (!funded) reusable.filesystemMB = 0;
              prodigyApplyPlannedMachineScalarDelta(deltasByMachine[machine], reusable, -1);

              if (onlyMeasure)
              {
                logInitialMachineResources(machine);
              }
              // these may temporarily go negative but it doesn't matter
              prodigyDebitMachineScalarResources(machine, plan.config, 1);

              nDeployedBase += 1;

              // we don't need to change countPerMachine, countPerRack or racksByShardGroup because they remain the same with an in-place update

              shardsForCreation.erase(std::find(shardsForCreation.begin(), shardsForCreation.end(), container->shardGroup));

              scheduleStatefulUpdateInPlace(container, true, funded ? machine->uuid : 0);

              it = containersToDestroy.erase(it);

              continue;
            }

            it++;
          }
        }
      }
    }

    auto planDeletion = [&](ContainerView *container) -> DeploymentWork * {
      MachineResourcesDelta& deltas = deltasByMachine[container->machine];
      prodigyApplyPlannedMachineScalarDelta(deltas, previous->plan.config, -1);
      prodigyAppendGPUMemoryMBs(deltas.gpuMemoryMBs, container->assignedGPUMemoryMBs);
      prodigyAppendAssignedGPUDevices(deltas.gpuDevices, container->assignedGPUDevices);

      DeploymentWork *dwork = nullptr;

      if (plan.isStateful)
      {
        dwork = planStatefulDestruction(container, plan.moveConstructively && routineStatefulVersionLineage());
      }
      else
      {
        dwork = planStatelessDestruction(container, "planDeletion");
      }

      deletedOnMachines.insert(container->machine);

      return dwork;
    };

    auto selectPlanStatelessDeletion = [&](void) -> DeploymentWork * { // only stateless uses this
      if (auto it = containersToDestroy.begin(); it != containersToDestroy.end())
      {
        ContainerView *container = *it;

        containersToDestroy.erase(it);

        if (previous->containers.contains(container))
        {
          return planDeletion(container);
        }
      }

      return nullptr;
    };

    // Destroy-first ordering retires the paired predecessor before its
    // successor starts. Only then may a successor take its own predecessor's
    // machine: that predecessor is the one it is paired with, and nothing else
    // of the group may live there.
    auto destroyFirstPredecessorOnMachine = [&](Machine *machine, uint32_t shardGroup) -> ContainerView * {
      if (plan.moveConstructively || previous == nullptr)
      {
        return nullptr;
      }

      for (ContainerView *container : containersToDestroy)
      {
        if (container != nullptr && container->machine == machine && container->shardGroup == shardGroup &&
            previous->containers.contains(container))
        {
          return container;
        }
      }

      return nullptr;
    };

    auto selectPlanStatefulDeletion = [&](uint32_t shardGroup, ContainerView *paired) -> DeploymentWork * {
      if (paired != nullptr)
      {
        containersToDestroy.erase(paired);
        return planDeletion(paired);
      }

      // if no container still exists of that shard group, the loop will eventually terminate
      for (auto it = containersToDestroy.begin(); it != containersToDestroy.end(); it++)
      {
        if (ContainerView *container = *it; container->shardGroup == shardGroup)
        {
          containersToDestroy.erase(it);

          if (previous->containers.contains(container))
          {
            return planDeletion(container);
          }
          else
          {
            break;
          }
        }
      }

      return nullptr;
    };

    if (nDeployed() < nTarget()) // it's possible we scheduled all the stateful updates in place
    {
      bool scheduleSurgeOnReserved = false;
      bool allowCompaction = allowCompactionForScheduling;
      bool allowNewMachines = (onlyMeasure == false && allowNewMachinesForScheduling);

      if (plan.isStateful)
      {
        Vector<uint32_t> placedFromClaims = {};
        Vector<uint32_t> refusedBySeparation = {};
        auto machines = gatherMachinesForScheduling(coro, scheduleSurgeOnReserved, deltasByMachine, allowCompaction, allowNewMachines, [=, this](MachineTicket *ticket) -> void {
          ticket->shardGroups = shardsForCreation;
          buildPlacementTopologyEpochs(ticket->placementTopologyEpochs, shardsForCreation);
        },
                                                     deletedOnMachines, onlyMeasure == false);
        while (true)
        {
          if (machines.hasValue() == false)
          {
            if (machines.advance() == false)
            {
              if (machines.blocked())
              {
                if (coro == nullptr)
                {
                  basics_log("architect stateful blocked without coroutine stack deploymentID=%llu\n",
                             (unsigned long long)plan.config.deploymentID());
                  co_return;
                }

                uint32_t generatorSuspendIndex = coro->nextSuspendIndex();
                if (generatorSuspendIndex == 0)
                {
                  basics_log("architect stateful invalid suspend ordering deploymentID=%llu\n",
                             (unsigned long long)plan.config.deploymentID());
                  co_return;
                }

                nSuspended += 1;
                co_await coro->suspendAtIndex(generatorSuspendIndex - 1);
                nSuspended -= 1;
                continue;
              }

              break;
            }
          }

          auto yielded = machines.value();
          machines.clearValue();

          Machine *machine = yielded.first;
          MachineTicket *ticket = yielded.second;
          if (machine == nullptr)
          {
            continue;
          }
          if (prodigyMachineReadyForScheduling(machine) == false)
          {
            continue;
          }
          if (machine->lifetime == MachineLifetime::spot)
          {
            continue;
          }

          if (ticket == nullptr)
          {
            for (auto it = shardsForCreation.begin(); it != shardsForCreation.end();)
            {
              uint32_t shardGroup = *it;
              ContainerView *paired = destroyFirstPredecessorOnMachine(machine, shardGroup);
              const bool rackAdmits = canPlaceReplicaForShardGroupOnRack(shardGroup, machine->rack);
              if (rackAdmits && machineHostsLiveShardGroupMember(machine, shardGroup, paired) == false)
              {
                ApplicationConfig schedulingConfig = statefulConstructionConfigForShardGroup(shardGroup);
                if (nFitOnMachine(this, machine, 1, deltasByMachine[machine], &schedulingConfig) > 0)
                {
                  it = shardsForCreation.erase(it);

                  nDeployedBase += 1;

                  countPerMachine[machine] += 1;
                  countPerRack[machine->rack] += 1;
                  racksByShardGroup[shardGroup].insert(machine->rack);

                  if (onlyMeasure)
                  {
                    logInitialMachineResources(machine);
                  }
                  prodigyDebitMachineScalarResources(machine, schedulingConfig, 1);

                  DeploymentWork *dwork = selectPlanStatefulDeletion(shardGroup, paired);
                  Vector<uint32_t> assignedGPUMemoryMBs = {};
                  Vector<AssignedGPUDevice> assignedGPUDevices = {};
                  bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, nullptr, &deltasByMachine[machine], schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
                  assert(assignedGPUs && "stateful construction must reserve GPUs");
                  DeploymentWork *cwork = planStatefulConstruction(machine, shardGroup, statefulWorkerTopologyUpgradeLocksShardGroup(shardGroup) ? statefulWorkerTopologyUpgradeTargetEpoch : 0, architectedStatefulConstructionDataStrategy(shardGroup), std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

                  scheduleConstructionDestruction(cwork, dwork);
                }
                else
                {
                  break;
                }
              }
              else
              {
                if (rackAdmits &&
                    std::find(refusedBySeparation.begin(), refusedBySeparation.end(), shardGroup) == refusedBySeparation.end())
                {
                  refusedBySeparation.push_back(shardGroup);
                }
                it++;
                continue;
              }
            }

            if (shardsForCreation.size() == 0)
            {
              break;
            }
          }
          else // ticket != nullptr so this machine is a new machine which we claimed on
          {
            for (uint32_t index = 0; index < ticket->shardGroups.size(); ++index)
            {
              uint32_t shardGroup = ticket->shardGroups[index];
              placedFromClaims.push_back(shardGroup);
              uint32_t topologyEpoch = placementTopologyEpochForIndex(ticket, index);
              ApplicationConfig schedulingConfig = statefulPlacementConfig(topologyEpoch);
              nDeployedBase += 1;

              DeploymentWork *dwork = selectPlanStatefulDeletion(shardGroup, nullptr);
              Vector<uint32_t> assignedGPUMemoryMBs = {};
              Vector<AssignedGPUDevice> assignedGPUDevices = {};
              bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, nullptr, schedulingConfig, assignedGPUMemoryMBs, assignedGPUDevices);
              assert(assignedGPUs && "claimed stateful construction must consume reserved GPUs");
              DeploymentWork *cwork = planStatefulConstruction(machine, shardGroup, topologyEpoch, architectedStatefulConstructionDataStrategy(shardGroup), std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

              scheduleConstructionDestruction(cwork, dwork);
            }
          }
        }

        if (onlyMeasure == false)
        {
          noteShardGroupSeparationHold(shardsForCreation, placedFromClaims, refusedBySeparation);
          if (recordUnplacedReplacementSlots)
          {
            shardsForCreation.insert(shardsForCreation.end(), awaitingSeed.begin(), awaitingSeed.end());
            recordUnplacedReplacements(shardsForCreation, placedFromClaims);
          }
        }
      }
      else
      {

        uint32_t maxPerRack = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerRackRatio);
        uint32_t maxPerMachine = prodigyStaticPlacementMaximum(nTarget(), plan.stateless.maxPerMachineRatio);

        bool scheduleSurgeOnReserved;

        auto machines = gatherMachinesForScheduling(coro, scheduleSurgeOnReserved, deltasByMachine, allowCompaction, allowNewMachines, [=](MachineTicket *ticket) -> void {
        },
                                                     deletedOnMachines, onlyMeasure == false);
        while (true)
        {
          if (machines.hasValue() == false)
          {
            if (machines.advance() == false)
            {
              if (machines.blocked())
              {
                if (coro == nullptr)
                {
                  basics_log("architect stateless blocked without coroutine stack deploymentID=%llu\n",
                             (unsigned long long)plan.config.deploymentID());
                  co_return;
                }

                uint32_t generatorSuspendIndex = coro->nextSuspendIndex();
                if (generatorSuspendIndex == 0)
                {
                  basics_log("architect stateless invalid suspend ordering deploymentID=%llu\n",
                             (unsigned long long)plan.config.deploymentID());
                  co_return;
                }

                nSuspended += 1;
                co_await coro->suspendAtIndex(generatorSuspendIndex - 1);
                nSuspended -= 1;
                continue;
              }

              break;
            }
          }

          auto yielded = machines.value();
          machines.clearValue();

          Machine *machine = yielded.first;
          MachineTicket *ticket = yielded.second;
          if (machine == nullptr)
          {
            continue;
          }
          if (prodigyMachineReadyForScheduling(machine) == false)
          {
            continue;
          }

          bool isBase;
          uint32_t nFit;

          if (ticket == nullptr)
          {
            uint32_t budget;

            // only scheduleSurgeOnReserved if we've already scheduled all the base instances onto durable machines but
            // still had some surge instances left unscheduled onto spot machines, and so am scheduling them onto durable machines
            // so we never scheduled base and surge at the same time here
            if (machine->lifetime == MachineLifetime::spot || scheduleSurgeOnReserved)
            {
              isBase = false;
              budget = lifetimeShortfall(nTargetSurge, nDeployedSurge);
            }
            else
            {
              isBase = true;
              budget = lifetimeShortfall(nTargetBase, nDeployedBase);
            }

            if (budget == 0)
            {
              if (nDeployed() == nTarget())
              {
                break;
              }
              continue;
            }

            if (uint32_t machineBudget = prodigyRemainingPlacementBudget(maxPerMachine, countPerMachine.getIf(machine)); machineBudget < budget)
            {
              budget = machineBudget;
            }
            if (uint32_t rackBudget = prodigyRemainingPlacementBudget(maxPerRack, countPerRack.getIf(machine->rack)); rackBudget < budget)
            {
              budget = rackBudget;
            }

            if (budget == 0)
            {
              if (nDeployed() == nTarget())
              {
                break;
              }
              continue;
            }

            // nFit doesn't accurately capture the true machine resources... but we could also be destructing
            // containers on machines that we already passed over... so only way i guess is to loop over
            // deltasByMachine at the end

            if (nFit = nFitOnMachine(this, machine, budget, deltasByMachine[machine]); nFit > 0)
            {
              countPerMachine[machine] += nFit;
              countPerRack[machine->rack] += nFit;

              if (onlyMeasure)
              {
                logInitialMachineResources(machine);
              }
              prodigyDebitMachineScalarResources(machine, plan.config, nFit);
            }
            else
            {
              continue;
            }
          }
          else // ticket != nullptr, so this is a new machine
          {
            nFit = ticket->nNow;
            isBase = (machine->lifetime != MachineLifetime::spot);
          }

          if (isBase)
          {
            nDeployedBase += nFit;
          }
          else
          {
            nDeployedSurge += nFit;
          }

          do
          {
            DeploymentWork *dwork = selectPlanStatelessDeletion();
            Vector<uint32_t> assignedGPUMemoryMBs = {};
            Vector<AssignedGPUDevice> assignedGPUDevices = {};
            bool assignedGPUs = prodigyTakeAssignedGPUsForScheduling(machine, ticket, (ticket ? nullptr : &deltasByMachine[machine]), plan.config, assignedGPUMemoryMBs, assignedGPUDevices);
            assert(assignedGPUs && "stateless construction must reserve GPUs");
            DeploymentWork *cwork = planStatelessConstruction(machine, (isBase ? ApplicationLifetime::base : ApplicationLifetime::surge), std::move(assignedGPUMemoryMBs), std::move(assignedGPUDevices));

            scheduleConstructionDestruction(cwork, dwork);

          } while (--nFit > 0);

          if (nDeployed() == nTarget())
          {
            break;
          }
        }
      }
    }

    if (onlyMeasure)
    {
      for (const auto& [machine, resources] : initialMachineResources)
      {
        machine->nLogicalCores_available = resources.nLogicalCores;
        machine->sharedCPUMillis_available = resources.sharedCPUMillis;
        machine->memoryMB_available = resources.nMemoryMB;
        machine->storageMB_available = resources.nStorageMB;
        machine->storageReserved = resources.storageReserved;
        machine->isolatedLogicalCoresCommitted = resources.isolatedLogicalCoresCommitted;
        machine->sharedCPUMillisCommitted = resources.sharedCPUMillisCommitted;
        machine->availableGPUMemoryMBs = resources.gpuMemoryMBs;
        machine->availableGPUHardwareIndexes.clear();
        for (const AssignedGPUDevice& device : resources.gpuDevices)
        {
          for (uint32_t index = 0; index < machine->hardware.gpus.size(); ++index)
          {
            if (machine->hardware.gpus[index].busAddress == device.busAddress)
            {
              machine->availableGPUHardwareIndexes.push_back(index);
              break;
            }
          }
        }
      }
    }

    if (plan.isStateful)
    {
      prodigyLogDeployHeapSnapshot(
          "architect-end",
          plan.config.deploymentID(),
          plan.config.applicationID,
          toSchedule.size(),
          waitingOnContainers.size(),
          containers.size(),
          nShardGroups,
          nTargetBase,
          nDeployed(),
          nHealthy(),
          uint64_t(onlyMeasure),
          uint64_t(waitingOnCompactions));
    }
  }

  // called on the head deployment after new master
  void evaluateAfterNewMaster(void)
  {
    if (statefulHorizontalGrowthRefused() &&
        std::any_of(containers.begin(), containers.end(), [](const auto *container) {
          return container && container->shardGroup != 0;
        })) {
      nShardGroups = nTargetBase = 0;
      state = DeploymentState::failed;
      return;
    }
    state = DeploymentState::deploying;
    stateChangedAtMs = Time::now<TimeResolution::ms>();

    // set autoscale timers to check for scaling

    if (plan.isStateful)
    {
      nShardGroups = containersByShardGroup.size();
      nTargetBase = 0;
      for (uint32_t shardGroup = 0; shardGroup < nShardGroups; ++shardGroup)
      {
        nTargetBase += desiredReplicaCountForShardGroup(shardGroup);
      }
      nTargetSurge = 0;
      nTargetCanary = 0;
      nDeployedBase = 0;
      nDeployedCanary = 0;
      nDeployedSurge = 0;
      nHealthyBase = 0;
      nHealthyCanary = 0;
      nHealthySurge = 0;

      for (ContainerView *container : containers)
      {
        switch (container->lifetime)
        {
          case ApplicationLifetime::base:
            {
              nDeployedBase += 1;
              if (container->state == ContainerState::healthy)
              {
                nHealthyBase += 1;
              }
              break;
            }
          case ApplicationLifetime::surge:
            {
              nTargetSurge += 1;
              nDeployedSurge += 1;
              if (container->state == ContainerState::healthy)
              {
                nHealthySurge += 1;
              }
              break;
            }
          case ApplicationLifetime::canary:
            {
              nTargetCanary += 1;
              nDeployedCanary += 1;
              if (container->state == ContainerState::healthy)
              {
                nHealthyCanary += 1;
              }
              break;
            }
        }
      }
    }
    else
    {
      discardRecoveredStatelessContainersOnUnavailableHosts("evaluateAfterNewMaster");
      nTargetBase = plan.stateless.nBase;
      nTargetSurge = 0;
      nTargetCanary = 0;
      nDeployedBase = 0;
      nDeployedCanary = 0;
      nDeployedSurge = 0;
      nHealthyBase = 0;
      nHealthyCanary = 0;
      nHealthySurge = 0;

      // possible we lost some containers
      for (ContainerView *container : containers)
      {
        // the simplest thing to do is to just blindly reopen every wormwhole and
        // have the switchboard auto-reject by containerID for exiting holes
        thisBrain->sendNeuronOpenSwitchboardWormholes(container, plan.wormholes);
        if (container->whiteholes.empty() == false)
        {
          thisBrain->sendNeuronOpenSwitchboardWhiteholes(container, container->whiteholes);
        }

        switch (container->lifetime)
        {
          case ApplicationLifetime::base:
            {
              nDeployedBase += 1;
              if (container->state == ContainerState::healthy && recoveredStatelessContainerHostIsLive(container))
              {
                nHealthyBase += 1;
              }
              break;
            }
          case ApplicationLifetime::surge:
            {
              // maybe we had more surge containers and lost some... but this will give us a rough approximation... and any missing will be created upon next loadStress
              nTargetSurge += 1;
              nDeployedSurge += 1;
              if (container->state == ContainerState::healthy && recoveredStatelessContainerHostIsLive(container))
              {
                nHealthySurge += 1;
              }
              break;
            }
          case ApplicationLifetime::canary:
            {
              // assume it was successful and destroy it
              scheduleStatelessDestruction(container);
              break;
            }
        }
      }

      // The replicated autoscale state, when present, owns the targets: base
      // growth survives failover and surge follows the last decided target.
      (void)restorePersistedStatelessAutoscaleState();
    }

    // if master failed while transitoning deployment versions, architect will clean up any containers from previous deployment
    if (nDeployedBase < nTargetBase)
    {
      architect(nullptr, false, false, false);
    }

    // if move constructively it's possible we could have had all our base instances but have left 1 old instance?
    scheduleRemainingPreviousStatelessDestruction("evaluateAfterNewMaster");

    if (toSchedule.size() > 0)
    {
      schedule(nullptr);
    }
    else
    {
      setDeploymentRunning();
    }
  }

  // might be dangerous to expose this as an option...
  void destroy(void)
  {
    clearStatefulWorkerTopologyUpgradeOperation();
    state = DeploymentState::decommissioning;
    stateChangedAtMs = Time::now<TimeResolution::ms>();

    if (containers.size() > 0)
    {
      for (ContainerView *container : containers)
      {
        if (plan.isStateful)
        {
          scheduleStatefulDestruction(container);
        }
        else
        {
          scheduleStatelessDestruction(container);
        }
      }

      CoroutineStack *coro = new CoroutineStack();

      co_await coro->suspendUsRunThis([&](void) -> void {
        schedule(coro);
      });

      delete coro;
    }

    thisBrain->deploymentsByApp.erase(plan.config.applicationID);
    thisBrain->releaseRoutableResourceLeasesForDeployment(plan.config.deploymentID());
    if (auto it = thisBrain->deployments.find(plan.config.deploymentID()); it != thisBrain->deployments.end())
    {
      if (it->second == this)
      {
        thisBrain->deployments.erase(it);
      }
    }

    // free this deployment object
    delete this;
  }

  bool schedulingExecutionQuiescent(void) const
  {
    return !currentlyExecutingWork && !schedulingStack.execution && !retiredSchedulingExecution &&
        !consumingSchedulingExecution && schedulingStack.waiters.empty() && nSuspended == 0 &&
        waitingOnContainers.empty() && !waitingOnCompactions && !canaryStack;
  }

  bool unlaunchedPlannerReservationsQuiescent(void) const
  {
    return schedulingExecutionQuiescent() && toSchedule.empty() &&
        deferredDurableContainerSpins.empty() && !durableContainerLaunchPersistenceContinuationQueued;
  }

  bool collectRecoveredUnlaunchedStatefulReplacements(
      Vector<std::pair<ContainerView *, ContainerView *>>& replacements) const
  {
    replacements.clear();
    const auto reject = [&] { replacements.clear(); return false; };
    if (!thisBrain || !previous || previous->next != this || !plan.isStateful ||
        !previous->plan.isStateful || !plan.stateful.allowUpdateInPlace ||
        !prodigyMaterializedStatefulRecoveryPlansAreCompatible(previous->plan, plan) ||
        (state != DeploymentState::none && state != DeploymentState::waitingToDeploy &&
         state != DeploymentState::deploying) ||
        containers.empty() || !unlaunchedPlannerReservationsQuiescent()) return false;
    bytell_hash_set<ContainerView *> sources;
    for (ContainerView *reservation : containers)
    {
      if (!reservation || !reservation->machine ||
          !BrainBase::neuronControlStreamActive(reservation->machine) || !reservation->machine->runtimeReady ||
          reservation->deploymentID != plan.config.deploymentID() ||
          reservation->state != ContainerState::planned || reservation->fragment != 0 ||
          reservation->runtimeReady || reservation->plannedWork || !reservation->whiteholes.empty() ||
          !reservation->isStateful || reservation->lifetime != ApplicationLifetime::base ||
          !thisBrain->containers.contains(reservation->uuid) ||
          thisBrain->containers.at(reservation->uuid) != reservation ||
          !reservation->machine->containersByDeploymentID.hasEntryFor(reservation->deploymentID, reservation))
        return reject();
      ContainerView *source = nullptr;
      for (ContainerView *candidate : previous->containers)
      {
        if (!candidate || candidate->machine != reservation->machine ||
            candidate->shardGroup != reservation->shardGroup) continue;
        if (source || candidate->deploymentID != previous->plan.config.deploymentID() ||
            !candidate->isStateful || candidate->lifetime != ApplicationLifetime::base ||
            candidate->state != ContainerState::healthy || !candidate->runtimeReady ||
            candidate->fragment == 0 || candidate->plannedWork ||
            !thisBrain->containers.contains(candidate->uuid) ||
            thisBrain->containers.at(candidate->uuid) != candidate ||
            !candidate->machine->containersByDeploymentID.hasEntryFor(candidate->deploymentID, candidate))
          return reject();
        source = candidate;
      }
      if (!source || !sources.insert(source).second) return reject();
      replacements.emplace_back(source, reservation);
    }
    return true;
  }

  bool memberRelocationDestinationEligible(Machine *machine)
  {
    return machine && machine->rack && machine->lifetime != MachineLifetime::spot &&
        prodigyMachineReadyForScheduling(machine) && thisBrain->machines.contains(machine) &&
        thisBrain->brainConfig.configBySlug.contains(machine->slug) &&
        thisBrain->statefulServingResourceObservationSupported(machine);
  }

  bool memberGrowthFits(Machine *machine, const ApplicationConfig& target, uint32_t count)
  {
    return (int64_t(target.totalMemoryMB()) - plan.config.totalMemoryMB()) * count <= machine->memoryMB_available &&
           (int64_t(target.totalStorageMB()) - plan.config.totalStorageMB()) * count <= machine->storageMB_available &&
           machine->storageGrowthFits(plan.config, target, count);
  }

  uint32_t memberRelocationSlots(Machine *machine, const ApplicationConfig& target, uint32_t retained)
  {
    MachineResourcesDelta available;
    if (!retained) return nFitOnMachine(this, machine, nShardGroups, available, &target, false, false);
    if (!memberGrowthFits(machine, target, retained)) return 0;
    // Debit only growth. Every old grant, even a departing member's, is
    // still charged. Existing volumes grow at their original device width.
    const auto& current = plan.config;
    available.nMemoryMB = -int32_t((int64_t(target.totalMemoryMB()) - current.totalMemoryMB()) * retained);
    available.nStorageMB = -int32_t((int64_t(target.totalStorageMB()) - current.totalStorageMB()) * retained);
    available.storageReserved.dataMB = -available.nStorageMB;
    uint32_t slots = nFitOnMachine(this, machine, nShardGroups, available, &target, false, false);
    if (slots && available.storageReserved.dataMB && machine->storageReserved.mounts.size() > 1)
    {
      auto projected = machine->storageReserved;
      projected.adjustData(current.storageMB, -int64_t(retained));
      projected.adjustData(target.storageMB, retained, current.storageMB);
      slots = projected.freshStorageFit(target.storageMB, slots);
    }
    return slots;
  }

  bool memberRelocationChoices(const ApplicationConfig& target, Vector<PlacementHost>& hosts,
                               Vector<uint32_t>& groups, Vector<ContainerView *>& constrained)
  {
    const auto& current = plan.config;
    if (!thisBrain || !plan.isStateful || plan.stateful.writerMode != StatefulWriterMode::allMasters ||
        !nShardGroups || nShardGroups > maxStatefulShardGroups || containers.size() != statefulShardGroupReplicaCount * nShardGroups ||
        statefulWorkerTopologyUpgradePending || deployingNewShardGroup || applicationRequiredWholeGPUs(current) ||
        target.nLogicalCores != current.nLogicalCores || target.sharedCPUMillis != current.sharedCPUMillis ||
        target.filesystemMB != current.filesystemMB || target.memoryMB < current.memoryMB || target.storageMB < current.storageMB ||
        !statefulVerticalTargetFitsCounters(target.nLogicalCores, target.memoryMB, target.storageMB)) return false;

    bytell_hash_map<Machine *, Vector<ContainerView *>> members;
    Vector<uint32_t> counts(nShardGroups);
    bytell_hash_set<uint128_t> identities;
    for (auto *member : containers)
    {
      if (!member || !member->uuid || !identities.insert(member->uuid).second || !member->machine ||
          !thisBrain->machines.contains(member->machine) || member->state != ContainerState::healthy ||
          !member->runtimeReady || member->plannedWork || member->shardGroup >= nShardGroups ||
          memberOnMachineForGroup(member->machine, member->shardGroup) != member ||
          ++counts[member->shardGroup] > statefulShardGroupReplicaCount) return false;
      members[member->machine].push_back(member);
    }

    Vector<Machine *> machines;
    for (Machine *machine : thisBrain->machines)
    {
      if (!machine || !machine->uuid) return false;
      machines.push_back(machine);
    }
    std::sort(machines.begin(), machines.end(), [](auto a, auto b) { return a->uuid < b->uuid; });
    uint128_t previousUUID = 0;
    for (Machine *machine : machines)
    {
      if (machine->uuid == previousUUID) return false;
      previousUUID = machine->uuid;
      uint32_t retained = 0;
      if (auto it = members.find(machine); it != members.end())
      {
        auto& local = it->second;
        if (machine->memoryMB_available < 0 || machine->storageMB_available < 0) return false;
        uint32_t upper = local.size();
        while (retained < upper)
        {
          const uint32_t count = (retained + upper + 1) / 2;
          if (memberGrowthFits(machine, target, count)) retained = count;
          else upper = count - 1;
        }
        if (retained < local.size())
        {
          // Seed a full set of local survivors. The matcher can change
          // which groups stay, but cannot reduce their number.
          std::sort(local.begin(), local.end(), [](auto a, auto b) { return a->uuid > b->uuid; });
          if (retained)
          {
            hosts.push_back({machine, 0, 0});
            for (uint32_t i = 0; i < retained; ++i) hosts.back().retained.push_back(local[i]->shardGroup);
            std::sort(hosts.back().retained.begin(), hosts.back().retained.end());
          }
          for (auto *member : local)
          {
            constrained.push_back(member);
            groups.push_back(member->shardGroup);
          }
        }
      }
      if (memberRelocationDestinationEligible(machine))
      {
        const uint32_t slots = memberRelocationSlots(machine, target, retained);
        if (slots) hosts.push_back({machine, slots, 0});
      }
    }
    if (groups.empty()) return false;
    std::sort(groups.begin(), groups.end());
    return true;
  }

  bool selectMemberRelocations(const ApplicationConfig& target, ContainerView *&source, Machine *&destination,
                               Vector<ProdigyMemberRelocationReservation>& pending, bool *shortfall = nullptr)
  {
    if (shortfall) *shortfall = false;
    Vector<PlacementHost> hosts;
    Vector<uint32_t> groups;
    Vector<ContainerView *> constrained;
    if (!pending.empty() || !memberRelocationChoices(target, hosts, groups, constrained)) return false;
    Vector<StatefulPlacement> selected;
    if (matchStatefulPlacements(hosts, groups, selected, false) != TopologyFit::ready)
    {
      if (shortfall) *shortfall = true;
      return false;
    }

    Vector<Vector<Machine *>> spares(nShardGroups);
    bytell_hash_set<uint128_t> staying;
    for (auto [machine, group] : selected)
    {
      if (auto *local = memberOnMachineForGroup(machine, group)) staying.insert(local->uuid);
      else spares[group].push_back(machine);
    }
    for (auto& list : spares)
      std::sort(list.begin(), list.end(), [](auto a, auto b) { return a->uuid > b->uuid; });
    std::sort(constrained.begin(), constrained.end(), [](auto a, auto b) { return a->uuid < b->uuid; });
    ContainerView *first = nullptr;
    Machine *spare = nullptr;
    Vector<ProdigyMemberRelocationReservation> rest;
    for (auto *member : constrained)
    {
      if (staying.contains(member->uuid)) continue;
      auto& list = spares[member->shardGroup];
      if (list.empty()) return false;
      if (!first) { first = member; spare = list.back(); }
      else rest.push_back({member->uuid, list.back()->uuid});
      list.pop_back();
    }
    if (!first) return false;
    source = first;
    destination = spare;
    pending = std::move(rest);
    return true;
  }

  // Re-price a proven shortfall using whole-member capacity on each
  // additional machine. This is never authority to place on pending supply.
  bool statefulScaleCapacityFits(const ApplicationConfig& target, uint32_t machineCount, uint32_t membersPerMachine)
  {
    const auto& live = plan.config;
    if (!thisBrain || !plan.isStateful || !machineCount || !membersPerMachine ||
        state != DeploymentState::running || previous || next || hasCommittedPlacementPolicy() ||
        !plan.whiteholes.empty() || !plan.wormholes.empty() ||
        target.deploymentID() != live.deploymentID() || target.nLogicalCores != live.nLogicalCores ||
        target.sharedCPUMillis != live.sharedCPUMillis || target.filesystemMB != live.filesystemMB ||
        statefulWorkerTopologyUpgradePending || statefulDeferredScaleIntentPending() ||
        !verticalResizeUnobservedMembers.empty() || !unlaunchedPlannerReservationsQuiescent() ||
        !thisBrain->statefulServingRecoveryReady() || thisBrain->deploymentLaunchFenced(live.deploymentID()) ||
        thisBrain->memberRelocation(live.deploymentID()) ||
        !statefulShardGroupGrowthReady() || !completePlacementInventory()) return false;

    if (target.memoryMB == live.memoryMB && target.storageMB == live.storageMB)
    {
      if (statefulHorizontalGrowthRefused()) return false;
      ShardPlacements selected = {};
      bool shortfall = false;
      return !selectNextStatefulShardGroup(selected, shortfall) && shortfall &&
          std::count(selected.begin(), selected.end(), nullptr) <= machineCount;
    }

    Vector<PlacementHost> hosts;
    Vector<uint32_t> groups;
    Vector<ContainerView *> constrained;
    if (!memberRelocationChoices(target, hosts, groups, constrained)) return false;
    Vector<StatefulPlacement> unused;
    auto current = hosts;
    if (matchStatefulPlacements(current, groups, unused, false) != TopologyFit::shortfall) return false;
    return matchStatefulPlacements(hosts, groups, unused, false, machineCount, membersPerMachine) == TopologyFit::ready;
  }

  void requestStatefulShortfall(const ApplicationConfig& target)
  {
    // With one slot per existing group, three new machines suffice for
    // every possible residual. The funding owner rechecks each real width.
    for (uint32_t count = 1; count <= statefulShardGroupReplicaCount; ++count)
      if (statefulScaleCapacityFits(target, count, nShardGroups))
      {
        thisBrain->requestStatefulScaleCapacity(this, target, count);
        return;
      }
  }

  bool memberRelocationsFit(ContainerView *source, Machine *destination, const ApplicationConfig& target,
                            const Vector<ProdigyMemberRelocationReservation>& pending)
  {
    ContainerView *first = nullptr;
    Machine *spare = nullptr;
    Vector<ProdigyMemberRelocationReservation> rest;
    return selectMemberRelocations(target, first, spare, rest) &&
        first == source && spare == destination && rest == pending;
  }

  bool memberRelocationFits(ContainerView *source, Machine *destination, const ApplicationConfig& target,
                            bool reserved = false)
  {
    if (!source || !source->machine || source->machine == destination || !memberRelocationDestinationEligible(destination) ||
        !canPlaceReplicaForShardGroupOnRack(source->shardGroup, destination->rack) ||
        machineHostsLiveShardGroupMember(destination, source->shardGroup)) return false;
    MachineResourcesDelta available;
    if (reserved)
    {
      // Rebuilt capacity already includes the full destination and survivor
      // debits. Credit only the reserved member for this placement check.
      prodigyApplyPlannedMachineScalarDelta(available, target, -1);
    }
    else if (const auto it = countPerMachine.find(destination); it != countPerMachine.end())
    {
      if (target.nLogicalCores != plan.config.nLogicalCores || target.sharedCPUMillis != plan.config.sharedCPUMillis ||
          target.filesystemMB != plan.config.filesystemMB || target.memoryMB < plan.config.memoryMB ||
          target.storageMB < plan.config.storageMB) return false;
      return memberRelocationSlots(destination, target, it->second) != 0;
    }
    return nFitOnMachine(this, destination, 1, available, &target) == 1;
  }

  bool beginMemberRelocation(ContainerView *source, Machine *destination,
                             const ProdigyStatefulServingAuthority& move)
  {
    if (!source || source->uuid != move.relocationSourceUUID || !destination ||
        destination->uuid != move.relocationMachineUUID || !unlaunchedPlannerReservationsQuiescent() ||
        !move.replacementContainerUUID || !containers.contains(source) ||
        source->state != ContainerState::healthy || !source->runtimeReady || source->plannedWork) return false;
    if (!memberRelocationFits(source, destination, move.targetConfig, true)) return false;
    auto *container = constructOnMachine(destination, ApplicationLifetime::base, {}, {}, move.replacementContainerUUID);
    if (!container) return false;
    container->shardGroup = source->shardGroup;
    container->explicitStatefulTopology = source->effectiveStatefulTopology(plan);
    container->explicitStatefulTopology.conditionalSlot = 0;
    if (container->explicitStatefulTopology.conditionalSlotRevision)
      container->explicitStatefulMeshRoles = statefulMeshRolesForShardGroup(container->shardGroup);
    containersByShardGroup.insert(container->shardGroup, container);
    ++nDeployedBase;
    ++countPerMachine[destination];
    ++countPerRack[destination->rack];
    racksByShardGroup[container->shardGroup].insert(destination->rack);
    // Use the established constructive launch. Genesis cannot prove a seed.
    toSchedule.push_back(planStatefulConstruction(destination, container, DataStrategy::seeding));
    schedule(nullptr);
    return true;
  }

  bool beginStatefulReseedMember(ContainerView *stale, uint128_t reservedUUID, const ProdigyAllMastersSeedBootstrap& binding)
  {
    if (!stale || stale->uuid != binding.qualificationRunUUID || !containers.contains(stale) ||
        stale->shardGroup != binding.shardGroup || stale->plannedWork || !stale->machine ||
        !prodigyMachineReadyForScheduling(stale->machine) || !reservedUUID || state != DeploymentState::running ||
        currentlyExecutingWork || !toSchedule.empty() || plan.config.gpuMemoryGB ||
        machineHostsLiveShardGroupMember(stale->machine, stale->shardGroup, stale) ||
        nFitOnMachine(this, stale->machine, 1) == 0) return false;
    auto *machine = stale->machine;
    auto *container = constructOnMachine(machine, ApplicationLifetime::base, {}, {}, reservedUUID);
    if (!container) return false;
    container->shardGroup = binding.shardGroup;
    prodigyPopulateDefaultStatefulTopology(container->explicitStatefulTopology, binding.shardGroup, plan.config);
    prodigyPreserveConditionalSlot(container->explicitStatefulTopology, stale->explicitStatefulTopology, false);
    container->explicitStatefulTopology.servingMode = StatefulTopologyServingMode::allMastersSeedBootstrap;
    container->explicitStatefulTopology.allMastersSeedBootstrap = binding;
    containersByShardGroup.insert(binding.shardGroup, container);
    prodigyDebitMachineScalarResources(machine, plan.config, 1);
    ++nDeployedBase;
    ++countPerMachine[machine];
    ++countPerRack[machine->rack];
    racksByShardGroup[binding.shardGroup].insert(machine->rack);
    // Launch empty and held. Only the exact local pairing activated by the
    // authenticated donor-cut authority may fill the replacement.
    toSchedule.push_back(planStatefulConstruction(machine, container, DataStrategy::genesis));
    schedule(nullptr);
    return true;
  }

  // Brain has already authenticated the replacement's exact source-cut
  // receipt. Use the ordinary destruction owner so the stale process is not
  // merely hidden from the mesh: Neuron must acknowledge its physical exit.
  bool retireStatefulReseedPredecessor(ContainerView *stale, ContainerView *replacement)
  {
    if (!stale || !replacement || stale == replacement || thisBrain == nullptr ||
        !containers.contains(stale) || !containers.contains(replacement) ||
        stale->deploymentID != plan.config.deploymentID() ||
        replacement->deploymentID != plan.config.deploymentID() ||
        stale->shardGroup != replacement->shardGroup || !stale->machine ||
        stale->plannedWork != nullptr || stale->state == ContainerState::aboutToDestroy ||
        stale->state == ContainerState::destroying || stale->state == ContainerState::destroyed ||
        replacement->state != ContainerState::healthy || !replacement->runtimeReady ||
        !thisBrain->statefulReseedPredecessorExcluded(stale))
      return false;
    const uint128_t staleUUID = stale->uuid;
    Machine *machine = stale->machine;
    stale->destructionWaiterDeploymentID = plan.config.deploymentID();
    // The verified reseeded member permanently replaces the quarantined one.
    stale->statefulRetirementReplacementUUID = replacement->uuid;
    // The ordinary destruction path decrements the healthy cohort from this
    // transitional state before it waits for Neuron's kill acknowledgement.
    if (stale->state == ContainerState::healthy) stale->state = ContainerState::aboutToDestroy;
    releaseContainerPlacementCounts(stale);
    destructContainer(stale, false);
    queueSend(machine, NeuronTopic::killContainer, staleUUID);
    waitingOnContainers.insert_or_assign(stale, ContainerState::destroyed);
    return true;
  }

  void rollForward(void)
  {
    if (next && next->plan.canaryCount == 0)
    {
      beginDecommissioningForRollForward();
    }

    next->deploy();
  }

  // This is only entered after the Brain has durably accepted a narrowly
  // version-scoped cancellation.  Unlike a normal roll-forward, the unhealthy
  // non-serving target is fully gone before its waiting successor starts.
  bool operatorCancellationTransitionIsSafe(void) const
  {
    if (state != DeploymentState::deploying || waitingOnCompactions ||
        canaryStack != nullptr || currentlyExecutingWork != nullptr ||
        toSchedule.empty() == false || schedulingStack.waiters.empty() == false)
    {
      return false;
    }
    if ((schedulingStack.execution != nullptr &&
         (waitingOnContainers.empty() || nSuspended != 1)) ||
        (schedulingStack.execution == nullptr &&
         (waitingOnContainers.empty() == false || nSuspended != 0)))
    {
      return false;
    }
    for (const auto& [container, waitState] : waitingOnContainers)
    {
      if (container == nullptr || containers.contains(container) == false ||
          waitState != ContainerState::healthy ||
          container->deploymentID != plan.config.deploymentID() ||
          container->state == ContainerState::healthy ||
          container->state == ContainerState::aboutToDestroy ||
          container->state == ContainerState::destroying ||
          container->state == ContainerState::destroyed)
      {
        return false;
      }
    }
    return true;
  }

  // An elected master can retain a fully materialized, non-serving stateless
  // predecessor as NONE.  It has no scheduler owner to unwind, but its exact
  // recovered container identities still have to be retired through the
  // normal cancellation path after the operator record is durable.
  bool operatorCancellationMaterializedNoneTransitionIsSafe(void) const
  {
    if (state != DeploymentState::none || plan.isStateful ||
        plan.config.type == ApplicationType::task || next == nullptr ||
        containers.empty() || waitingOnContainers.empty() == false ||
        waitingOnCompactions || canaryStack != nullptr ||
        currentlyExecutingWork != nullptr || toSchedule.empty() == false ||
        schedulingStack.execution != nullptr || retiredSchedulingExecution != nullptr ||
        schedulingStack.waiters.empty() == false || nSuspended != 0 ||
        consumingSchedulingExecution)
    {
      return false;
    }
    for (ContainerView *container : containers)
    {
      if (container == nullptr || container->deploymentID != plan.config.deploymentID() ||
          container->machine == nullptr || container->plannedWork != nullptr ||
          container->state == ContainerState::healthy ||
          container->state == ContainerState::aboutToDestroy ||
          container->state == ContainerState::destroying ||
          container->state == ContainerState::destroyed)
      {
        return false;
      }
    }
    return true;
  }

  bool recoverAcceptedOperatorCancellationTransition(void)
  {
    if (operatorCancellationMaterializedNoneTransitionIsSafe() == false)
      return false;
    state = DeploymentState::deploying;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    operatorCancellationOwnsTransition = true;
    return true;
  }

  bool operatorCancellationDestructionIsInFlight(void) const
  {
    if (state != DeploymentState::failed || containers.empty() == false ||
        waitingOnContainers.empty() || waitingOnCompactions ||
        canaryStack != nullptr || currentlyExecutingWork != nullptr ||
        toSchedule.empty() == false || schedulingStack.waiters.empty() == false)
    {
      return false;
    }
    if ((schedulingStack.execution != nullptr && nSuspended != 1) ||
        (schedulingStack.execution == nullptr && nSuspended != 0))
    {
      return false;
    }
    for (const auto& [container, waitState] : waitingOnContainers)
    {
      if (container == nullptr || waitState != ContainerState::destroyed ||
          container->deploymentID != plan.config.deploymentID() ||
          container->machine == nullptr ||
          (container->state != ContainerState::aboutToDestroy &&
           container->state != ContainerState::destroying))
      {
        return false;
      }
    }
    return true;
  }

  // Container acknowledgement is not a lifetime boundary for the deployment:
  // its scheduler can still be unwinding or have a deferred continuation.
  // Brain must retain the deployment until every such owner has retired.
  bool operatorCancellationFinalizationIsQuiescent(void) const
  {
    return containers.empty() && waitingOnContainers.empty() &&
           waitingOnCompactions == false && canaryStack == nullptr &&
           currentlyExecutingWork == nullptr && toSchedule.empty() &&
           schedulingStack.execution == nullptr && retiredSchedulingExecution == nullptr &&
           schedulingStack.waiters.empty() && nSuspended == 0 &&
           consumingSchedulingExecution == false;
  }

  bool lifecycleIsUnmaterialized(void) const
  {
    return containers.empty() && waitingOnContainers.empty() &&
           toSchedule.empty() && currentlyExecutingWork == nullptr &&
           schedulingStack.execution == nullptr &&
           retiredSchedulingExecution == nullptr &&
           schedulingStack.waiters.empty() && canaryStack == nullptr &&
           waitingOnCompactions == false && nSuspended == 0 &&
           consumingSchedulingExecution == false;
  }

  void reissueOperatorCancellationDestruction(void)
  {
    if (operatorCancellationDestructionIsInFlight() == false)
    {
      return;
    }
    for (const auto& [container, waitState] : waitingOnContainers)
    {
      (void)waitState;
      queueSend(container->machine, NeuronTopic::killContainer, container->uuid);
      thisBrain->operatorCancellationDestructionReissued(this, container);
    }
  }

  void cancelUnhealthyStatelessForSuccessor(void)
  {
    if (plan.isStateful || plan.config.type == ApplicationType::task || next == nullptr ||
        operatorCancellationTransitionIsSafe() == false)
    {
      return;
    }

    operatorCancellationOwnsTransition = true;
    state = DeploymentState::failed;
    stateChangedAtMs = Time::now<TimeResolution::ms>();
    Ring::queueCancelTimeout(&autoscaleTimer);
    Ring::queueCancelTimeout(&canaryTimer);

    // The acceptance predicate proves that this is the sole suspension: a
    // normally deploying container waiting for its first health acknowledgement.
    // Cancellation supersedes that wait so its scheduling coroutine can retire
    // before destruction work is queued.
    waitingOnContainers.clear();
    if (schedulingStack.execution)
    {
      consumeSchedulingExecution();
    }

    if (containers.empty() == false)
    {
      Vector<ContainerView *> currentContainers;
      currentContainers.reserve(containers.size());
      for (ContainerView *container : containers)
      {
        currentContainers.push_back(container);
      }
      for (ContainerView *container : currentContainers)
      {
        if (container == nullptr || containers.contains(container) == false ||
            container->state == ContainerState::destroyed ||
            container->state == ContainerState::destroying ||
            container->state == ContainerState::aboutToDestroy)
        {
          continue;
        }
        scheduleStatelessDestruction(container);
      }

      if (toSchedule.empty() == false)
      {
        schedule(nullptr);
      }
    }

    if (containers.empty() && waitingOnContainers.empty())
    {
      thisBrain->operatorCancellationContainersTerminated(this);
    }
  }

  // Approval and inventory notifications only wake a previous shortage.
  // Re-plan against the current target instead of retaining ticket pointers.
  bool waitingForManagedSupply = false;
  void retryManagedPlacement()
  {
    if (!waitingForManagedSupply || !thisBrain || next || operatorCancellationOwnsTransition ||
        state != DeploymentState::deploying || !unlaunchedPlannerReservationsQuiescent() ||
        thisBrain->deploymentLaunchFenced(plan.config.deploymentID())) co_return;
    waitingForManagedSupply = false;
    if (!nUnplaced())
    {
      for (auto lifetime : {ApplicationLifetime::base, ApplicationLifetime::canary, ApplicationLifetime::surge})
        clearMachineCapacityDemand(lifetime, 0);
      co_return;
    }
    const auto epoch = thisBrain->containerLaunchAuthorityEpoch();
    CoroutineStack *coro = new CoroutineStack();
    if (uint32_t index = coro->nextSuspendIndex(); coro->didSuspend([&] { architect(coro, false, false, true); }))
    {
      ++nSuspended;
      co_await coro->suspendAtIndex(index);
      --nSuspended;
    }
    delete coro;
    if (!thisBrain || thisBrain->containerLaunchAuthorityEpoch() != epoch || !epoch ||
        state != DeploymentState::deploying || operatorCancellationOwnsTransition || next) co_return;
    if (nDeployedBase >= nTargetBase) clearMachineCapacityDemand(ApplicationLifetime::base, 0);
    if (nDeployedCanary >= nTargetCanary) clearMachineCapacityDemand(ApplicationLifetime::canary, 0);
    if (nDeployedSurge >= nTargetSurge) clearMachineCapacityDemand(ApplicationLifetime::surge, 0);
    if (!toSchedule.empty()) schedule(nullptr);
  }

  void deploy(void)
  {
    if (thisBrain->deploymentLaunchFenced(plan.config.deploymentID())) co_return;
    // A version change updates members in place or retires them
    // constructively; neither touches a held member. The rollout waits and
    // resumes when the member is no longer held.
    if (plan.isStateful && previous != nullptr && heldMemberBlocks(std::string_view("the stateful version change")))
    {
      deployWaitingOnHeldMember = true;
      co_return;
    }
    if (plan.isStateful)
    {
      prodigyLogDeployHeapSnapshot(
          "deploy-begin",
          plan.config.deploymentID(),
          plan.config.applicationID,
          toSchedule.size(),
          waitingOnContainers.size(),
          containers.size(),
          nShardGroups,
          nTargetBase,
          nDeployed(),
          nHealthy(),
          uint64_t(state),
          uint64_t(previous != nullptr));
    }

    CoroutineStack *coro = new CoroutineStack();

    calculateTargets();

    // Always run canaries first if configured, regardless of previous deployment state,
    // and for both stateless and stateful applications.
    if (plan.canaryCount > 0)
    {
      thisBrain->pushSpinApplicationProgressToMothership(this, "deploying canaries"_ctv);

      co_await coro->suspendUsRunThis([&](void) -> void {
        nSuspended += 1;
        deployCanaries(coro, plan.canaryCount);
        nSuspended -= 1;
      });

      if (state == DeploymentState::failed)
      {
        delete coro;
        co_return;
      }
    }

    state = DeploymentState::deploying;
    stateChangedAtMs = Time::now<TimeResolution::ms>();

    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          architect(coro, false);
        }))
    {
      nSuspended += 1;
      co_await coro->suspendAtIndex(suspendIndex);
      nSuspended -= 1;
    }

    delete coro;

    scheduleRemainingPreviousStatelessDestruction("deploy");

    if (plan.isStateful)
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG( "deploy post-architect deploymentID=%llu nDeployed=%u nTarget=%u toSchedule=%llu waitingOnContainers=%llu\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(nDeployed()),
                   unsigned(nTarget()),
                   (unsigned long long)toSchedule.size(),
                   (unsigned long long)waitingOnContainers.size());
#endif
      prodigyLogDeployHeapSnapshot(
          "deploy-post-architect",
          plan.config.deploymentID(),
          plan.config.applicationID,
          toSchedule.size(),
          waitingOnContainers.size(),
          containers.size(),
          nShardGroups,
          nTargetBase,
          nDeployed(),
          nHealthy(),
          uint64_t(state),
          uint64_t(schedulingStack.execution != nullptr));
    }

    thisBrain->pushSpinApplicationProgressToMothership(this, "architected instances onto machines. now beginning to schedule."_ctv);

    schedule(nullptr);

    if (plan.isStateful)
    {
#if PRODIGY_DEBUG
      PRODIGY_DEBUG_LOG( "deploy post-schedule deploymentID=%llu state=%u toSchedule=%llu waitingOnContainers=%llu execution=%p\n",
                   (unsigned long long)plan.config.deploymentID(),
                   unsigned(state),
                   (unsigned long long)toSchedule.size(),
                   (unsigned long long)waitingOnContainers.size(),
                   (void *)schedulingStack.execution);
#endif
      prodigyLogDeployHeapSnapshot(
          "deploy-post-schedule",
          plan.config.deploymentID(),
          plan.config.applicationID,
          toSchedule.size(),
          waitingOnContainers.size(),
          containers.size(),
          nShardGroups,
          nTargetBase,
          nDeployed(),
          nHealthy(),
          uint64_t(state),
          uint64_t(schedulingStack.execution != nullptr));
    }
  }

  uint32_t measure(void) // we could theoretically schedule this many instances
  {
    struct ContainerMeasureSnapshot {
      ContainerView *container = nullptr;
      ContainerState state = ContainerState::none;
      DeploymentWork *plannedWork = nullptr;
    };

    Vector<ContainerView *> originalContainers = {};
    bytell_hash_set<ContainerView *> originalContainerSet = {};
    Vector<ContainerMeasureSnapshot> originalContainerSnapshots = {};
    Vector<ContainerMeasureSnapshot> previousContainerSnapshots = {};
    Vector<DeploymentWork *> originalScheduledWork = toSchedule;
    auto originalWaitingOnContainers = waitingOnContainers;
    auto originalCountPerMachine = countPerMachine;
    auto originalCountPerRack = countPerRack;
    auto originalRacksByShardGroup = racksByShardGroup;
    bool originalDeployingNewShardGroup = deployingNewShardGroup;
    bool originalWaitingOnCompactions = waitingOnCompactions;

    for (ContainerView *container : containers)
    {
      originalContainers.push_back(container);
      originalContainerSet.insert(container);
      originalContainerSnapshots.push_back(ContainerMeasureSnapshot {
          .container = container,
          .state = container->state,
          .plannedWork = container->plannedWork});
    }

    if (previous)
    {
      for (ContainerView *container : previous->containers)
      {
        previousContainerSnapshots.push_back(ContainerMeasureSnapshot {
            .container = container,
            .state = container->state,
            .plannedWork = container->plannedWork});
      }
    }

    // Seed stateful/stateless targets before overprovisioned measuring.
    calculateTargets();

    nTargetBase = UINT32_MAX;

    architect(nullptr, true);

    uint32_t nFit = nDeployed();

    bytell_hash_set<DeploymentWork *> originalScheduledWorkSet = {};
    for (DeploymentWork *work : originalScheduledWork)
    {
      if (work != nullptr)
      {
        originalScheduledWorkSet.insert(work);
      }
    }

    bytell_hash_set<DeploymentWork *> measureWorks = {};
    for (DeploymentWork *work : toSchedule)
    {
      if (work != nullptr && originalScheduledWorkSet.contains(work) == false && measureWorks.contains(work) == false)
      {
        measureWorks.insert(work);
        relinquishDeploymentWork(work);
      }
    }

    Vector<ContainerView *> createdContainers = {};
    for (ContainerView *container : containers)
    {
      if (container != nullptr && originalContainerSet.contains(container) == false)
      {
        createdContainers.push_back(container);
      }
    }

    for (ContainerView *container : createdContainers)
    {
      if (container->machine != nullptr)
      {
        container->machine->removeContainerIndexEntry(container->deploymentID, container);
      }

      thisBrain->containers.erase(container->uuid);
      delete container;
    }

    for (const ContainerMeasureSnapshot& snapshot : originalContainerSnapshots)
    {
      if (snapshot.container)
      {
        snapshot.container->state = snapshot.state;
        snapshot.container->plannedWork = snapshot.plannedWork;
      }
    }

    for (const ContainerMeasureSnapshot& snapshot : previousContainerSnapshots)
    {
      if (snapshot.container)
      {
        snapshot.container->state = snapshot.state;
        snapshot.container->plannedWork = snapshot.plannedWork;
      }
    }

    containers.clear();
    for (ContainerView *container : originalContainers)
    {
      containers.insert(container);
    }

    containersByShardGroup.clear();
    for (ContainerView *container : originalContainers)
    {
      if (container && container->isStateful)
      {
        containersByShardGroup.insert(container->shardGroup, container);
      }
    }

    waitingOnContainers = originalWaitingOnContainers;
    countPerMachine = originalCountPerMachine;
    countPerRack = originalCountPerRack;
    racksByShardGroup = originalRacksByShardGroup;
    toSchedule = originalScheduledWork;
    deployingNewShardGroup = originalDeployingNewShardGroup;
    waitingOnCompactions = originalWaitingOnCompactions;

    nTargetBase = 0;
    nTargetSurge = 0;
    nTargetCanary = 0;

    nDeployedBase = 0;
    nDeployedCanary = 0;
    nDeployedSurge = 0;
    nHealthyBase = 0;
    nHealthyCanary = 0;
    nHealthySurge = 0;

    calculateTargets();

    return nFit;
  }

  // On the master, a deployment that holds members but has never rebuilt its
  // owner counters is one a promotion materialized and recovery has not yet
  // resumed. Once recoverAfterReboot rebuilds them, the lifecycle owns its
  // members again, even if it stays in state none because a member is lost.
  bool lifecycleAwaitingPromotionResume(void) const
  {
    return state == DeploymentState::none && recoveredCountersRebuilt == false &&
           containers.empty() == false && plan.config.type != ApplicationType::task;
  }

  // A promoted master materializes each durable plan with state none and zero
  // counters; recoverAfterReboot rebuilds them only once the inventory
  // recovery barrier opens. Until then the owner still holds its declared
  // plan and the replicated runtime of every member, so report those rather
  // than an empty deployment: the target from the plan and its recovered
  // topology, every replicated member as deployed, and as healthy only a
  // member whose machine has attested its inventory to this master. State
  // stays none because the lifecycle has not resumed. Report-only: nothing
  // here changes the owner or feeds a scheduling decision.
  void reportRecoveryPendingInventory(DeploymentStatusReport& report) const
  {
    // Owner counters are only rebuilt when the barrier opens; until then a
    // retiring machine's evacuation can leave them partial. Report the
    // replicated members and the declared target instead.
    if (thisBrain == nullptr || state != DeploymentState::none || plan.config.type == ApplicationType::task ||
        (thisBrain->deploymentLifecycleRecoveryPending() == false && lifecycleAwaitingPromotionResume() == false))
    {
      return;
    }

    uint32_t targetBase = 0;
    uint32_t shardGroups = 0;
    if (plan.isStateful)
    {
      shardGroups = std::max(nShardGroups, recoveredStatefulShardGroupCount());
      const uint32_t authoritativeGroups = thisBrain->desiredStatefulShardGroupCount(plan.config.deploymentID());
      if (authoritativeGroups != UINT32_MAX)
      {
        shardGroups = std::max(shardGroups, authoritativeGroups);
      }
      shardGroups = std::max(shardGroups, stableAllMastersRuntimePlanShardGroupFloor());
      if (shardGroups == 0 && previous == nullptr)
      {
        shardGroups = 1;
      }
      for (uint32_t shardGroup = 0; shardGroup < shardGroups; ++shardGroup)
      {
        targetBase += desiredReplicaCountForShardGroup(shardGroup);
      }
    }
    else
    {
      targetBase = std::max(nTargetBase, plan.stateless.nBase);
    }

    uint32_t deployed[3] = {0, 0, 0};
    uint32_t healthy[3] = {0, 0, 0};
    for (const ContainerView *container : containers)
    {
      if (container == nullptr || container->state == ContainerState::none ||
          container->state == ContainerState::destroyed)
      {
        continue;
      }
      const uint32_t lifetime = container->lifetime == ApplicationLifetime::canary ? 0u
          : (container->lifetime == ApplicationLifetime::surge ? 2u : 1u);
      deployed[lifetime] += 1;
      const Machine *machine = container->machine;
      if (container->state == ContainerState::healthy && machine != nullptr && machine->runtimeReady &&
          machine->state != MachineState::hardwareFailure && machine->state != MachineState::decommissioning)
      {
        healthy[lifetime] += 1;
      }
    }

    report.nShardGroups = std::max(report.nShardGroups, shardGroups);
    report.nTargetBase = std::max(report.nTargetBase, targetBase);
    report.nTarget = report.nTargetBase + report.nTargetSurge;
    report.nDeployedCanary = deployed[0];
    report.nDeployedBase = deployed[1];
    report.nDeployedSurge = deployed[2];
    report.nDeployed = deployed[0] + deployed[1] + deployed[2];
    report.nHealthyCanary = healthy[0];
    report.nHealthyBase = healthy[1];
    report.nHealthySurge = healthy[2];
    report.nHealthy = healthy[0] + healthy[1] + healthy[2];
  }

  // Independent pre-journal requests share the deployment/lifetime alert.
  // These observations grant no provisioning authority.
  struct MachineCapacityDemand {
    enum class Purpose : uint8_t { launch, shard, resize };
    Purpose purpose = Purpose::launch;
    uint64_t authorityEpoch = 0;
    uint64_t deploymentID = 0;
    ApplicationLifetime lifetime = ApplicationLifetime::base;
    uint64_t operationID = 0;
    String schema;
    uint32_t machinesNeeded = 0;
    uint32_t machinesAvailable = 0;
    uint32_t cores = 0;
    uint32_t sharedCPUMillis = 0;
    uint32_t memoryMB = 0;
    uint32_t filesystemMB = 0;
    uint32_t storageMB = 0;
    uint32_t minGPUs = 0;
    uint32_t gpuMemoryGB = 0;

    bool operator==(const MachineCapacityDemand&) const = default;
    uint32_t shortfall() const { return machinesNeeded - machinesAvailable; }

    String message(bool includeResources = true) const
    {
      String text = {};
      String phase = {};
      phase.assign(lifetime == ApplicationLifetime::base ? "base" :
                   lifetime == ApplicationLifetime::surge ? "surge" : "canary");
      // Preserve the exact schema for identity. Only a bounded label can
      // appear in an operator-facing, single-line progress or status message.
      String label = {};
      if (schema.size() && schema.size() <= 128 &&
          std::all_of(schema.data(), schema.data() + schema.size(), [](uint8_t c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '-' || c == '_' || c == '.';
          })) label.assign(schema);
      else label.assign("(unspecified)"_ctv);
      text.snprintf<"Machine budget exhausted. Administrator approval required. additionalMachines={itoa} deploymentID={itoa} lifetime={} schema={} needed={itoa} available={itoa}"_ctv>(
          shortfall(), deploymentID, phase, label, machinesNeeded, machinesAvailable);
      if (operationID) text.snprintf_add<" operationID={itoa}"_ctv>(operationID);
      if (purpose == Purpose::shard) text.append(" purpose=shard"_ctv);
      if (purpose == Purpose::resize) text.append(" purpose=resize"_ctv);
      if (includeResources)
      {
        if (sharedCPUMillis) text.snprintf_add<" perMember sharedCPUMillis={itoa}"_ctv>(sharedCPUMillis);
        else text.snprintf_add<" perMember cores={itoa}"_ctv>(cores);
        text.snprintf_add<" memoryMB={itoa} filesystemMB={itoa} storageMB={itoa}"_ctv>(memoryMB, filesystemMB, storageMB);
        if (minGPUs || gpuMemoryGB)
          text.snprintf_add<" minGPUs={itoa} gpuMemoryGB={itoa}"_ctv>(minGPUs, gpuMemoryGB);
      }
      return text;
    }

    String reportMessage(const ApplicationConfig& member, bool includeResources = true) const
    {
      // A resize can invalidate a shard quote before the next storage sample.
      // Keep the hold visible without recommending machines for the old grant.
      if (purpose != Purpose::shard ||
          (cores == applicationRequiredIsolatedCores(member) &&
           sharedCPUMillis == (applicationUsesSharedCPUs(member) ? applicationRequestedCPUMillis(member) : 0) &&
           memoryMB == member.memoryMB && filesystemMB == member.filesystemMB && storageMB == member.storageMB &&
           minGPUs == member.minGPUs && gpuMemoryGB == member.gpuMemoryGB))
        return message(includeResources);

      String text = {};
      text.snprintf<"Machine budget refresh pending. deploymentID={itoa} purpose=shard"_ctv>(deploymentID);
      return text;
    }
  };

private:
  // One launch per lifetime. Only base members can request shard growth or resize.
  static constexpr size_t launchDemandCount = 3;
  std::array<MachineCapacityDemand, launchDemandCount + 2> machineCapacityDemands = {};
  // An outstanding operation belongs to this object only. Copying a plan or
  // reconstructing its deployment never transfers permission to spend.
  struct AdmissionReceipt {
    uint64_t operationID = 0;
    AdmissionReceipt() = default;
    AdmissionReceipt(const AdmissionReceipt&) {}
    AdmissionReceipt& operator=(const AdmissionReceipt&) { operationID = 0; return *this; }
  };
  std::array<AdmissionReceipt, launchDemandCount + 2> supplyAdmissions = {};

  size_t machineDemandIndex(ApplicationLifetime lifetime, MachineCapacityDemand::Purpose purpose) const
  {
    using Purpose = MachineCapacityDemand::Purpose;
    if (purpose == Purpose::launch && size_t(lifetime) < launchDemandCount) return size_t(lifetime);
    if (lifetime == ApplicationLifetime::base)
    {
      if (purpose == Purpose::shard) return launchDemandCount;
      if (purpose == Purpose::resize) return launchDemandCount + 1;
    }
    return machineCapacityDemands.size();
  }

  uint64_t machineDemandEpoch() const
  {
    if (!thisBrain || operatorCancellationOwnsTransition || state == DeploymentState::failed ||
        state == DeploymentState::decommissioning || state == DeploymentState::none) return 0;
    auto current = thisBrain->deployments.find(plan.config.deploymentID());
    if (current == thisBrain->deployments.end() || current->second != this) return 0;
    return thisBrain->containerLaunchAuthorityEpoch();
  }

public:
  void rememberSupplyAdmission(ApplicationLifetime lifetime, MachineCapacityDemand::Purpose purpose, uint64_t id)
  {
    const auto index = machineDemandIndex(lifetime, purpose);
    if (index < supplyAdmissions.size()) supplyAdmissions[index].operationID = id;
  }

  bool ownsSupplyAdmission(ApplicationLifetime lifetime, MachineCapacityDemand::Purpose purpose,
                           uint64_t id, uint64_t epoch) const
  {
    const auto index = machineDemandIndex(lifetime, purpose);
    return index < supplyAdmissions.size() && id && supplyAdmissions[index].operationID == id &&
           epoch && machineDemandEpoch() == epoch;
  }

  const MachineCapacityDemand *machineCapacityDemand(ApplicationLifetime lifetime, MachineCapacityDemand::Purpose purpose) const
  {
    const size_t index = machineDemandIndex(lifetime, purpose);
    if (index == machineCapacityDemands.size()) return nullptr;
    const auto& demand = machineCapacityDemands[index];
    return demand.authorityEpoch && demand.authorityEpoch == machineDemandEpoch() &&
           demand.deploymentID == plan.config.deploymentID() ? &demand : nullptr;
  }

  const MachineCapacityDemand *machineCapacityDemand(ApplicationLifetime lifetime) const
  {
    using Purpose = MachineCapacityDemand::Purpose;
    for (auto purpose : {Purpose::launch, Purpose::shard, Purpose::resize})
      if (const auto *demand = machineCapacityDemand(lifetime, purpose)) return demand;
    return nullptr;
  }

  // The placement owner supplies whole machine counts only after proving a
  // fit and exhausting that schema's budget. Neither count is a replica count.
  bool setMachineCapacityDemand(ApplicationLifetime lifetime, uint64_t operationID, const String& schema,
                                uint32_t needed, uint32_t available, const ApplicationConfig& request,
                                MachineCapacityDemand::Purpose purpose = MachineCapacityDemand::Purpose::launch)
  {
    const size_t index = machineDemandIndex(lifetime, purpose);
    if (index == machineCapacityDemands.size() || needed <= available ||
        request.deploymentID() != plan.config.deploymentID()) return false;
    const uint64_t epoch = machineDemandEpoch();
    if (!epoch) return false;

    MachineCapacityDemand nextDemand = {};
    nextDemand.purpose = purpose;
    nextDemand.authorityEpoch = epoch;
    nextDemand.deploymentID = request.deploymentID();
    nextDemand.lifetime = lifetime;
    nextDemand.operationID = operationID;
    nextDemand.machinesNeeded = needed;
    nextDemand.machinesAvailable = available;
    nextDemand.cores = applicationRequiredIsolatedCores(request);
    nextDemand.sharedCPUMillis = applicationUsesSharedCPUs(request) ? applicationRequestedCPUMillis(request) : 0;
    nextDemand.memoryMB = request.memoryMB;
    nextDemand.filesystemMB = request.filesystemMB;
    nextDemand.storageMB = request.storageMB;
    nextDemand.minGPUs = request.minGPUs;
    nextDemand.gpuMemoryGB = request.gpuMemoryGB;
    nextDemand.schema.assign(schema);

    auto& current = machineCapacityDemands[index];
    if (current == nextDemand) return false;
    current = std::move(nextDemand);
    thisBrain->pushSpinApplicationProgressToMothership(this, current.message());
    return true;
  }

  bool clearMachineCapacityDemand(ApplicationLifetime lifetime, uint64_t operationID,
                                  MachineCapacityDemand::Purpose purpose = MachineCapacityDemand::Purpose::launch)
  {
    const auto *current = machineCapacityDemand(lifetime, purpose);
    if (!current || current->operationID != operationID) return false;
    machineCapacityDemands[machineDemandIndex(lifetime, purpose)] = MachineCapacityDemand{};
    return true;
  }

  // Per recovering member: phase, value of total (with a percent when the
  // total is known), the time since its last advance and its current
  // deadline. Per held member: the reason, since when, and that an operator
  // must act. Carried in the report's hold text, within its 4096 bytes.
  void reportMemberRecovery(DeploymentStatusReport& report)
  {
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    for (const ContainerView *member : containers)
    {
      if (member == nullptr) continue;
      String line = {};
      String uuid = {};
      uuid.assignItoh(member->uuid);
      if (member->recoveryHeld)
        line.snprintf<"member {} held since {itoa} ms ago: {}; operator action required"_ctv>(
            uuid, uint64_t(std::max<int64_t>(nowMs - member->recoveryHeldSinceMs, 0)), member->recoveryHeldReason);
      else if (member->recoveryProgressReported && member->state != ContainerState::healthy)
      {
        const ProdigyRecoveryProgress& progress = member->recoveryProgress;
        const int64_t sinceMs = std::max<int64_t>(nowMs - member->recoveryLastAdvanceMs, 0);
        const int64_t deadlineMs = member->recoveryLastAdvanceMs + prodigyRecoveryStallMs(plan.config) - nowMs;
        if (progress.total)
          line.snprintf<"member {} recovering: {} {itoa} of {itoa} ({itoa}%), last advance {itoa} ms ago, deadline in {itoa} ms"_ctv>(
              uuid, String(prodigyRecoveryPhaseName(progress.phase)), progress.value, progress.total,
              std::min<uint64_t>(progress.value, progress.total) * 100 / progress.total, uint64_t(sinceMs),
              uint64_t(std::max<int64_t>(deadlineMs, 0)));
        else
          line.snprintf<"member {} recovering: {} {itoa}, last advance {itoa} ms ago, deadline in {itoa} ms"_ctv>(
              uuid, String(prodigyRecoveryPhaseName(progress.phase)), progress.value, uint64_t(sinceMs),
              uint64_t(std::max<int64_t>(deadlineMs, 0)));
      }
      else continue;
      if (report.rolloutHold.size() + 2 + line.size() > 4096) return;
      if (report.rolloutHold.size()) report.rolloutHold.append("; "_ctv);
      report.rolloutHold.append(line);
    }
  }

  DeploymentStatusReport generateReport(void)
  {
    DeploymentStatusReport report {};

    report.versionID = plan.config.versionID;
    report.deploymentID = plan.config.deploymentID();

    report.state = state;
    report.stateSinceMs = stateChangedAtMs;

    report.isStateful = plan.isStateful;
    report.nShardGroups = nShardGroups;

    report.nTarget = nTarget();
    report.nTargetBase = nTargetBase;
    report.nTargetSurge = nTargetSurge;

    // Each member is counted once, by the deployment it belongs to.
    const uint32_t inPlaceHeld = inPlaceReservationsHeld();
    report.nDeployed = nDeployed() - inPlaceHeld;
    report.nDeployedBase = nDeployedBase - inPlaceHeld;
    report.nDeployedSurge = nDeployedSurge;
    report.nDeployedCanary = nDeployedCanary;

    report.nHealthy = nHealthy();
    report.nHealthyCanary = nHealthyCanary;
    report.nHealthyBase = nHealthyBase;
    report.nHealthySurge = nHealthySurge;
    report.nCrashes = nCrashes;
    report.rolloutHold = inPlaceRolloutHold;
    if (separationBlockedShardGroup != UINT32_MAX)
    {
      if (report.rolloutHold.size() > 0) report.rolloutHold.append("; "_ctv);
      report.rolloutHold.append(separationRolloutHold);
      report.separationBlockedShardGroup = separationBlockedShardGroup;
      report.separationMachinesNeeded = separationMachinesNeeded;
    }
    // Preserve every previously visible approval count when the 4096-byte
    // report cannot fit all the per-member details alongside existing holds.
    const auto holdSize = report.rolloutHold.size();
    auto appendDemands = [&](bool includeResources) {
      for (const auto& demand : machineCapacityDemands)
      {
        if (!demand.authorityEpoch || machineCapacityDemand(demand.lifetime, demand.purpose) != &demand) continue;
        const String message = demand.reportMessage(plan.config, includeResources);
        if (report.rolloutHold.size() + 2 + message.size() > 4096)
        {
          if (includeResources) return false;
          continue;
        }
        if (report.rolloutHold.size()) report.rolloutHold.append("; "_ctv);
        report.rolloutHold.append(message);
      }
      return true;
    };
    if (!appendDemands(true))
    {
      report.rolloutHold.resize(holdSize);
      appendDemands(false);
    }
    reportRecoveryPendingInventory(report);
    reportMemberRecovery(report);
    reportStatefulWorkerTopologyUpgrade(report, Time::now<TimeResolution::ms>());
    reportSeedlessPendingGroups(report, Time::now<TimeResolution::ms>());

    if (failureReports.size() <= maxFailureReports)
    {
      report.failureReports = failureReports;
    }
    else
    {
      uint32_t start = static_cast<uint32_t>(failureReports.size() - maxFailureReports);
      for (uint32_t index = start; index < failureReports.size(); index++)
      {
        report.failureReports.push_back(failureReports[index]);
      }
    }
    report.lastScalerStates = lastScalerStates;

    // Per-container runtime resources. Fall back to deployment plan resources
    // when runtime uploads are not populated yet in this reporting window.
    for (ContainerView *cv : containers)
    {
      uint16_t runtimeCores = cv->runtime_nLogicalCores;
      uint32_t runtimeMemoryMB = cv->runtime_memoryMB;
      uint32_t runtimeStorageMB = cv->runtime_storageMB;

      if (runtimeCores == 0)
      {
        runtimeCores = uint16_t(applicationSharedCPUCoreHint(plan.config));
      }

      if (runtimeMemoryMB == 0)
      {
        runtimeMemoryMB = plan.config.totalMemoryMB();
      }

      if (runtimeStorageMB == 0)
      {
        runtimeStorageMB = plan.config.totalStorageMB();
      }

      report.containerRuntimes.emplace_back(cv->uuid, runtimeCores, runtimeMemoryMB, runtimeStorageMB);
      // Only a container's own answer sets storeAdoption.
      if (const ProdigyResizeAdoptionRecord *record = thisBrain ? thisBrain->resizeAdoptionRecordView(cv->uuid) : nullptr;
          record != nullptr && record->answered && record->outcome != uint8_t(ProdigyResizeOutcome::failed))
      {
        DeploymentStatusReport::StoreAdoption adoption = {};
        adoption.uuid = cv->uuid;
        adoption.deltaID = record->deltaID;
        adoption.outcome = record->outcome;
        adoption.failures = record->failures;
        adoption.cores = record->adoptedCores;
        adoption.memoryMB = record->adoptedMemoryMB;
        adoption.storageMB = record->adoptedStorageMB;
        adoption.deferredSinceMs = record->deferredSinceMs;
        if (record->deferredSinceMs > 0)
          adoption.deferredAgeSeconds = std::max<int64_t>(0, (Time::now<TimeResolution::ms>() - record->deferredSinceMs) / 1000);
        adoption.reasonCode = record->reasonCode;
        adoption.reason.assign(record->reason);
        report.storeAdoptions.push_back(std::move(adoption));
      }
    }

    return report;
  }

  void retireFailedDeploymentAfterRetention(void)
  {
    if (state != DeploymentState::failed)
    {
      return;
    }

    thisBrain->spinApplicationFin(this);
    if (next)
    {
      if (previous)
      {
        previous->next = next;
      }
      next->previous = previous;
      next->deploy();
    }
    else if (previous)
    {
      thisBrain->deploymentsByApp.insert_or_assign(plan.config.applicationID, previous);
      previous->next = nullptr;
      if (previous->state != DeploymentState::running)
      {
        previous->setDeploymentRunning();
      }
    }
    else if (auto appIt = thisBrain->deploymentsByApp.find(plan.config.applicationID);
             appIt != thisBrain->deploymentsByApp.end() && appIt->second == this)
    {
      thisBrain->deploymentsByApp.erase(appIt);
    }

    previous = nullptr;
    next = nullptr;
  }
};

inline void BrainBase::rebindMissingScheduledContainerMeshIdentitiesForReplay(
    Machine *machine,
    const bytell_hash_set<uint128_t>& reportedMachineContainerUUIDs)
{
  if (machine == nullptr || brainConfig.datacenterFragment == 0 ||
      machine->fragment == 0)
  {
    return;
  }

  for (const auto& [deploymentID, machineContainers] :
       machine->containersByDeploymentID)
  {
    (void)deploymentID;
    for (ContainerView *container : machineContainers)
    {
      if (container == nullptr || container->state != ContainerState::scheduled ||
          container->fragment == 0 ||
          reportedMachineContainerUUIDs.contains(container->uuid))
      {
        continue;
      }

      // A fresh authenticated inventory proves this scheduled UUID never
      // became a live process.  Its retained launch record can predate an
      // authoritative machine-fragment recovery, so derive the replay
      // address from the now-attested machine identity before resubmitting
      // that same UUID.  No live container identity is rewritten here.
      const uint128_t previousPairingAddress = container->pairingAddress();
      auto deploymentIt = deployments.find(container->deploymentID);
      if (deploymentIt == deployments.end() || deploymentIt->second == nullptr ||
          deploymentIt->second->rebindDeferredDurableContainerSpinMeshIdentity(
              machine, container->uuid, brainConfig.datacenterFragment,
              machine->fragment, container->fragment) == false)
      {
        // An unavailable deployment or a malformed deferred bootstrap must
        // leave the canonical view and peer policies untouched.
        continue;
      }

      // Publish only after the durable wire record accepted the same tuple.
      container->setMeshAddress(container_network_subnet6,
                                brainConfig.datacenterFragment,
                                machine->fragment,
                                container->fragment);
      container->addresses.erase(
          std::remove_if(container->addresses.begin(), container->addresses.end(),
                         [](const IPPrefix& address) {
                           return address.network.is6 && address.cidr == 128 &&
                                  std::memcmp(address.network.v6,
                                              container_network_subnet6.value,
                                              sizeof(container_network_subnet6.value)) == 0;
                         }),
          container->addresses.end());
      container->addresses.emplace_back(container->meshAddress, uint8_t(128));

      if (previousPairingAddress == container->pairingAddress() || mesh == nullptr)
      {
        continue;
      }

      // The scheduled owner may already have been announced to a ready
      // peer before its target Neuron disconnected. Endpoint address is
      // part of the pairing key, so withdraw the old address before adding
      // the re-attested address; an activate-only update would leave both
      // policies live. Peers that are not ready receive the current
      // endpoint through their ordinary readiness replay.
      for (const auto& [service, advertisers] : container->subscribedTo)
      {
        for (MeshNode *advertiserNode : advertisers)
        {
          ContainerView *advertiser = static_cast<ContainerView *>(advertiserNode);
          if (advertiser == nullptr || advertiser->readyForPairingNotifications() == false)
          {
            continue;
          }
          const uint128_t secret = mesh->pairingSecretFor(advertiser, container, service);
          if (secret == 0)
          {
            continue;
          }
          advertiser->advertisementPairingFor(container, secret, previousPairingAddress, service, false);
          advertiser->advertisementPairingFor(container, secret, container->pairingAddress(), service, true);
        }
      }

      for (const auto& [service, subscribers] : container->advertisingTo)
      {
        auto advertisementIt = container->advertisements.find(service);
        if (advertisementIt == container->advertisements.end())
        {
          continue;
        }
        for (MeshNode *subscriberNode : subscribers)
        {
          ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
          if (subscriber == nullptr ||
              subscriber->readyForSubscriptionPairingNotifications() == false)
          {
            continue;
          }
          const uint128_t secret = mesh->pairingSecretFor(container, subscriber, service);
          if (secret == 0)
          {
            continue;
          }
          subscriber->subscriptionPairing(secret, previousPairingAddress, service,
                                           advertisementIt->second.port,
                                           container->applicationID, false);
          subscriber->subscriptionPairing(secret, container->pairingAddress(), service,
                                           advertisementIt->second.port,
                                           container->applicationID, true);
        }
      }
    }
  }
}

inline uint32_t BrainBase::expireFailedDeployments(int64_t nowMs)
{
  Vector<uint64_t> expiredDeploymentIDs = {};
  for (auto& [deploymentID, failed] : failedDeployments)
  {
    if (failed.hasOperatorCancellation && failed.cancellationPhase != CancelDeploymentPhase::completed)
    {
      continue;
    }
    if (failed.hasOperatorCancellation == false &&
        failedDeploymentRetentionWaitsForCanonicalRuntime(deploymentID))
    {
      // The durable runtime row has not yet been attached to its rebuilt
      // deployment. Keep the plan/image and move the next bounded check out
      // of the election turn instead of repeatedly expiring this stale record.
      failed.failedAtMs = nowMs;
      continue;
    }
    const int64_t retentionMs = failed.hasOperatorCancellation
                                    ? prodigyOperatorCancellationTombstoneRetentionMs
                                    : int64_t(prodigyBrainFailedDeploymentCleanerIntervalMs);
    const int64_t retainedAtMs = failed.hasOperatorCancellation
                                     ? failed.cancellationCompletedAtMs
                                     : failed.failedAtMs;
    if (failed.hasOperatorCancellation && deployments.contains(deploymentID))
    {
      // A follower may retain a stale live view until it takes authority and
      // reconciles the completed cancellation. Never discard the tombstone or
      // its artifact while that live deployment object still exists.
      continue;
    }
    if (retainedAtMs <= 0 || nowMs - retainedAtMs >= retentionMs)
    {
      auto live = deployments.find(deploymentID);
      if (live != deployments.end() && live->second != nullptr &&
          live->second->state == DeploymentState::failed &&
          live->second->lifecycleIsUnmaterialized() == false)
      {
        // A partially failed deployment can still own live container runtime.
        // Retain its durable plan and image until a lifecycle owner resolves
        // that materialized head. Move the next bounded cleaner attempt out
        // one interval so a fail-closed record cannot spin at zero delay.
        failed.failedAtMs = nowMs;
        continue;
      }
      expiredDeploymentIDs.push_back(deploymentID);
    }
  }

  for (uint64_t deploymentID : expiredDeploymentIDs)
  {
    auto deploymentIt = deployments.find(deploymentID);
    if (deploymentIt != deployments.end() && deploymentIt->second != nullptr)
    {
      ApplicationDeployment *deployment = deploymentIt->second;
      if (failedDeployments[deploymentID].hasOperatorCancellation)
      {
        // The cancelled deployment is unlinked before completion. A same-ID
        // retry is not allowed to inherit or retire its durable tombstone.
        failedDeployments.erase(deploymentID);
        continue;
      }
      if (deployment->state != DeploymentState::failed)
      {
        // A same-ID retry now owns this plan and image. Its deploy path normally
        // removes the stale failure record; fail closed if cleanup races it.
        failedDeployments.erase(deploymentID);
        continue;
      }

      deployment->retireFailedDeploymentAfterRetention();
      delete deployment;
    }

    failedDeployments.erase(deploymentID);
    deploymentPlans.erase(deploymentID);
    releaseRoutableResourceLeasesForDeployment(deploymentID);
    ContainerStore::destroy(deploymentID);
    queueBrainReplication(BrainTopic::cullDeployment, deploymentID);
  }

  if (expiredDeploymentIDs.empty() == false)
  {
    persistLocalRuntimeStateAsync();
  }
  return uint32_t(expiredDeploymentIDs.size());
}

inline void BrainBase::resumeInPlaceRolloutsHeldForNeuronVersions(void)
{
  Vector<uint64_t> held = {};
  for (const auto& [deploymentID, deployment] : deployments)
  {
    if (deployment != nullptr && deployment->inPlaceRolloutHeldForNeuronVersions)
    {
      held.push_back(deploymentID);
    }
  }
  // Resuming one rollout can change the deployment map; look each up again.
  for (uint64_t deploymentID : held)
  {
    auto found = deployments.find(deploymentID);
    if (found != deployments.end() && found->second != nullptr)
    {
      found->second->resumeInPlaceRolloutHeldForNeuronVersions();
    }
  }
}

#include <prodigy/brain/single.holder.h>
