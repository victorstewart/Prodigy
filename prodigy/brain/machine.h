#include <algorithm>
#include <bitset>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <services/time.h>
#include <networking/message.h>
#include <networking/stream.h>
#include <networking/ring.h>
#include <networking/ssh.h>
#include <networking/reconnector.h>
#include <prodigy/transport.artifact.h>
#include <prodigy/machine.hardware.types.h>
#include <prodigy/neuron/container.storage.layout.h>
#include <prodigy/container.contract.h>
#include <prodigy/types.h>
#include <prodigy/version.h>
#include <SG14/inplace_function.h>

#pragma once

class Machine;
class Rack;
class BrainView;

enum class MachineState : uint8_t {

  deploying,
  unknown,
  healthy,
  missing,
  unresponsive,
  neuronRebooting,
  hardRebooting,
  updatingOS,
  hardwareFailure,
  unreachable,
  decommissioning
};

class NeuronView : public RingInterface, public ProdigyArtifactStream, public CoroutineStack, public Reconnector {
public:

  NeuronView() = default;
  // Inventory and placement planning copy Machine values. Their embedded view
  // starts disconnected: a socket, peer proof, or record session cannot be
  // duplicated along with machine metadata.
  NeuronView(const NeuronView&) : NeuronView() {}
  NeuronView& operator=(const NeuronView&) = delete;

  Machine *machine = nullptr;
  bool connected = false;
  bool hadSuccessfulConnection = false;
  // Why this transport generation is being reset (the first cause recorded
  // wins) and the code path that reset it; logged with the reset and cleared
  // for the next generation.
  const char *resetCause = nullptr;
  int resetResult = 0;
  const char *resetSiteFunction = nullptr;
  uint32_t resetSiteLine = 0;
  // Per-connection startup observations. Machine inventory copies start disconnected.
  uint64_t bootstrapRegistrationGeneration = 0;
  uint64_t bootstrapHardwareGeneration = 0;
  // ProdigyBinaryVersion from this stream's registration; zero when the
  // registration on ioGeneration did not carry one (an older Neuron).
  uint64_t reportedBinaryVersion = 0;
  uint64_t reportedBinaryVersionIOGeneration = 0;
  bool artifactCapabilityPending = false;
  // The peer supplied this only with the registration for ioGeneration. Brain
  // retains a valid digest as an authenticated active-control-stream
  // observation; artifactChunksEnabled separately proves it equals the
  // locally measured installed bundle. It is not durable identity or binary
  // attestation.
  String verifiedInstalledBundleSHA256 = {};
  uint64_t verifiedInstalledBundleIOGeneration = 0;
  uint64_t verifiedInstalledBundleAuthorityEpoch = 0;
  uint64_t workerBundleStageIOGeneration = 0;
  bool workerBundleTransitionCapable = false;
  bool workerBundleCarrierRetirementCapable = false;
  uint128_t workerBundleResetSolicitedOperation = 0;
  uint128_t workerBundleResetReadyOperation = 0;
  uint128_t workerBundleResetAppliedOperation = 0;
  // The inverse-restore preflight advertises the predecessor's carrier before
  // this Brain issues its own worker transition.  Keep that untrusted value
  // connection-local until Brain validates every immutable receipt field.
  ProdigyWorkerBundleTransitionBinding legacySourceCarrierBinding;
  // A same-generation state upload may already be in flight when the
  // predecessor carrier identifies itself. Drain that response before
  // accepting the specifically requested post-receipt inventory.
  bool legacySourceCarrierFreshInventoryBarrierPending = false;
  bool legacySourceCarrierFreshInventoryRequested = false;
  bool legacySourceCarrierFreshInventoryAccepted = false;
  uint64_t legacySourceCarrierFreshInventoryIOGeneration = 0;
  uint64_t legacySourceCarrierFreshInventoryRequestSequence = 0;
  uint64_t workerBundleResetSequence = 0;
  bool workerBundleResetOwnerProofPending = false;
  bool workerBundleResetPending = false;
  bool workerBundleResetRejected = false;
  bool workerBundleRetirementPending = false;
  bool workerBundleRetirementRejected = false;
  uint128_t workerBundleRetiredOperation = 0;
  uint64_t workerBundleRetirementSequence = 0;
  bool workerBundleRetirementFreshInventoryRequested = false;
  bool workerBundleRetirementFreshInventoryAccepted = false;
  uint64_t workerBundleRetirementFreshInventoryIOGeneration = 0;
  uint64_t workerBundleRetirementInventoryAfterSequence = 0;
  // Monotonically fences asynchronous local-digest checks for repeated
  // registration frames on one still-live transport generation.
  uint64_t artifactCapabilityValidationGeneration = 0;
  bool transportPeerProjectionCapable = false;
  bool transportCredentialLifecycleCapable = false;
  uint64_t transportPeerProjectionIOGeneration = 0;
  uint64_t transportPeerProjectionAuthorityEpoch = 0;
  uint128_t transportPeerProjectionNonce = 0;
  uint64_t transportPeerProjectionGeneration = 0;
  int64_t transportPeerProjectionSentAtMs = 0;
  String transportPeerProjectionFingerprint;
  String transportPeerProjectionAcknowledgedFingerprint;

  void reset(void) override
  {
    ProdigyArtifactStream::reset();
    Reconnector::reset();
    connected = false;
    hadSuccessfulConnection = false;
    artifactCapabilityPending = false;
    transportPeerProjectionCapable = false;
    transportCredentialLifecycleCapable = false;
    transportPeerProjectionIOGeneration = 0;
    transportPeerProjectionAuthorityEpoch = 0;
    transportPeerProjectionNonce = 0;
    transportPeerProjectionGeneration = 0;
    transportPeerProjectionSentAtMs = 0;
    transportPeerProjectionFingerprint.clear();
    transportPeerProjectionAcknowledgedFingerprint.clear();
    verifiedInstalledBundleSHA256.clear();
    verifiedInstalledBundleIOGeneration = 0;
    verifiedInstalledBundleAuthorityEpoch = 0;
    workerBundleStageIOGeneration = 0;
    workerBundleTransitionCapable = false;
    workerBundleCarrierRetirementCapable = false;
    workerBundleResetSolicitedOperation = 0;
    workerBundleResetReadyOperation = 0;
    workerBundleResetAppliedOperation = 0;
    legacySourceCarrierBinding = {};
    legacySourceCarrierFreshInventoryBarrierPending = false;
    legacySourceCarrierFreshInventoryRequested = false;
    legacySourceCarrierFreshInventoryAccepted = false;
    legacySourceCarrierFreshInventoryIOGeneration = 0;
    legacySourceCarrierFreshInventoryRequestSequence = 0;
    workerBundleResetSequence = 0;
    workerBundleResetOwnerProofPending = false;
    workerBundleResetPending = false;
    workerBundleResetRejected = false;
    workerBundleRetirementPending = false;
    workerBundleRetirementRejected = false;
    workerBundleRetiredOperation = 0;
    workerBundleRetirementSequence = 0;
    workerBundleRetirementFreshInventoryRequested = false;
    workerBundleRetirementFreshInventoryAccepted = false;
    workerBundleRetirementFreshInventoryIOGeneration = 0;
    workerBundleRetirementInventoryAfterSequence = 0;
    if (++artifactCapabilityValidationGeneration == 0)
    {
      ++artifactCapabilityValidationGeneration;
    }
  }
};

enum class SSHAction : uint8_t {

  restartProdigy,
  updateNeuron
};

static inline void prodigyResolveMachineRestartSSHCredentials(const Machine *machine, String& user, String& privateKeyPath);

class MachineSSH : public SSHClient, public Reconnector {
public:

  Machine *machine = nullptr;
  const Vault::SSHKeyPackage *bootstrapSshKeyPackage = nullptr;
  const String *bootstrapSshPrivateKeyPath = nullptr;

  SSHAction action;
  stdext::inplace_function<void(), 128> callback;
  // A recovered machine can outlive the SSH restart which was started while it
  // was missing.  Keep that asynchronous operation allocated until its close
  // completion, but make later connect/close CQEs inert.
  bool remediationCanceled = false;

  void reset(void) override
  {
    SSHClient::reset();
    Reconnector::reset();
    remediationCanceled = false;
  }

  void restartProdigy(void);

  void registerAction(SSHAction thisAction, stdext::inplace_function<void(), 128>&& thisCallback)
  {
    action = thisAction;
    callback = std::move(thisCallback);
  }

  void execute(void)
  {
    switch (action)
    {
      case SSHAction::restartProdigy:
        {
          restartProdigy();
          break;
        }
      default:
        break;
    }
  }
};

class MachineTicket;
class ContainerView;

class MachineBase {
public:

  uint32_t private4 = 0;
  uint32_t gatewayPrivate4 = 0;
};

class Machine : public MachineBase {
public:

  // Signed deltas allow the existing placement planner to model releases.
  // Only live inventory supplies capacity. Claims and indexed deployments
  // rebuild the transient debits after a hardware refresh or promotion.
  struct StoragePools {
    int64_t artifactMB = 0;
    int64_t dataMB = 0;

    // Only the pending planner and provider claims retain debit shapes:
    // e.g. 128 + 256 does not have the same layout as one 384 MiB grant.
    struct Grant { uint32_t size; int64_t count; };
    Vector<Grant> projected;
    struct Mount { int64_t capacity, used, prefixFree; };
    Vector<Mount> mounts;

    // Data is charged at its backing, prodigyContainerStorageBackingMB:
    // a grant below the loop minimum still occupies the minimum on a device.
    void project(const ApplicationConfig& config, int64_t count)
    {
      artifactMB += count * config.filesystemMB;
      dataMB += count * prodigyContainerStorageBackingMB(config.storageMB);
      if (!config.storageMB) return;
      if (!projected.empty() && projected.back().size == config.storageMB)
        projected.back().count += count;
      else
        projected.push_back({config.storageMB, count});
    }

    void adjustData(uint32_t grantMB, int64_t count, uint32_t retainedMB = 0)
    {
      // A single mounted volume is already covered by dataMB.
      if (!grantMB || mounts.size() < 2) return;
      const uint32_t size = prodigyContainerStorageBackingMB(grantMB);
      const uint32_t n = prodigySelectContainerStorageDeviceCount(retainedMB ? retainedMB : grantMB, mounts.size());
      if (!n) return;
      int64_t minimum = INT32_MAX;
      for (size_t rank = 0; rank < mounts.size(); ++rank)
      {
        Mount& mount = mounts[rank];
        if (rank < n) mount.used += count * (size / n + (rank < size % n));
        minimum = std::min(minimum, mount.capacity - std::max<int64_t>(mount.used, 0));
        mount.prefixFree = minimum;
      }
    }

    void adjust(const ApplicationConfig& config, int64_t count)
    {
      artifactMB += count * config.filesystemMB;
      dataMB += count * prodigyContainerStorageBackingMB(config.storageMB);
      adjustData(config.storageMB, count);
    }

    void adjust(const StoragePools& amounts, int64_t count)
    {
      artifactMB += count * amounts.artifactMB;
      dataMB += count * amounts.dataMB;
      for (const auto& grant : amounts.projected) adjustData(grant.size, grant.count * count);
    }

    void clearDebits()
    {
      artifactMB = dataMB = 0;
      int64_t minimum = INT32_MAX;
      for (auto& mount : mounts)
      {
        mount.used = 0;
        mount.prefixFree = minimum = std::min(minimum, mount.capacity);
      }
    }

    bool mountsFit() const { return mounts.empty() || mounts.back().prefixFree >= 0; }

    // At most two prefix minima determine a fresh split. The first r
    // mounts take one extra MiB, just as in the Neuron layout owner.
    uint32_t freshStorageFit(uint32_t grantMB, uint32_t budget) const
    {
      if (!grantMB) return budget;
      const uint32_t size = prodigyContainerStorageBackingMB(grantMB);
      const uint32_t n = prodigySelectContainerStorageDeviceCount(grantMB, mounts.size());
      if (!n || !mountsFit()) return 0;
      if (n == 1 && mounts.size() == 1) return budget;
      const uint32_t base = size / n, extra = size % n;
      budget = std::min<uint32_t>(budget, mounts[n - 1].prefixFree / base);
      if (extra) budget = std::min<uint32_t>(budget, mounts[extra - 1].prefixFree / (base + 1));
      return budget;
    }
  };

  struct Claim {

    MachineTicket *ticket;
    uint32_t nFit; // if stateless
    Vector<uint32_t> shardGroups; // if stateful
    Vector<uint32_t> placementTopologyEpochs;
    uint32_t reservedIsolatedLogicalCoresPerInstance = 0;
    uint32_t reservedSharedCPUMillisPerInstance = 0;
    uint32_t reservedMemoryMBPerInstance = 0;
    uint32_t reservedStorageMBPerInstance = 0;
    uint32_t reservedIsolatedLogicalCoresTotal = 0;
    uint32_t reservedSharedCPUMillisTotal = 0;
    uint32_t reservedMemoryMBTotal = 0;
    uint32_t reservedStorageMBTotal = 0;
    StoragePools storageReserved;
    Vector<uint32_t> reservedGPUMemoryMBs;
    Vector<AssignedGPUDevice> reservedGPUDevices;
  };

  String slug;
  MachineLifetime lifetime;
  MachineState state = MachineState::unknown;
  String type;
  String cloudID; // cloud provider resource identifier used by IaaS APIs
  uint8_t topologySource = 0; // ClusterMachineSource
  String region;
  String zone;
  String sshAddress;
  uint16_t sshPort = 22;
  String sshUser;
  String sshPrivateKeyPath;
  String sshHostPublicKeyOpenSSH;
  String publicAddress;
  String privateAddress;
  Vector<ClusterMachinePeerAddress> peerAddresses;
  uint8_t ownershipMode = 0; // ClusterMachineOwnershipMode
  uint32_t ownershipLogicalCoresCap = 0;
  uint32_t ownershipMemoryMBCap = 0;
  uint32_t ownershipStorageMBCap = 0;
  uint16_t ownershipLogicalCoresBasisPoints = 0;
  uint16_t ownershipMemoryBasisPoints = 0;
  uint16_t ownershipStorageBasisPoints = 0;
  uint32_t totalLogicalCores = 0;
  uint32_t totalMemoryMB = 0;
  uint32_t totalStorageMB = 0;
  MachineHardwareProfile hardware;
  // True while hardware is the last profile the authoritative topology kept
  // (Brain failover or restart) rather than one this Brain received from the
  // machine's live Neuron. Reports show it; readiness gates ignore it.
  bool hardwareRestoredFromTopology = false;
  // Why the Neuron's latest inventory collection failed; empty once a
  // complete inventory arrives.
  String hardwareInventoryFailure;
  bool hasInternetAccess = false;
  uint32_t ownedLogicalCores = 0;
  uint32_t ownedMemoryMB = 0;
  uint32_t ownedStorageMB = 0;
  Vector<uint32_t> availableGPUMemoryMBs;
  Vector<uint32_t> availableGPUHardwareIndexes;

  uint128_t uuid = 0; // this will match neuron uuid if isThisMachine
  uint32_t rackUUID = 0;
  Rack *rack = nullptr; // we could always change this to a uuid if we wanted to, we at least have to serialize it that way

  int64_t creationTimeMs = 0;
  // Reported os-release metadata from neuron registration.
  String osID;
  String osVersionID;
  // Current VM image reference if known (IaaS-specific discovery)
  String currentImageURI;
  // Connectivity/maintenance tracking used by Brain health and update flows.
  uint32_t brainConnectFailStreak = 0;
  uint32_t neuronConnectFailStreak = 0;
  int64_t lastNeuronFailMs = 0;
  uint32_t sshRestartAttempts = 0;
  int64_t lastSshAttemptMs = 0;
  // This Brain has seen the machine healthy, so its first boot is complete.
  // Loss remediation then uses the steady-state windows rather than the
  // creation-aware bootstrap allowance.
  bool bootstrapObservedHealthy = false;
  int64_t lastUpdatedOSMs = 0;
  // Wall-clock ms at which the machine's current Neuron started, from its
  // registration. Reports derive uptime from this alone.
  int64_t neuronBootTimeMs = 0;
  // The Prodigy instance the Neuron last registered from: its systemd
  // unit's InvocationID, or pid:<pid>:<start time> outside systemd. A stop
  // decided for this machine is limited to it.
  String prodigyInstance = {};
  bool osUpdateCommandIssued = false;
  uint32_t hardRebootAttempts = 0;
  int64_t lastHardRebootMs = 0;
  TimeoutPacket *softWatchdog = nullptr;
  TimeoutPacket *hardRebootWatchdog = nullptr;
  TimeoutPacket *osUpdateCommandWatchdog = nullptr;
  bool inBinaryUpdate = false;
  String kernel;

  bool isBrain = false; // iaas will flip this, and then we need to match the brain
  BrainView *brain = nullptr;
  NeuronView neuron;

  bool isThisMachine = false;

  String hardwareFailureReport;

  // so if this machine dies, we can unwind
  bytell_hash_subvector<uint64_t, ContainerView *> containersByDeploymentID;

  // Machine-local networking addresses containers by an 8-bit fragment.
  // 0 is invalid and 254 is the Mothership provider.  Ordinary applications
  // may use exactly 254 container fragments (1..253 and 255).
  constexpr static uint32_t maxSchedulableContainers = 254u;

  uint32_t indexedContainerCount(void)
  {
    uint64_t total = 0;

    for (const auto& [deploymentID, containers] : containersByDeploymentID)
    {
      (void)deploymentID;
      total += containers.size();
      if (total >= maxSchedulableContainers)
      {
        return maxSchedulableContainers;
      }
    }

    return static_cast<uint32_t>(total);
  }

  uint32_t claimedContainerCount(void)
  {
    uint64_t total = 0;

    for (const Claim& claim : claims)
    {
      total += claim.nFit;
      if (total >= maxSchedulableContainers)
      {
        return maxSchedulableContainers;
      }
    }

    return static_cast<uint32_t>(total);
  }

  uint32_t reservedContainerSlots(void)
  {
    uint64_t total = indexedContainerCount();
    total += claimedContainerCount();
    if (total >= maxSchedulableContainers)
    {
      return maxSchedulableContainers;
    }

    return static_cast<uint32_t>(total);
  }

  uint32_t availableContainerSlotsForScheduling(void)
  {
    uint32_t reserved = reservedContainerSlots();
    return (reserved >= maxSchedulableContainers) ? 0u : (maxSchedulableContainers - reserved);
  }

  void resetAvailableGPUMemoryMBsFromHardware(void)
  {
    availableGPUMemoryMBs.clear();
    availableGPUHardwareIndexes.clear();

    for (uint32_t index = 0; index < hardware.gpus.size(); ++index)
    {
      availableGPUHardwareIndexes.push_back(index);
    }

    std::sort(availableGPUHardwareIndexes.begin(), availableGPUHardwareIndexes.end(), [&](uint32_t lhs, uint32_t rhs) -> bool {
      const MachineGpuHardwareProfile& a = hardware.gpus[lhs];
      const MachineGpuHardwareProfile& b = hardware.gpus[rhs];
      if (a.memoryMB != b.memoryMB)
      {
        return a.memoryMB < b.memoryMB;
      }

      return std::lexicographical_compare(a.busAddress.data(), a.busAddress.data() + a.busAddress.size(),
                                          b.busAddress.data(), b.busAddress.data() + b.busAddress.size());
    });

    for (uint32_t index : availableGPUHardwareIndexes)
    {
      availableGPUMemoryMBs.push_back(hardware.gpus[index].memoryMB);
    }
  }

  uint32_t availableGPUCount(void) const
  {
    return uint32_t(availableGPUMemoryMBs.size());
  }

  void removeContainerIndexEntry(uint64_t deploymentID, ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    while (containersByDeploymentID.eraseEntry(deploymentID, container))
    {
    }

    if (auto it = containersByDeploymentID.find(deploymentID); it != containersByDeploymentID.end() && it->second.size() == 0)
    {
      containersByDeploymentID.erase(deploymentID);
    }
  }

  void upsertContainerIndexEntry(uint64_t deploymentID, ContainerView *container)
  {
    if (container == nullptr)
    {
      return;
    }

    removeContainerIndexEntry(deploymentID, container);
    containersByDeploymentID.insert(deploymentID, container);
  }

  // available for scheduling
  // allow these to go negative so that during compaction we can charge a machine for resources before the existing container is destroyed
  uint32_t isolatedLogicalCoresCommitted = 0;
  uint32_t sharedCPUMillisCommitted = 0;
  int32_t nLogicalCores_available = 0;
  int32_t sharedCPUMillis_available = 0;
  int32_t memoryMB_available = 0;
  int32_t storageMB_available = 0;
  bool quotaRoot = false;
  StoragePools storageCapacity;
  StoragePools storageReserved;

  bool hasCurrentStorageInventory() const
  {
    return hardware.inventoryComplete && hardware.cpu.logicalCores && hardware.memory.totalMB &&
           !hardwareRestoredFromTopology && hardwareInventoryFailure.empty();
  }

  // The collector reports one entry per filesystem, /containers first.
  // An aliased data mount therefore supplies no additional capacity.
  void refreshStorageCapacity()
  {
    quotaRoot = false;
    storageCapacity = {};
    storageReserved.mounts.clear();
    if (!hasCurrentStorageInventory()) return;
    Vector<const MachineDiskHardwareProfile *> mounts;
    for (const auto& disk : hardware.disks)
    {
      if (!prodigyDiskIsContainerStorageFilesystem(disk)) continue;
      if (prodigyDiskIsContainerQuotaRoot(disk))
      {
        quotaRoot = true;
        storageCapacity.artifactMB = int64_t(std::min<uint64_t>(disk.sizeMB, INT32_MAX));
      }
      else if (!prodigyContainerStorageMountPathIsReserved(disk.mountPath))
        mounts.push_back(&disk);
    }
    // The existing layout gives the first r sorted mounts one extra MiB.
    // Cache prefix minima on inventory change, never rescan disks at fit.
    auto path = [](const auto *disk) {
      return std::string_view(reinterpret_cast<const char *>(disk->mountPath.data()), disk->mountPath.size());
    };
    std::sort(mounts.begin(), mounts.end(), [&](const auto *x, const auto *y) { return path(x) < path(y); });
    int64_t minimum = INT32_MAX;
    for (size_t index = 0; index < mounts.size(); ++index)
    {
      if (index && path(mounts[index]) == path(mounts[index - 1]))
      {
        storageCapacity.dataMB = 0;
        storageReserved.mounts.clear();
        return;
      }
      const int64_t capacity = int64_t(std::min<uint64_t>(INT32_MAX, mounts[index]->sizeMB));
      minimum = std::min(minimum, capacity);
      storageReserved.mounts.push_back({capacity, 0, minimum});
      storageCapacity.dataMB = std::min<int64_t>(INT32_MAX, storageCapacity.dataMB + capacity);
    }
  }

  // A retained profile or a registration alone cannot prove that the
  // current process bounds receives and waits for physical retirement.
  // The plan's allowUpdateInPlace decides whether to try; this only checks
  // that the staged image's full grant fits beside the live one until that
  // root retires, and that any data growth fits. No size threshold applies.
  bool canFundInPlaceUpgrade(const ApplicationConfig& current, const ApplicationConfig& target) const
  {
    const auto generation = neuron.ioGeneration;
    const int64_t dataGrowth = int64_t(prodigyContainerStorageBackingMB(target.storageMB)) -
        int64_t(prodigyContainerStorageBackingMB(current.storageMB));
    return quotaRoot && hasCurrentStorageInventory() && uuid && runtimeReady && target.filesystemMB &&
           state == MachineState::healthy && neuron.machine == this && neuron.connected && generation &&
           neuron.bootstrapRegistrationGeneration == generation && neuron.bootstrapHardwareGeneration == generation &&
           neuron.reportedBinaryVersionIOGeneration == generation && neuron.reportedBinaryVersion >= ProdigyBinaryVersion &&
           storageCapacity.artifactMB >= current.filesystemMB && storageReserved.artifactMB >= current.filesystemMB &&
           storageReserved.dataMB >= prodigyContainerStorageBackingMB(current.storageMB) &&
           storageCapacity.artifactMB - storageReserved.artifactMB >= int64_t(target.filesystemMB) &&
           (dataGrowth <= 0 || storageReserved.dataMB + dataGrowth <= storageCapacity.dataMB);
  }

  // Both factors are 32-bit. Only divide when the whole budget cannot
  // fit, in which case the quotient is strictly smaller than the budget.
  static uint32_t fitResourceBudget(uint32_t budget, uint32_t needed, uint64_t available)
  {
    if (!needed) return 0;
    return uint64_t(budget) * needed <= available ? budget : uint32_t(available / needed);
  }

  uint32_t storagePoolFit(const ApplicationConfig& request, uint32_t budget, const StoragePools& planned) const
  {
    if (!request.filesystemMB && !request.storageMB) return budget;
    if (!hasCurrentStorageInventory()) return 0;
    auto fit = [&](uint32_t needed, int64_t capacity, int64_t reserved, int64_t delta) {
      if (!needed) return;
      int64_t occupied;
      if (__builtin_add_overflow(reserved, delta, &occupied)) occupied = reserved < 0 ? 0 : INT64_MAX;
      occupied = std::max<int64_t>(0, occupied);
      budget = fitResourceBudget(budget, needed, capacity > occupied ? capacity - occupied : 0);
    };
    fit(request.filesystemMB, storageCapacity.artifactMB, storageReserved.artifactMB, planned.artifactMB);
    fit(prodigyContainerStorageBackingMB(request.storageMB), storageCapacity.dataMB, storageReserved.dataMB, planned.dataMB);
    if (!budget || !request.storageMB) return budget;
    if (storageReserved.mounts.size() < 2 || planned.projected.empty())
      return storageReserved.freshStorageFit(request.storageMB, budget);
    StoragePools projected = storageReserved;
    projected.adjust(planned, 1);
    return projected.freshStorageFit(request.storageMB, budget);
  }

  bool storageGrowthFits(const ApplicationConfig& current, const ApplicationConfig& target, int64_t count) const
  {
    if (!count) return true;
    const int64_t artifactGrowth = int64_t(target.filesystemMB) - current.filesystemMB;
    // A grant below the loop minimum grows inside its backing first.
    const int64_t dataGrowth = int64_t(prodigyContainerStorageBackingMB(target.storageMB)) -
        int64_t(prodigyContainerStorageBackingMB(current.storageMB));
    if (artifactGrowth <= 0 && dataGrowth <= 0) return true;
    if (dataGrowth > 0 && !current.storageMB) return false;
    if (dataGrowth > 0 && storageReserved.mounts.size() > 1)
    {
      // Growth retains its established layout. For an unchanged roster,
      // use the original width, never the wider split of a fresh grant.
      // Only Neuron can verify the actual retained devices on a new roster.
      StoragePools projected = storageReserved;
      projected.adjustData(current.storageMB, -count);
      projected.adjustData(target.storageMB, count, current.storageMB);
      if (!projected.mountsFit()) return false;
    }
    return hasCurrentStorageInventory() &&
           (artifactGrowth <= 0 || storageReserved.artifactMB + count * artifactGrowth <= storageCapacity.artifactMB) &&
           (dataGrowth <= 0 || storageReserved.dataMB + count * dataGrowth <= storageCapacity.dataMB);
  }

  bool storageReservationsFit() const
  {
    return hasCurrentStorageInventory() && storageMB_available >= 0 && storageReserved.mountsFit() &&
           storageReserved.artifactMB <= storageCapacity.artifactMB &&
           storageReserved.dataMB <= storageCapacity.dataMB;
  }

  Vector<Claim> claims; // while waiting for machine to be deployed and become healthy

  uint32_t fragment = 0;
  uint8_t reportedDatacenterFragment = 0;
  uint32_t reportedFragment = 0;
  bool runtimeReady = false;
  // Registration, fragment recovery, and persisted-inventory recovery can all
  // discover the same missing receipt in one Ring turn.  Keep one request per
  // control generation so replay cannot advance several container generations
  // before Neuron has answered the first authoritative inventory request.
  bool stateUploadRequestPending = false;
  uint64_t stateUploadRequestIOGeneration = 0;
  // The stateUpload wire format predates request identifiers. Brain therefore
  // binds each accepted response to the locally ordered request which was
  // outstanding on this exact control stream. Consumers may use the sequence
  // only together with stateUploadRequestIOGeneration/the Neuron generation.
  uint64_t stateUploadRequestSequence = 0;
  uint64_t stateUploadPendingRequestSequence = 0;
  uint64_t stateUploadAcceptedRequestSequence = 0;
  // A full Switchboard reset cannot overtake an outstanding route operation on
  // the same ordered control stream. Retain the strongest deferred request so
  // its exact acknowledgement can drive the reset instead of dropping it.
  // Routes queued on this authenticated stream precede service activations.
  uint64_t pairingOverlayStreamGeneration = 0;
  bool switchboardStateSyncPending = false;
  bool switchboardStateSyncReplayContainerRoutes = false;
  uint64_t switchboardStateSyncIOGeneration = 0;
  // The first state sync on a control stream resets the Neuron's Switchboard
  // to this master's authority (or an authorized retaining equivalent). Later
  // syncs on that stream replay idempotently and never reset again.
  bool switchboardBaselineEstablished = false;
  uint64_t switchboardBaselineIOGeneration = 0;
  bytell_hash_set<uint32_t> usedContainerFragments;

  bool containerFragmentAvailable(uint8_t fragment, const std::bitset<256>& reserved = {}) const
  {
    return fragment != 0 && fragment != prodigyRetiredSystemContainerFragment &&
        !usedContainerFragments.contains(fragment) && !reserved.test(fragment);
  }

  uint8_t selectContainerFragment(const std::bitset<256>& reserved = {}) const
  {
    uint8_t fragment = Random::generateNumberWithNBits<8, uint8_t>();
    for (uint32_t checked = 0; checked < 256; ++checked, ++fragment)
    {
      if (containerFragmentAvailable(fragment, reserved)) return fragment;
    }

    return 0;
  }

  uint8_t getContainerFragment(const std::bitset<256>& reserved = {})
  {
    const uint8_t fragment = selectContainerFragment(reserved);
    if (fragment) usedContainerFragments.insert(fragment);
    return fragment;
  }

  void relinquishContainerFragment(uint8_t fragment)
  {
    usedContainerFragments.erase(fragment);
  }

  template <typename... Args>
  void queueSend(NeuronTopic topic, Args&&...args)
  {
    Message::construct(neuron.wBuffer, topic, std::forward<Args>(args)...);
    Ring::queueSend(&neuron);
  }

  // explicit OS update hook retained for compatibility with brain orchestration paths.
  void triggerOSUpdate(void)
  {
    state = MachineState::updatingOS;
    osUpdateCommandIssued = false;
  }

  Machine()
  {
    neuron.rBuffer.reserve(8_KB);
    neuron.wBuffer.reserve(16_KB);
  }
};

// A batch of claims that resumeMachineClaimsIfSchedulingReady detached from
// machine->claims and is consuming. Claims from `next` on have not placed
// their members yet; placement must still see them.
struct ResumingMachineClaims {
  const Machine *machine = nullptr;
  const Vector<Machine::Claim> *claims = nullptr;
  uint32_t next = 0;
};

static inline void prodigyResolveMachineRestartSSHCredentials(const Machine *machine, String& user, String& privateKeyPath)
{
  if (const char *overrideUser = getenv("PRODIGY_MACHINE_SSH_USER"); overrideUser && overrideUser[0] != '\0')
  {
    user.assign(overrideUser);
  }
  else if (machine != nullptr && machine->sshUser.size() > 0)
  {
    user.assign(machine->sshUser);
  }
  else
  {
    user.assign("root"_ctv);
  }

  if (const char *overrideKey = getenv("PRODIGY_MACHINE_SSH_PRIVATE_KEY"); overrideKey && overrideKey[0] != '\0')
  {
    privateKeyPath.assign(overrideKey);
  }
  else if (machine != nullptr && machine->sshPrivateKeyPath.size() > 0)
  {
    privateKeyPath.assign(machine->sshPrivateKeyPath);
  }
  else
  {
    privateKeyPath.assign("/root/.ssh/id_ed25519"_ctv);
  }
}

inline void MachineSSH::restartProdigy(void)
{
  String sshUser = {};
  String sshPrivateKeyPath = {};
  prodigyResolveMachineRestartSSHCredentials(machine, sshUser, sshPrivateKeyPath);

  uint16_t sshPort = 22;
  if (machine != nullptr && machine->sshPort > 0)
  {
    sshPort = machine->sshPort;
  }

  uint32_t suspendIndex = nextSuspendIndex();
  configureExpectedHostKey(machine->sshAddress, sshPort, machine->sshHostPublicKeyOpenSSH);
  bool useBootstrapSshKeyPackage = bootstrapSshKeyPackage != nullptr && bootstrapSshKeyPackage->privateKeyOpenSSH.size() > 0 && bootstrapSshKeyPackage->publicKeyOpenSSH.size() > 0 && (sshPrivateKeyPath.size() == 0 || (bootstrapSshPrivateKeyPath != nullptr && sshPrivateKeyPath.equals(*bootstrapSshPrivateKeyPath)) || ::access(sshPrivateKeyPath.c_str(), R_OK) != 0);

  if (useBootstrapSshKeyPackage)
  {
    authenticate(sshUser, *bootstrapSshKeyPackage);
  }
  else
  {
    authenticate(sshUser, sshPrivateKeyPath);
  }

  co_await suspendAtIndex(suspendIndex);
  if (failed || remediationCanceled)
  {
    co_return;
  }

  suspendIndex = nextSuspendIndex();

  std::fprintf(stderr, "prodigy recovery ssh restart dispatch uuid=%llu private4=%u\n",
               (unsigned long long)(machine ? machine->uuid : 0),
               unsigned(machine ? machine->private4 : 0));
  executeCommand("systemctl restart prodigy"_ctv);

  co_await suspendAtIndex(suspendIndex);
  if (failed || remediationCanceled)
  {
    co_return;
  }

  callback();
}
