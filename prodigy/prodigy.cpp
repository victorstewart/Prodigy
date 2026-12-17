#include <prodigy/prodigy.h>
#include <prodigy/version.gates.h>
#include <services/debug.h>
#include <prodigy/brain/brain.h>
#include <prodigy/bootstrap.config.h>
#include <prodigy/dns.providers.h>
#include <prodigy/host.control.network.h>
#include <prodigy/netdev.detect.h>
#include <prodigy/runtime.trace.h>
#include <prodigy/startup.inputs.h>
#include <prodigy/persistent.state.h>
#include <prodigy/persistent.writer.h>
#include <prodigy/iaas/runtime/runtime.h>

#include <arpa/inet.h>
#include <algorithm>
#include <charconv>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <thread>
#include <utility>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/utsname.h>

// Canonical Prodigy entrypoint. First boot is seeded by --boot-json-path and
// all later boots come from the local TidesDB-backed state database.

static ProdigyPersistentStateStore persistentStateStore;
static ProdigyPersistentBootState persistentBootState;
static ProdigyPersistentBrainSnapshot persistedBrainSnapshot;
static String persistedBrainSnapshotAuthoritySHA256;
static ProdigyPersistentLocalBrainState persistentLocalBrainState;
static bool havePersistedBrainSnapshot = false;
static ProdigyBootstrapConfig effectiveBootstrapConfig;
static std::weak_ptr<ProdigyPersistentStateWriter> livePersistentWriter;
static RuntimeAwareNeuronIaaS *liveRuntimeAwareNeuronIaaS = nullptr;

static bool prodigySubmitLiveBootState(ProdigyPersistentBootState bootState, uint64_t retainedBytes,
                                       std::function<void(bool)> completion)
{
  auto writer = livePersistentWriter.lock();
  if (!writer)
  {
    return false;
  }
  auto callback = std::make_shared<std::function<void(bool)>>(std::move(completion));
  const bool admitted = writer->submitBootState(std::move(bootState), retainedBytes,
      [callback](auto&& result) mutable { if (*callback) (*callback)(result.bootStateDurable); });
  return admitted;
}

static const char *prodigyArtifactIOAdmissionName(ProdigyArtifactIO::Admission admission)
{
  switch (admission)
  {
    case ProdigyArtifactIO::Admission::admitted: return "admitted";
    case ProdigyArtifactIO::Admission::oversize: return "oversize";
    case ProdigyArtifactIO::Admission::stopping: return "stopping";
    case ProdigyArtifactIO::Admission::jobCapacity: return "job-capacity";
    case ProdigyArtifactIO::Admission::byteCapacity: return "byte-capacity";
    case ProdigyArtifactIO::Admission::submissionRejected: return "submission-rejected";
  }
  return "unknown";
}

template <typename... Args>
static void prodigyRuntimeTrace(const char *format, Args&&...args)
{
  if (prodigyRuntimeTraceEnabled() == false)
  {
    return;
  }

  basics_log(format, std::forward<Args>(args)...);
}

static bool prodigyEnforceDevHostNetnsIsolation(String& failure)
{
  failure.clear();

  const char *devMode = getenv("PRODIGY_DEV_MODE");
  if (devMode == nullptr || devMode[0] != '1' || devMode[1] != '\0')
  {
    return true;
  }

  const char *hostNetnsInodeText = getenv("PRODIGY_HOST_NETNS_INO");
  if (hostNetnsInodeText == nullptr || hostNetnsInodeText[0] == '\0')
  {
    return true;
  }

  errno = 0;
  char *terminal = nullptr;
  unsigned long long expectedHostNetnsInode = std::strtoull(hostNetnsInodeText, &terminal, 10);
  if (errno != 0 || terminal == hostNetnsInodeText || terminal == nullptr || terminal[0] != '\0')
  {
    failure.assign("refusing dev run: invalid PRODIGY_HOST_NETNS_INO"_ctv);
    return false;
  }

  struct stat currentNetnsStat = {};
  if (::stat("/proc/self/ns/net", &currentNetnsStat) != 0)
  {
    failure.assign("refusing dev run: failed to stat current netns"_ctv);
    return false;
  }

  unsigned long long currentNetnsInode = static_cast<unsigned long long>(currentNetnsStat.st_ino);
  if (currentNetnsInode == expectedHostNetnsInode)
  {
    failure.snprintf<"refusing dev run: current netns inode {itoa} matches host netns inode {itoa}"_ctv>(
        currentNetnsInode,
        expectedHostNetnsInode);
    return false;
  }

  return true;
}

static bool prodigyEnforceSupportedKernel(String& failure)
{
  struct utsname kernel = {};
  if (uname(&kernel) != 0)
  {
    failure.assign("failed to read Linux kernel version"_ctv);
    return false;
  }

  errno = 0;
  char *terminal = nullptr;
  unsigned long major = std::strtoul(kernel.release, &terminal, 10);
  if (errno != 0 || terminal == kernel.release || terminal == nullptr ||
      (terminal[0] != '.' && terminal[0] != '\0') || major < 7)
  {
    failure.snprintf<"Prodigy requires Linux kernel 7.0 or newer; found {}"_ctv>(String(kernel.release));
    return false;
  }

  return true;
}

static void prodigyAppendClusterTopologyBrainPeers(Vector<ProdigyBootstrapConfig::BootstrapPeer>& peers, const ClusterTopology& topology)
{
  peers.clear();
  ClusterTopology normalizedTopology = topology;
  prodigyNormalizeClusterTopologyPeerAddresses(normalizedTopology);

  for (const ClusterMachine& clusterMachine : normalizedTopology.machines)
  {
    if (clusterMachine.isBrain == false)
    {
      continue;
    }

    ProdigyBootstrapConfig::BootstrapPeer peer = {};
    peer.isBrain = true;
    Vector<ClusterMachinePeerAddress> candidates = {};
    prodigyCollectClusterMachinePeerAddresses(clusterMachine, candidates);
    for (const ClusterMachinePeerAddress& candidate : candidates)
    {
      if (candidate.address.size() > 0)
      {
        peer.addresses.push_back(candidate);
      }
    }

    prodigyAppendUniqueBootstrapPeer(peers, peer);
  }

  std::sort(peers.begin(), peers.end(), prodigyBootstrapPeerComesBefore);
}

static void prodigyNormalizeClusterTopologyOwnedResources(
    ClusterTopology& topology,
    const ProdigyMachineReservedResources& reservedResources)
{
  for (ClusterMachine& machine : topology.machines)
  {
    if (machine.totalLogicalCores == 0 || machine.totalMemoryMB == 0 || machine.totalStorageMB == 0)
    {
      continue;
    }

    (void)clusterMachineApplyOwnedResourcesFromTotals(
        machine,
        machine.totalLogicalCores,
        machine.totalMemoryMB,
        machine.totalStorageMB,
        reservedResources);
  }
}

static ClusterTopology prodigyCaptureClusterTopology(const Brain& brain, const ClusterTopology& authoritativeTopology)
{
  ClusterTopology topology = {};
  Vector<ClusterMachine> captured;
  captured.reserve(brain.machines.size());

  for (Machine *machine : brain.machines)
  {
    if (machine == nullptr)
    {
      continue;
    }

    const ClusterMachine *authoritativeMachine = prodigyFindAuthoritativeClusterMachineForMachine(authoritativeTopology, *machine);

    ClusterMachine clusterMachine = {};
    if (authoritativeMachine != nullptr)
    {
      clusterMachine = *authoritativeMachine;
    }
    else
    {
      clusterMachine.source = ClusterMachineSource(machine->topologySource);
      clusterMachine.backing = machine->cloudID.size() > 0 ? ClusterMachineBacking::cloud : ClusterMachineBacking::owned;
      clusterMachine.lifetime = machine->lifetime;
    }

    if (auto it = brain.brainConfig.configBySlug.find(machine->slug); it != brain.brainConfig.configBySlug.end())
    {
      clusterMachine.kind = it->second.kind;
      if (machine->totalLogicalCores == 0)
      {
        clusterMachine.totalLogicalCores = it->second.nLogicalCores;
      }
      if (machine->totalMemoryMB == 0)
      {
        clusterMachine.totalMemoryMB = it->second.nMemoryMB;
      }
      if (machine->totalStorageMB == 0)
      {
        clusterMachine.totalStorageMB = it->second.nStorageMB;
      }
    }

    clusterMachine.isBrain = machine->isBrain;
    if (machine->cloudID.size() > 0)
    {
      clusterMachine.backing = ClusterMachineBacking::cloud;
      clusterMachine.cloud.schema = machine->slug;
      clusterMachine.cloud.providerMachineType = machine->type;
      clusterMachine.cloud.cloudID = machine->cloudID;
    }
    clusterMachine.ssh.address = machine->sshAddress;
    clusterMachine.ssh.port = machine->sshPort;
    clusterMachine.ssh.user = machine->sshUser;
    clusterMachine.ssh.privateKeyPath = machine->sshPrivateKeyPath;
    clusterMachine.ssh.hostPublicKeyOpenSSH = machine->sshHostPublicKeyOpenSSH;
    clusterMachine.peerAddresses.clear();
    for (const ClusterMachinePeerAddress& candidate : machine->peerAddresses)
    {
      prodigyAppendUniqueClusterMachinePeerAddress(clusterMachine.peerAddresses, candidate);
    }
    prodigyAssignClusterMachineAddressesFromPeerCandidates(clusterMachine.addresses, machine->peerAddresses);
    prodigyAppendUniqueClusterMachineAddress(clusterMachine.addresses.publicAddresses, machine->publicAddress);
    String privateGateway = {};
    if (machine->gatewayPrivate4 != 0)
    {
      IPAddress gatewayAddress = {};
      gatewayAddress.v4 = machine->gatewayPrivate4;
      gatewayAddress.is6 = false;
      (void)ClusterMachine::renderIPAddressLiteral(gatewayAddress, privateGateway);
    }
    prodigyAppendUniqueClusterMachineAddress(clusterMachine.addresses.privateAddresses, machine->privateAddress, 0, privateGateway);

    clusterMachine.uuid = machine->uuid;
    clusterMachine.rackUUID = machine->rackUUID;
    clusterMachine.creationTimeMs = machine->creationTimeMs;
    if (clusterMachine.totalLogicalCores == 0)
    {
      clusterMachine.totalLogicalCores = machine->totalLogicalCores > 0 ? machine->totalLogicalCores : machine->ownedLogicalCores;
    }
    if (clusterMachine.totalMemoryMB == 0)
    {
      clusterMachine.totalMemoryMB = machine->totalMemoryMB > 0 ? machine->totalMemoryMB : machine->ownedMemoryMB;
    }
    if (clusterMachine.totalStorageMB == 0)
    {
      clusterMachine.totalStorageMB = machine->totalStorageMB > 0 ? machine->totalStorageMB : machine->ownedStorageMB;
    }
    clusterMachine.hardware = machine->hardware;
    clusterMachine.ownership.mode = ClusterMachineOwnershipMode(machine->ownershipMode);
    clusterMachine.ownership.nLogicalCoresCap = machine->ownershipLogicalCoresCap;
    clusterMachine.ownership.nMemoryMBCap = machine->ownershipMemoryMBCap;
    clusterMachine.ownership.nStorageMBCap = machine->ownershipStorageMBCap;
    clusterMachine.ownership.nLogicalCoresBasisPoints = machine->ownershipLogicalCoresBasisPoints;
    clusterMachine.ownership.nMemoryBasisPoints = machine->ownershipMemoryBasisPoints;
    clusterMachine.ownership.nStorageBasisPoints = machine->ownershipStorageBasisPoints;
    if (clusterMachine.ownedLogicalCores == 0)
    {
      clusterMachine.ownedLogicalCores = machine->ownedLogicalCores;
    }
    if (clusterMachine.ownedMemoryMB == 0)
    {
      clusterMachine.ownedMemoryMB = machine->ownedMemoryMB;
    }
    if (clusterMachine.ownedStorageMB == 0)
    {
      clusterMachine.ownedStorageMB = machine->ownedStorageMB;
    }
    if ((clusterMachine.ownedLogicalCores == 0 || clusterMachine.ownedMemoryMB == 0 || clusterMachine.ownedStorageMB == 0) && clusterMachine.totalLogicalCores > 0 && clusterMachine.totalMemoryMB > 0 && clusterMachine.totalStorageMB > 0)
    {
      (void)clusterMachineApplyOwnedResourcesFromTotals(
          clusterMachine,
          clusterMachine.totalLogicalCores,
          clusterMachine.totalMemoryMB,
          clusterMachine.totalStorageMB,
          brain.brainConfig.machineReservedResources);
    }

    captured.push_back(std::move(clusterMachine));
  }

  if (captured.empty() == false)
  {
    // Live self snapshots do not always retain bootstrap-only provisioning
    // metadata such as cloud IDs and SSH credentials. Preserve that metadata
    // from the last authoritative topology when identity still matches.
    topology.machines = captured;
    prodigyBackfillClusterTopologyFromAuthoritative(topology, authoritativeTopology);
    captured.clear();
    for (ClusterMachine& machine : topology.machines)
    {
      captured.push_back(std::move(machine));
    }
    topology.machines.clear();
  }

  std::sort(captured.begin(), captured.end(), [](const ClusterMachine& lhs, const ClusterMachine& rhs) {
    auto firstPrivate = [](const ClusterMachine& machine) -> const ClusterMachineAddress * {
      return prodigyFirstClusterMachineAddress(machine.addresses.privateAddresses);
    };

    if (lhs.uuid != 0 && rhs.uuid != 0 && lhs.uuid != rhs.uuid)
    {
      return lhs.uuid < rhs.uuid;
    }

    if ((lhs.uuid != 0) != (rhs.uuid != 0))
    {
      return lhs.uuid != 0;
    }

    uint64_t compareBytes = lhs.cloud.cloudID.size();
    if (rhs.cloud.cloudID.size() < compareBytes)
    {
      compareBytes = rhs.cloud.cloudID.size();
    }

    int cmp = 0;
    if (compareBytes > 0)
    {
      cmp = memcmp(lhs.cloud.cloudID.data(), rhs.cloud.cloudID.data(), compareBytes);
    }

    if (cmp != 0)
    {
      return cmp < 0;
    }

    if (lhs.cloud.cloudID.size() != rhs.cloud.cloudID.size())
    {
      return lhs.cloud.cloudID.size() < rhs.cloud.cloudID.size();
    }

    const ClusterMachineAddress *lhsPrivate = firstPrivate(lhs);
    const ClusterMachineAddress *rhsPrivate = firstPrivate(rhs);
    uint64_t lhsPrivateSize = lhsPrivate ? lhsPrivate->address.size() : 0;
    uint64_t rhsPrivateSize = rhsPrivate ? rhsPrivate->address.size() : 0;
    compareBytes = lhsPrivateSize;
    if (rhsPrivateSize < compareBytes)
    {
      compareBytes = rhsPrivateSize;
    }

    cmp = 0;
    if (compareBytes > 0)
    {
      cmp = memcmp(lhsPrivate->address.data(), rhsPrivate->address.data(), compareBytes);
    }

    if (cmp != 0)
    {
      return cmp < 0;
    }

    if (lhsPrivateSize != rhsPrivateSize)
    {
      return lhsPrivateSize < rhsPrivateSize;
    }

    return std::lexicographical_compare(lhs.ssh.address.data(), lhs.ssh.address.data() + lhs.ssh.address.size(),
                                        rhs.ssh.address.data(), rhs.ssh.address.data() + rhs.ssh.address.size());
  });

  for (ClusterMachine& machine : captured)
  {
    topology.machines.push_back(std::move(machine));
  }

  if (topology.machines.empty() == false)
  {
    prodigyNormalizeClusterTopologyOwnedResources(
        topology, brain.brainConfig.machineReservedResources);
    prodigyNormalizeClusterTopologyPeerAddresses(topology);
    prodigyStripMachineHardwareCapturesFromClusterTopology(topology);
    topology.version = authoritativeTopology.version + 1;
  }

  return topology;
}

static void prodigyDeriveBrainPeersFromSnapshot(Vector<ProdigyBootstrapConfig::BootstrapPeer>& peers, const ProdigyPersistentBrainSnapshot& snapshot)
{
  peers.clear();

  if (snapshot.topology.machines.empty() == false)
  {
    prodigyAppendClusterTopologyBrainPeers(peers, snapshot.topology);
    return;
  }

  peers = snapshot.brainPeers;
}

static bool loadProdigyStartupState(
    const String& bootJSON,
    bool resetBrainSnapshot,
    String& failure,
    ProdigyPersistentStateStore& stateStore = persistentStateStore)
{
  bool explicitBootJSON = (bootJSON.size() > 0);

  ProdigyPersistentBootState storedBootState = {};
  String storedBootFailure;
  bool haveStoredBootState = stateStore.loadBootState(storedBootState, &storedBootFailure);

  if (haveStoredBootState == false && storedBootFailure.size() > 0 && storedBootFailure != "record not found"_ctv)
  {
    failure = storedBootFailure;
    return false;
  }

  persistentBootState = {};
  if (haveStoredBootState)
  {
    persistentBootState = storedBootState;
  }

  if (explicitBootJSON)
  {
    if (parseProdigyPersistentBootStateJSON(bootJSON, persistentBootState, &failure) == false)
    {
      return false;
    }

    if (stateStore.saveBootState(persistentBootState, &failure) == false)
    {
      return false;
    }
  }
  else if (haveStoredBootState == false)
  {
    failure.assign("no boot json provided and no persistent boot state found"_ctv);
    return false;
  }

  effectiveBootstrapConfig = persistentBootState.bootstrapConfig;

  ProdigyPersistentBrainSnapshot storedBrainSnapshot = {};
  persistedBrainSnapshotAuthoritySHA256.clear();
  const auto& receipt = persistentBootState.bootstrapBundleSupersession;
  const bool hasSourceCheckpoint = receipt.present() && (receipt.authenticatedSourceCheckpoint ||
      receipt.mode == ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap);
  ProdigyLegacyControllerBootstrapCheckpoint sourceCheckpoint = {};
  const bool v3Checkpoint = hasSourceCheckpoint &&
      BitseryEngine::deserializeSafe(receipt.localContainerCheckpoint, sourceCheckpoint) &&
      sourceCheckpoint.protocolVersion == 3;
  const bool rawAuthority = v3Checkpoint &&
      prodigyIsSHA256HexDigest(
          prodigyLegacyControllerBootstrapSourceAuthoritySHA256(sourceCheckpoint));
  // V3 names the stored authority bytes, so bind those bytes before decoding
  // or normalizing the snapshot. V1/V2 retain their installed reserialization
  // contract below.
  if ((receipt.authenticatedSourceCheckpoint || v3Checkpoint) && !rawAuthority)
  {
    failure.assign("bootstrap v3 source authority checkpoint is invalid"_ctv);
    return false;
  }
  if (rawAuthority && resetBrainSnapshot == false)
  {
    String digestFailure = {};
    if (!stateStore.brainSnapshotAuthorityRecordsSHA256(
            persistedBrainSnapshotAuthoritySHA256, &digestFailure))
    {
      failure.assign("could not bind bootstrap checkpoint to persisted source authority"_ctv);
      return false;
    }
  }
  if (resetBrainSnapshot == false)
  {
    String storedSnapshotFailure;
    havePersistedBrainSnapshot = stateStore.loadBrainSnapshot(storedBrainSnapshot, &storedSnapshotFailure);
    if (havePersistedBrainSnapshot == false && storedSnapshotFailure.size() > 0 && storedSnapshotFailure != "record not found"_ctv)
    {
      failure = storedSnapshotFailure;
      return false;
    }
  }
  else
  {
    // An explicit reset intentionally replaces this record below.  Do not
    // decode stale bytes that the caller has authorized us to erase.
    havePersistedBrainSnapshot = false;
  }

  if (havePersistedBrainSnapshot)
  {
    if (hasSourceCheckpoint && !v3Checkpoint)
    {
      String serializedSourceSnapshot = {};
      String digestFailure = {};
      BitseryEngine::serialize(serializedSourceSnapshot, storedBrainSnapshot);
      if (!prodigyComputeSHA256Hex(serializedSourceSnapshot,
                                   persistedBrainSnapshotAuthoritySHA256,
                                   &digestFailure))
      {
        failure.assign("could not bind legacy bootstrap to persisted source authority"_ctv);
        return false;
      }
    }
    prodigyReplaceCachedBrainSnapshot(persistedBrainSnapshot, std::move(storedBrainSnapshot));
    prodigyStripMachineHardwareCapturesFromClusterTopology(persistedBrainSnapshot.topology);

    Vector<ProdigyBootstrapConfig::BootstrapPeer> topologyPeers;
    prodigyAppendClusterTopologyBrainPeers(topologyPeers, persistedBrainSnapshot.topology);
    if (topologyPeers.empty() == false)
    {
      effectiveBootstrapConfig.bootstrapPeers = std::move(topologyPeers);
    }
    else if (persistedBrainSnapshot.brainPeers.empty() == false)
    {
      effectiveBootstrapConfig.bootstrapPeers = persistedBrainSnapshot.brainPeers;
    }

    if (persistentBootState.runtimeEnvironment.configured() == false && persistedBrainSnapshot.brainConfig.runtimeEnvironment.configured())
    {
      prodigyOwnRuntimeEnvironmentConfig(persistedBrainSnapshot.brainConfig.runtimeEnvironment, persistentBootState.runtimeEnvironment);
    }
  }
  else
  {
    havePersistedBrainSnapshot = false;

    ClusterTopology initialTopology = {};
    if (prodigyResolveInitialTopologyFromBootState(persistentBootState, initialTopology))
    {
      Vector<ProdigyBootstrapConfig::BootstrapPeer> topologyPeers;
      prodigyAppendClusterTopologyBrainPeers(topologyPeers, initialTopology);
      if (topologyPeers.empty() == false)
      {
        effectiveBootstrapConfig.bootstrapPeers = std::move(topologyPeers);
      }
    }
  }

  return true;
}

static bool loadOrUpdateLocalBrainState(const String& transportTLSJSONPath, String& failure)
{
  failure.clear();

  ProdigyPersistentLocalBrainState state = {};
  String loadFailure = {};
  bool haveLocalState = persistentStateStore.loadLocalBrainState(state, &loadFailure);
  if (haveLocalState == false && loadFailure.size() > 0 && loadFailure != "record not found"_ctv)
  {
    failure = loadFailure;
    return false;
  }

  if (transportTLSJSONPath.size() > 0)
  {
    String json = {};
    String readFailure = {};
    if (prodigyReadPrivateInputFile(transportTLSJSONPath, json, readFailure) == false || json.size() == 0)
    {
      failure.snprintf<"failed to read transport tls json path {}: {}"_ctv>(transportTLSJSONPath, readFailure);
      return false;
    }

    ProdigyPersistentLocalBrainState incoming = {};
    if (parseProdigyPersistentLocalBrainStateJSON(json, incoming, &failure) == false)
    {
      return false;
    }

    if (state.uuid != 0 && incoming.uuid != 0 && state.uuid != incoming.uuid)
    {
      failure.assign("transport tls uuid does not match existing local uuid"_ctv);
      return false;
    }

    if (state.uuid != 0 && incoming.uuid == 0)
    {
      incoming.uuid = state.uuid;
    }

    ProdigyPersistentLocalBrainState ownershipProbe = state;
    if (prodigyEnsureLocalBrainOwnedByCluster(ownershipProbe, incoming.ownerClusterUUID, nullptr, &failure) == false)
    {
      return false;
    }

    if (incoming.ownerClusterUUID == 0)
    {
      incoming.ownerClusterUUID = ownershipProbe.ownerClusterUUID;
    }

    // The provisioning file survives process restarts. Once a private local
    // record exists, that old seed cannot roll back a live peer revision or
    // silently substitute another credential authority.
    if (state.transportCredentials.enabled)
    {
      const auto& current = state.transportCredentials;
      const auto& seed = incoming.transportCredentials;
      if (!seed.enabled || seed.self.nodeUUID != current.self.nodeUUID ||
          seed.self.clusterUUID != current.self.clusterUUID || seed.self.role != current.self.role ||
          seed.committedAuthorityGeneration > current.committedAuthorityGeneration ||
          (seed.committedAuthorityGeneration == current.committedAuthorityGeneration &&
           (!prodigyTransportCredentialBootstrapSameProjection(seed, current) ||
            CRYPTO_memcmp(seed.self.secret, current.self.secret, sizeof(seed.self.secret)) != 0)))
      {
        failure.assign("bootstrap transport seed conflicts with durable local authority"_ctv);
        return false;
      }
      incoming.transportCredentials = current;
      incoming.transportCredentialAuthorityRoot = state.transportCredentialAuthorityRoot;
      incoming.transportCredentialLifecycleProjection = state.transportCredentialLifecycleProjection;
    }

    if (incoming.transportTLS.configured() == false && state.transportTLS.configured())
    {
      incoming.transportTLS = state.transportTLS;
    }
    else if (incoming.transportTLS.clusterRootKeyPem.size() == 0 && state.transportTLS.clusterRootKeyPem.size() > 0)
    {
      incoming.transportTLS.clusterRootKeyPem = state.transportTLS.clusterRootKeyPem;
    }

    state = incoming;
    haveLocalState = true;
  }

  bool backfilledOwnerClusterUUID = false;
  if (havePersistedBrainSnapshot)
  {
    prodigyBackfillLocalBrainOwnerClusterUUID(state, persistedBrainSnapshot, &backfilledOwnerClusterUUID);
    haveLocalState = haveLocalState || backfilledOwnerClusterUUID;
  }

  if (state.uuid == 0)
  {
    state.uuid = Random::generateNumberWithNBits<128, uint128_t>();
    haveLocalState = true;
  }

  const ProdigyTransportTLSAuthority& persistedTransportAuthority = persistedBrainSnapshot.masterAuthority.runtimeState.transportTLSAuthority;
  const auto& persistedInternalAuthority = persistedBrainSnapshot.masterAuthority.runtimeState;
  if (persistedInternalAuthority.transportCredentialAuthorityRoot.authorityEpoch != 0 ||
      !persistedInternalAuthority.transportCredentialEnrollments.empty())
  {
    const auto role = persistentBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain ?
        ProdigyTransportCredentialNodeRole::brain : ProdigyTransportCredentialNodeRole::neuron;
    if (!prodigyRestoreLocalTransportCredentialsFromAuthority(persistedInternalAuthority, role, state))
    {
      failure.assign("current replicated authority does not authorize local transport identity"_ctv);
      return false;
    }
    haveLocalState = true;
  }
  if (state.transportCredentials.enabled)
  {
    const bool bootstrapBrain = persistentBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain;
    if (!prodigyLocalTransportCredentialStateValid(state) ||
        (state.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::brain) != bootstrapBrain)
    {
      failure.assign("transport credential role disagrees with local boot role"_ctv);
      return false;
    }
  }
  if (!state.transportCredentials.enabled && persistedTransportAuthority.canMintForCluster())
  {
    bool localMatchesPersistedAuthority =
        state.transportTLS.canMintForCluster() && state.transportTLS.generation == persistedTransportAuthority.generation && state.transportTLS.clusterRootCertPem == persistedTransportAuthority.clusterRootCertPem && state.transportTLS.clusterRootKeyPem == persistedTransportAuthority.clusterRootKeyPem && state.transportTLS.localCertPem.size() > 0 && state.transportTLS.localKeyPem.size() > 0;

    if (localMatchesPersistedAuthority == false)
    {
      if (prodigyApplyTransportTLSAuthorityToLocalState(state, persistedTransportAuthority, &failure) == false)
      {
        return false;
      }

      haveLocalState = true;
    }
  }

  auto configureSharedDevTransportTLS = [&]() -> bool {
    const char *sharedDirEnv = getenv("PRODIGY_DEV_SHARED_TRANSPORT_TLS_DIR");
    if (sharedDirEnv == nullptr || sharedDirEnv[0] == '\0')
    {
      return false;
    }

    std::error_code mkdirError;
    std::filesystem::create_directories(sharedDirEnv, mkdirError);
    if (mkdirError)
    {
      String sharedDirText = {};
      sharedDirText.assign(sharedDirEnv);
      failure.snprintf<"failed to create shared dev transport tls directory {}"_ctv>(sharedDirText);
      return false;
    }

    String sharedDir = {};
    sharedDir.assign(sharedDirEnv);

    String lockPath = {};
    lockPath.snprintf<"{}/cluster-root.lock"_ctv>(sharedDir);
    int lockFD = Filesystem::openFileAt(-1, lockPath, O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (lockFD < 0)
    {
      failure.snprintf<"failed to open shared dev transport tls lock {}"_ctv>(lockPath);
      return false;
    }

    if (flock(lockFD, LOCK_EX) != 0)
    {
      close(lockFD);
      failure.snprintf<"failed to lock shared dev transport tls directory {}"_ctv>(sharedDir);
      return false;
    }

    String rootCertPath = {};
    rootCertPath.snprintf<"{}/cluster-root.pem"_ctv>(sharedDir);
    String rootKeyPath = {};
    rootKeyPath.snprintf<"{}/cluster-root.key.pem"_ctv>(sharedDir);

    String rootCertPem = {};
    String rootKeyPem = {};
    Filesystem::openReadAtClose(-1, rootCertPath, rootCertPem);
    Filesystem::openReadAtClose(-1, rootKeyPath, rootKeyPem);

    if (rootCertPem.size() == 0 || rootKeyPem.size() == 0)
    {
      if (prodigyGenerateTransportRootCertificateEd25519(rootCertPem, rootKeyPem, &failure) == false)
      {
        (void)flock(lockFD, LOCK_UN);
        close(lockFD);
        return false;
      }

      if (Filesystem::openWriteAtClose(-1, rootCertPath, rootCertPem) < 0 || Filesystem::openWriteAtClose(-1, rootKeyPath, rootKeyPem) < 0)
      {
        (void)flock(lockFD, LOCK_UN);
        close(lockFD);
        failure.assign("failed to persist shared dev transport tls root"_ctv);
        return false;
      }
    }

    (void)flock(lockFD, LOCK_UN);
    close(lockFD);

    String localCertPem = {};
    String localKeyPem = {};
    if (prodigyGenerateTransportNodeCertificateEd25519(
            rootCertPem,
            rootKeyPem,
            state.uuid,
            {},
            localCertPem,
            localKeyPem,
            &failure) == false)
    {
      return false;
    }

    state.transportTLS.generation = 1;
    state.transportTLS.clusterRootCertPem = rootCertPem;
    if (effectiveBootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain || persistentBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain)
    {
      state.transportTLS.clusterRootKeyPem = rootKeyPem;
    }
    state.transportTLS.localCertPem = localCertPem;
    state.transportTLS.localKeyPem = localKeyPem;
    haveLocalState = true;
    return true;
  };

  const uint32_t startupClusterNodeCount =
      prodigyResolveStartupClusterNodeCount(persistentBootState, effectiveBootstrapConfig);
  const bool startupRequiresTransportTLS =
      !state.transportCredentials.enabled && prodigyStartupRequiresTransportTLS(persistentBootState, effectiveBootstrapConfig);

  if (state.transportTLSConfigured() == false && startupRequiresTransportTLS)
  {
    if (configureSharedDevTransportTLS())
    {
      // Shared dev bootstrap material is only used in isolated harness flows.
    }
    else if (failure.size() > 0)
    {
      return false;
    }
  }

  if (!state.transportCredentials.enabled && state.transportTLSConfigured() == false &&
      persistentBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain && startupClusterNodeCount <= 1)
  {
    String rootCertPem = {};
    String rootKeyPem = {};
    if (prodigyGenerateTransportRootCertificateEd25519(rootCertPem, rootKeyPem, &failure) == false)
    {
      return false;
    }

    Vector<String> addresses;
    String localCertPem = {};
    String localKeyPem = {};
    if (prodigyGenerateTransportNodeCertificateEd25519(rootCertPem, rootKeyPem, state.uuid, addresses, localCertPem, localKeyPem, &failure) == false)
    {
      return false;
    }

    state.transportTLS.generation = 1;
    state.transportTLS.clusterRootCertPem = rootCertPem;
    state.transportTLS.clusterRootKeyPem = rootKeyPem;
    state.transportTLS.localCertPem = localCertPem;
    state.transportTLS.localKeyPem = localKeyPem;
    haveLocalState = true;
  }

  if (haveLocalState && persistentStateStore.saveLocalBrainState(state, &failure) == false)
  {
    return false;
  }

  if (state.transportTLSConfigured())
  {
    ProdigyTransportTLSBootstrap bootstrap = {};
    prodigyBuildTransportTLSBootstrap(state, bootstrap);
    if (ProdigyTransportTLSRuntime::configure(bootstrap, &failure) == false)
    {
      return false;
    }
  }
  else if (startupRequiresTransportTLS)
  {
    failure.assign("transport tls state required for multi-node cluster startup"_ctv);
    return false;
  }

  persistentLocalBrainState = state;
  return true;
}

static bool prodigyClaimPersistentLocalClusterOwnership(uint128_t clusterUUID, String& failure)
{
  failure.clear();
  if (!livePersistentWriter.expired())
  { failure.assign("live local ownership requires mutation persistence"_ctv); return false; }

  ProdigyPersistentLocalBrainState updatedState = persistentLocalBrainState;
  bool changed = false;
  if (prodigyEnsureLocalBrainOwnedByCluster(updatedState, clusterUUID, &changed, &failure) == false)
  {
    return false;
  }

  if (changed == false)
  {
    return true;
  }

  if (persistentStateStore.saveLocalBrainState(updatedState, &failure) == false)
  {
    return false;
  }

  persistentLocalBrainState = updatedState;
  return true;
}

// Run before the Brain constructor normalizes old application ID cursors.
// A torn snapshot/boot pair must be reconciled before the voter can reply.
static bool initializeAuthorityEnrollment(uint32_t requestedTimeout, String& failure)
{
  const auto& prior = persistedBrainSnapshot.authorityEnrollment;
  if (!requestedTimeout && prior.phase == ProdigyAuthorityEnrollment::Phase::inactive) return true;
  auto marker = prior;
  if (!havePersistedBrainSnapshot || effectiveBootstrapConfig.nodeRole != ProdigyBootstrapNodeRole::brain ||
      persistentBootState.bootstrapConfig.nodeRole != ProdigyBootstrapNodeRole::brain ||
      persistentLocalBrainState.ownerClusterUUID != persistedBrainSnapshot.brainConfig.clusterUUID ||
      !prodigyStartAuthorityEnrollment(marker, persistedBrainSnapshot.masterAuthority, persistedBrainSnapshot.topology,
          persistentLocalBrainState.ownerClusterUUID, persistentLocalBrainState.uuid, requestedTimeout,
          persistentLocalBrainState.transportCredentials.enabled))
  {
    failure.assign("authority enrollment requires matching durable Brain identity, voters, timeout and application IDs"_ctv);
    return false;
  }
  // The stored snapshot already proves its half of the commit on resume.
  // Complete the boot write without rebuilding the metric checkpoint.
  if (prior == marker) return persistentStateStore.saveBootState(persistentBootState, &failure);
  auto snapshot = persistedBrainSnapshot;
  snapshot.authorityEnrollment = std::move(marker);
  return prodigyCommitBrainSnapshot(persistentStateStore, std::move(snapshot), persistentBootState,
      persistedBrainSnapshot, persistentBootState, havePersistedBrainSnapshot, failure) ==
      ProdigyBrainSnapshotCommitResult::snapshotAndBootStateCommitted;
}

class ProdigyBrain : public Brain {
  ProdigyHostControlNetwork& hostControlNetwork;
  std::shared_ptr<ProdigyPersistentStateWriter> persistentWriter;
  // A submitted authoritative topology has not received its durable receipt
  // yet, so loadAuthoritativeClusterTopology must not expose it.  Ordinary
  // full snapshots submitted behind it must nevertheless retain it: the
  // worker commits FIFO while cache replacement happens later on the Ring.
  bool haveAdmittedAuthoritativeTopology = false;
  ClusterTopology admittedAuthoritativeTopology = {};
  std::shared_ptr<Vector<PersistenceCompletion>> admittedAuthoritativeTopologyWaiters = {};
  RuntimeAwareBrainIaaS *runtimeAwareIaaS = nullptr;
  bool runtimePersistenceStarted = false;
  // Fire-and-forget ordinary snapshots may be superseded while ArtifactIO is
  // full. Keep one retry request; its eventual submission rebuilds the latest
  // runtime state instead of retaining every rejected snapshot.
  bool ordinaryRuntimeSnapshotBackpressureRetryQueued = false;
#ifdef PRODIGY_RUNTIME_PERSISTENCE_UNIT
  uint32_t persistentSnapshotBuildCount = 0;
#endif
#if PRODIGY_DEBUG
  ProdigyArtifactIO::Admission lastUpdateSelfAdmission = ProdigyArtifactIO::Admission::submissionRejected;
  uint64_t lastUpdateSelfAdmissionBytes = 0;
  uint64_t lastUpdateSelfAdmissionRetainedBytes = 0;
  uint32_t lastUpdateSelfAdmissionJobs = 0;
#endif
  struct ExecPersistenceState { bool prepared = false, durable = false, closed = false; String failure; };
  std::shared_ptr<ExecPersistenceState> execPersistence = std::make_shared<ExecPersistenceState>();

  const ProdigyTransportCredentialEnrollmentOperation *localTerminalBrainCredentialRevocation() const override
  {
    const auto& operation = persistentLocalBrainState.transportCredentialLifecycleProjection.operation;
    if (operation.lifecycleKind != ProdigyTransportCredentialLifecycleKind::revoke ||
        operation.predecessor.role != ProdigyTransportCredentialNodeRole::brain ||
        operation.predecessor.nodeUUID != persistentLocalBrainState.uuid ||
        !prodigyLocalBrainTransportCredentialRevoked(persistentLocalBrainState)) return nullptr;
    return &operation;
  }

  static uint64_t retainedBytesForSnapshot(ProdigyPersistentBrainSnapshot& snapshot,
                                           ProdigyPersistentBootState& bootState)
  {
    const uint64_t snapshotBytes = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
    const uint64_t bootStateBytes = ProdigyPersistentStateWriter::retainedBytesFor(bootState);
    if (!snapshotBytes || !bootStateBytes || snapshotBytes > ProdigyPersistentStateWriter::maximumRetainedBytes - bootStateBytes)
      return 0;
    return snapshotBytes + bootStateBytes;
  }

  bool ensurePersistentWriter()
  {
    if (persistentWriter) return true;
    if (auto shared = livePersistentWriter.lock())
    {
      persistentWriter = std::move(shared);
      return true;
    }
    if (!ensureArtifactIO()) return false;
    persistentWriter = std::make_shared<ProdigyPersistentStateWriter>(persistentStateStore, *artifactIO);
    livePersistentWriter = persistentWriter;
    if (runtimeAwareIaaS)
    {
      runtimeAwareIaaS->setAsyncBootStatePersistence(prodigySubmitLiveBootState);
    }
    if (liveRuntimeAwareNeuronIaaS)
      liveRuntimeAwareNeuronIaaS->setAsyncBootStatePersistence(prodigySubmitLiveBootState);
    return true;
  }

  ProdigyPersistentBootState buildPersistentBootState(const ProdigyPersistentBrainSnapshot& snapshot) const
  {
    ProdigyPersistentBootState bootState = persistentBootState;
    bootState.bootstrapConfig = effectiveBootstrapConfig;
    bootState.bootstrapSshUser = snapshot.brainConfig.bootstrapSshUser;
    bootState.bootstrapSshKeyPackage = snapshot.brainConfig.bootstrapSshKeyPackage;
    bootState.bootstrapSshHostKeyPackage = snapshot.brainConfig.bootstrapSshHostKeyPackage;
    bootState.bootstrapSshPrivateKeyPath = snapshot.brainConfig.bootstrapSshPrivateKeyPath;
    if (haveAdmittedAuthoritativeTopology || snapshot.topology.version != 0 || !snapshot.brainPeers.empty())
      bootState.bootstrapConfig.bootstrapPeers = snapshot.brainPeers;
    bootState.runtimeEnvironment = snapshot.brainConfig.runtimeEnvironment.configured() ?
        snapshot.brainConfig.runtimeEnvironment : persistentBootState.runtimeEnvironment;
    bootState.initialTopology = {};
    return bootState;
  }

public:

  bool claimLocalClusterOwnership(uint128_t clusterUUID, String *failure = nullptr) override
  {
    // Live callers must use the asynchronous hook below. This compatibility
    // path remains only for startup before the writer is enabled.
    if (persistentWriter || !livePersistentWriter.expired())
    {
      if (failure) failure->assign("live cluster ownership requires async persistence"_ctv);
      return false;
    }
    String localFailure = {};
    bool claimed = prodigyClaimPersistentLocalClusterOwnership(clusterUUID, localFailure);
    if (failure)
    {
      *failure = localFailure;
    }

    return claimed;
  }

  bool usesAsyncMasterAuthorityPersistence() const override { return true; }

  bool deferUpdateSelfPersistenceBackpressureContinuation(std::function<void(bool)> continuation) override
  {
    if (!continuation || !ensurePersistentWriter()) return false;
    return persistentWriter->whenAdmissionMayChange(std::move(continuation));
  }

  UpdateSelfPersistenceAdmission claimLocalClusterOwnershipAsync(
      uint128_t clusterUUID, PersistenceCompletion completion) override
  {
    ProdigyPersistentLocalBrainState candidate = persistentLocalBrainState;
    String failure;
    bool changed = false;
    if (!prodigyEnsureLocalBrainOwnedByCluster(candidate, clusterUUID, &changed, &failure))
      return UpdateSelfPersistenceAdmission::rejected;
    if (!changed)
    {
      if (completion) completion(true);
      return UpdateSelfPersistenceAdmission::admitted;
    }
    if (!ensurePersistentWriter()) return UpdateSelfPersistenceAdmission::rejected;
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    const ProdigyArtifactIO::Admission admission =
        persistentWriter->submitLocalBrainMutationWithAdmission(persistentLocalBrainState,
        [clusterUUID](auto& latest, String& failure) {
          return prodigyEnsureLocalBrainOwnedByCluster(latest, clusterUUID, nullptr, &failure);
        },
        [lifetime, completion = std::move(completion)](auto&& result) mutable {
          if (!lifetime.expired() && completion) completion(result.durable);
        });
    if (admission == ProdigyArtifactIO::Admission::admitted)
      return UpdateSelfPersistenceAdmission::admitted;
    if (admission == ProdigyArtifactIO::Admission::jobCapacity ||
        admission == ProdigyArtifactIO::Admission::byteCapacity)
      return UpdateSelfPersistenceAdmission::backpressured;
    return UpdateSelfPersistenceAdmission::rejected;
  }

  bool applyPersistedTransportTLSAuthority(void)
  {
    if (persistentWriter || !livePersistentWriter.expired()) return false;
    const ProdigyTransportTLSAuthority& authority = masterAuthorityRuntimeState.transportTLSAuthority;
    if (authority.canMintForCluster() == false)
    {
      return true;
    }

    ProdigyTransportTLSAuthority currentAuthority = {};
    prodigyBuildTransportTLSAuthority(persistentLocalBrainState, currentAuthority);
    bool localMatchesAuthority =
        currentAuthority == authority && persistentLocalBrainState.transportTLS.localCertPem.size() > 0 && persistentLocalBrainState.transportTLS.localKeyPem.size() > 0;
    if (localMatchesAuthority)
    {
      return true;
    }

    ProdigyPersistentLocalBrainState updatedLocalState = persistentLocalBrainState;
    String failure;
    if (prodigyApplyTransportTLSAuthorityToLocalState(updatedLocalState, authority, &failure) == false)
    {
      basics_log("ProdigyBrain transport tls authority apply failed: %s\n", failure.c_str());
      return false;
    }

    if (persistentStateStore.saveLocalBrainState(updatedLocalState, &failure) == false)
    {
      basics_log("ProdigyBrain local brain state persist failed: %s\n", failure.c_str());
      return false;
    }

    ProdigyTransportTLSBootstrap bootstrap = {};
    prodigyBuildTransportTLSBootstrap(updatedLocalState, bootstrap);
    if (ProdigyTransportTLSRuntime::configure(bootstrap, &failure) == false)
    {
      basics_log("ProdigyBrain transport tls runtime configure failed: %s\n", failure.c_str());
      return false;
    }

    persistentLocalBrainState = updatedLocalState;
    return true;
  }

  void applyPersistedTransportTLSAuthorityAsync(PersistenceCompletion completion)
  {
    const ProdigyTransportTLSAuthority authority = masterAuthorityRuntimeState.transportTLSAuthority;
    if (!authority.canMintForCluster()) { if (completion) completion(true); return; }
    ProdigyTransportTLSAuthority current = {};
    prodigyBuildTransportTLSAuthority(persistentLocalBrainState, current);
    if (current == authority && persistentLocalBrainState.transportTLS.localCertPem.size() &&
        persistentLocalBrainState.transportTLS.localKeyPem.size()) { if (completion) completion(true); return; }
    if (!ensurePersistentWriter()) { if (completion) completion(false); return; }
    auto callback = std::make_shared<PersistenceCompletion>(std::move(completion));
    const uint64_t epoch = masterAuthorityEpoch;
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    const bool admitted = persistentWriter->submitLocalBrainMutation(persistentLocalBrainState,
        [authority](auto& latest, String& failure) { return prodigyApplyTransportTLSAuthorityToLocalState(latest, authority, &failure); },
        [this, epoch, authority, callback, lifetime](auto&& result) mutable {
          if (lifetime.expired()) return;
          if (!result.durable || masterAuthorityEpoch != epoch ||
              !(masterAuthorityRuntimeState.transportTLSAuthority == authority))
          { if (*callback) (*callback)(false); return; }
          String failure;
          ProdigyTransportTLSBootstrap bootstrap = {};
          prodigyBuildTransportTLSBootstrap(persistentLocalBrainState, bootstrap);
          const bool configured = ProdigyTransportTLSRuntime::configure(bootstrap, &failure);
          if (!configured) basics_log("ProdigyBrain transport tls runtime configure failed after durable state: %s\n", failure.c_str());
          if (*callback) (*callback)(configured);
        });
    if (!admitted && *callback) (*callback)(false);
  }

  ProdigyPersistentBrainSnapshot buildPersistentBrainSnapshot(
      const ClusterTopology *topologyOverride = nullptr,
      const BrainConfig *brainConfigOverride = nullptr)
  {
#ifdef PRODIGY_RUNTIME_PERSISTENCE_UNIT
    ++persistentSnapshotBuildCount;
#endif
    prodigyRuntimeTrace(
        "prodigy persist snapshot-build-begin topologyOverride=%d havePersistedBrainSnapshot=%d bootTopology=%zu machines=%zu brains=%zu\n",
        int(topologyOverride != nullptr),
        int(havePersistedBrainSnapshot),
        size_t(persistentBootState.initialTopology.machines.size()),
        size_t(machines.size()),
        size_t(brains.size()));

    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.authorityEnrollment = authorityEnrollment;
    snapshot.brainConfig = brainConfigOverride != nullptr ? *brainConfigOverride : brainConfig;
    if (topologyOverride)
    {
      snapshot.topology = *topologyOverride;
    }
    else
    {
      const ClusterTopology *authoritativeTopology = haveAdmittedAuthoritativeTopology
          ? &admittedAuthoritativeTopology
          : ((havePersistedBrainSnapshot &&
              (persistedBrainSnapshot.topology.version != 0 || persistedBrainSnapshot.topology.machines.empty() == false))
                 ? &persistedBrainSnapshot.topology
                 : (persistentBootState.initialTopology.machines.empty() == false
                        ? &persistentBootState.initialTopology
                        : nullptr));

      if (authoritativeTopology != nullptr)
      {
        snapshot.topology = *authoritativeTopology;
      }
      else
      {
        ClusterTopology emptyTopology = {};
        snapshot.topology = prodigyCaptureClusterTopology(*this, emptyTopology);
      }
    }

    prodigyNormalizeClusterTopologyOwnedResources(
        snapshot.topology, snapshot.brainConfig.machineReservedResources);
    prodigyStripMachineHardwareCapturesFromClusterTopology(snapshot.topology);

    capturePersistentMasterAuthorityPackage(snapshot.masterAuthority);
    snapshot.metricCapture = metrics.captureSnapshot();

    if (snapshot.topology.machines.empty() == false)
    {
      prodigyAppendClusterTopologyBrainPeers(snapshot.brainPeers, snapshot.topology);
    }
    else
    {
      Vector<ProdigyBootstrapConfig::BootstrapPeer> peers;
      if (thisNeuron)
      {
        ProdigyBootstrapConfig::BootstrapPeer localPeer = {};
        localPeer.isBrain = true;
        ClusterMachinePeerAddress candidate = {};
        if (localBrainPeerAddress.isNull() == false)
        {
          if (localBrainPeerAddressText.size() > 0)
          {
            candidate.address.assign(localBrainPeerAddressText);
          }
          else
          {
            (void)ClusterMachine::renderIPAddressLiteral(localBrainPeerAddress, candidate.address);
          }
        }
        else
        {
          IPAddress selfAddress = {};
          selfAddress.v4 = thisNeuron->private4.v4;
          selfAddress.is6 = false;
          (void)ClusterMachine::renderIPAddressLiteral(selfAddress, candidate.address);
        }

        prodigyAppendUniqueClusterMachinePeerAddress(localPeer.addresses, candidate);
        prodigyAppendUniqueBootstrapPeer(peers, localPeer);
      }

      for (BrainView *brain : brains)
      {
        if (brain == nullptr)
        {
          continue;
        }

        ProdigyBootstrapConfig::BootstrapPeer peer = {};
        peer.isBrain = true;
        for (const ClusterMachinePeerAddress& candidate : brain->peerAddresses)
        {
          prodigyAppendUniqueClusterMachinePeerAddress(peer.addresses, candidate);
        }

        if (peer.addresses.empty())
        {
          ClusterMachinePeerAddress candidate = {};
          if (brain->peerAddressText.size() > 0)
          {
            candidate.address.assign(brain->peerAddressText);
          }
          else if (ClusterMachine::renderIPAddressLiteral(brain->peerAddress, candidate.address) == false && brain->private4 != 0)
          {
            IPAddress fallback = {};
            fallback.v4 = brain->private4;
            fallback.is6 = false;
            (void)ClusterMachine::renderIPAddressLiteral(fallback, candidate.address);
          }

          prodigyAppendUniqueClusterMachinePeerAddress(peer.addresses, candidate);
        }

        prodigyAppendUniqueBootstrapPeer(peers, peer);
      }

      std::sort(peers.begin(), peers.end(), prodigyBootstrapPeerComesBefore);
      snapshot.brainPeers = peers;
    }

    prodigyRuntimeTrace(
        "prodigy persist snapshot-build-end topologyMachines=%zu brainPeers=%zu metricSamples=%zu\n",
        size_t(snapshot.topology.machines.size()),
        size_t(snapshot.brainPeers.size()),
        size_t(snapshot.metricCapture->sampleCount()));
    return snapshot;
  }

  bool persistBrainSnapshot(ProdigyPersistentBrainSnapshot snapshot)
  {
    // A live Ring caller cannot synchronously wait for ArtifactIO. Retain
    // startup-only use until all legacy bool contracts have been removed.
    if (persistentWriter) return false;
    prodigyRuntimeTrace(
        "prodigy persist brain-snapshot-begin topologyMachines=%zu brainPeers=%zu\n",
        size_t(snapshot.topology.machines.size()),
        size_t(snapshot.brainPeers.size()));
    prodigyDeriveBrainPeersFromSnapshot(snapshot.brainPeers, snapshot);

    ProdigyPersistentBootState bootState = persistentBootState;
    bootState.bootstrapConfig = effectiveBootstrapConfig;
    bootState.bootstrapSshUser = brainConfig.bootstrapSshUser;
    bootState.bootstrapSshKeyPackage = brainConfig.bootstrapSshKeyPackage;
    bootState.bootstrapSshHostKeyPackage = brainConfig.bootstrapSshHostKeyPackage;
    bootState.bootstrapSshPrivateKeyPath = brainConfig.bootstrapSshPrivateKeyPath;
    if (snapshot.brainPeers.empty() == false)
    {
      bootState.bootstrapConfig.bootstrapPeers = snapshot.brainPeers;
    }
    bootState.runtimeEnvironment = brainConfig.runtimeEnvironment.configured()
                                       ? brainConfig.runtimeEnvironment
                                       : persistentBootState.runtimeEnvironment;
    bootState.initialTopology = {};

    String failure;
    const ProdigyBrainSnapshotCommitResult result = prodigyCommitBrainSnapshot(
        persistentStateStore,
        std::move(snapshot),
        std::move(bootState),
        persistedBrainSnapshot,
        persistentBootState,
        havePersistedBrainSnapshot,
        failure);
    if (result == ProdigyBrainSnapshotCommitResult::snapshotFailed)
    {
      basics_log("ProdigyBrain brain-snapshot persist failed: %s\n", failure.c_str());
      return false;
    }
    if (result == ProdigyBrainSnapshotCommitResult::snapshotCommittedBootStateFailed)
    {
      basics_log("ProdigyBrain boot-state follow-up persist failed: %s\n", failure.c_str());
    }
    prodigyRuntimeTrace(
        "prodigy persist brain-snapshot-end storedPeers=%zu bootPeers=%zu\n",
        size_t(persistedBrainSnapshot.brainPeers.size()),
        size_t(persistentBootState.bootstrapConfig.bootstrapPeers.size()));
    return true;
  }

  RuntimePersistenceResult applySnapshotReceipt(
      ProdigyPersistentStateWriter::Result& result,
      ProdigyPersistentBrainSnapshot&& written, ProdigyPersistentBootState&& writtenBootState)
  {
    const auto outcome = result.snapshotCommitResult();
    if (outcome == ProdigyBrainSnapshotCommitResult::snapshotFailed)
    {
      std::fprintf(stderr, "ProdigyBrain snapshot persistence failed: %s\n", result.failure.c_str());
      return RuntimePersistenceResult::failed;
    }
    prodigyReplaceCachedBrainSnapshot(persistedBrainSnapshot, std::move(written));
    havePersistedBrainSnapshot = true;
    if (outcome == ProdigyBrainSnapshotCommitResult::snapshotAndBootStateCommitted)
    {
      persistentBootState = std::move(writtenBootState);
      return RuntimePersistenceResult::durable;
    }

    basics_log("ProdigyBrain candidate snapshot committed but boot-state follow-up failed: %s\n", result.failure.c_str());
    // The writer has already fenced later writes. Withdraw before any
    // continuation can act on this receipt. Withdrawal can retire this Brain.
    const bool bounded = authorityCommitTimeoutMs != 0 || authorityEnrollmentPending();
    fenceUnconfirmedSnapshot();
    return bounded ? RuntimePersistenceResult::indeterminate : RuntimePersistenceResult::failed;
  }

  static RuntimePersistenceCompletion requireConfirmedSnapshot(PersistenceCompletion completion)
  {
    if (!completion) return {};
    return [completion = std::move(completion)](RuntimePersistenceResult result) {
      completion(result == RuntimePersistenceResult::durable);
    };
  }

  static UpdateSelfPersistenceAdmission applicationIDSnapshotAdmission(
      const ProdigyPersistentMasterAuthorityPackage& next,
      const ProdigyPersistentMasterAuthorityPackage *durable, bool competing)
  {
    // Worker commits are FIFO, but live indexes change only on the Ring
    // receipt. A later detached snapshot must not carry the old projection.
    if (competing) return UpdateSelfPersistenceAdmission::backpressured;
    if (!prodigyInitialConditionalCohortsValid(next.runtimeState, next.servingRuntimeStates))
      return UpdateSelfPersistenceAdmission::rejected;
    if (!durable) return UpdateSelfPersistenceAdmission::admitted;

    // A confirmed candidate can lose its peer or epoch before live apply.
    // Keep the cached receipt as the floor until a projection reconciles it.
    if (next.runtimeState.generation < durable->runtimeState.generation ||
        next.nextReservableApplicationID < durable->nextReservableApplicationID ||
        !machineBudgetReceiptsPreserved(durable->runtimeState, next.runtimeState) ||
        !prodigyDeploymentVersionReservationsPreserved(durable->runtimeState.deploymentVersionReservations,
                                                      next.runtimeState.deploymentVersionReservations))
      return UpdateSelfPersistenceAdmission::rejected;
    for (const auto& [id, name] : durable->reservedApplicationNamesByID)
    {
      auto it = next.reservedApplicationNamesByID.find(id);
      if (it == next.reservedApplicationNamesByID.end() || !it->second.equals(name))
        return UpdateSelfPersistenceAdmission::rejected;
    }
    for (const auto& [name, id] : durable->reservedApplicationIDsByName)
    {
      auto it = next.reservedApplicationIDsByName.find(name);
      if (it == next.reservedApplicationIDsByName.end() || it->second != id)
        return UpdateSelfPersistenceAdmission::rejected;
    }
    return UpdateSelfPersistenceAdmission::admitted;
  }

  bool applicationIDCandidatePending() const
  {
    return pendingReplicatedMasterAuthorityTransition &&
           pendingReplicatedMasterAuthorityTransition->prepared.applicationIDs.cursor;
  }

  UpdateSelfPersistenceAdmission snapshotProjectionAdmission(
      const ProdigyPersistentBrainSnapshot& snapshot, bool applicationIDCandidate = false) const
  {
    if (authorityEnrollmentPending())
    {
      // Keep the local history frozen until its own two-record receipt.
      if (!enrollmentWritePending || snapshot.authorityEnrollment == authorityEnrollment)
        return UpdateSelfPersistenceAdmission::backpressured;
    }
    else if (!authorityCommitTimeoutMs) return UpdateSelfPersistenceAdmission::admitted;
    return applicationIDSnapshotAdmission(snapshot.masterAuthority,
        havePersistedBrainSnapshot ? &persistedBrainSnapshot.masterAuthority : nullptr,
        !applicationIDCandidate && applicationIDCandidatePending());
  }

  UpdateSelfPersistenceAdmission submitPersistentBrainSnapshotCandidate(
      ProdigyPersistentBrainSnapshot snapshot, RuntimePersistenceCompletion completion,
      bool applicationIDCandidate = false)
  {
    const auto projection = snapshotProjectionAdmission(snapshot, applicationIDCandidate);
    if (projection != UpdateSelfPersistenceAdmission::admitted) return projection;
    prodigyDeriveBrainPeersFromSnapshot(snapshot.brainPeers, snapshot);
    ProdigyPersistentBootState bootState = buildPersistentBootState(snapshot);
    const uint64_t retainedBytes = retainedBytesForSnapshot(snapshot, bootState);
    if (!retainedBytes || !ensurePersistentWriter())
    {
      return UpdateSelfPersistenceAdmission::rejected;
    }
    const ProdigyArtifactIO::Admission admission = persistentWriter->admission(retainedBytes);
    if (admission == ProdigyArtifactIO::Admission::jobCapacity ||
        admission == ProdigyArtifactIO::Admission::byteCapacity)
    {
      return UpdateSelfPersistenceAdmission::backpressured;
    }
    if (admission != ProdigyArtifactIO::Admission::admitted)
    {
      return UpdateSelfPersistenceAdmission::rejected;
    }
    // The writer detaches the records once and hands them back on its Ring
    // completion; no second whole-snapshot copy is made here.
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    const bool admitted = persistentWriter->submitSnapshotReturningRecords(
        std::move(snapshot), std::move(bootState), retainedBytes,
        [this, completion = std::move(completion), lifetime](auto&& result, ProdigyPersistentBrainSnapshot&& written,
                                                            ProdigyPersistentBootState&& writtenBootState) mutable {
          if (lifetime.expired()) return;
          const auto outcome = applySnapshotReceipt(result, std::move(written), std::move(writtenBootState));
          if (!lifetime.expired() && completion) completion(outcome);
        });
    return admitted ? UpdateSelfPersistenceAdmission::admitted
                    : UpdateSelfPersistenceAdmission::rejected;
  }

  UpdateSelfPersistenceAdmission persistReplicatedDeploymentPlanCandidate(
      const DeploymentPlan& plan, PersistenceCompletion completion) override
  {
    ProdigyPersistentBrainSnapshot snapshot = buildPersistentBrainSnapshot();
    snapshot.masterAuthority.deploymentPlans.insert_or_assign(plan.config.deploymentID(), plan);
    return submitPersistentBrainSnapshotCandidate(std::move(snapshot), requireConfirmedSnapshot(std::move(completion)));
  }

  bool persistMasterAuthorityTransitionCandidate(
      const ProdigyMasterAuthorityStateTransition& candidate, PersistenceCompletion completion) override
  {
    if (candidate.version == 12)
    {
      if (!authorityCommitTimeoutMs || !candidate.applicationIDs.cursor ||
          !canInstallApplicationIDFrontier(candidate.applicationIDs)) return false;
    }
    else if (candidate.applicationIDs.cursor || !candidate.applicationIDs.entries.empty()) return false;

    ProdigyPersistentBrainSnapshot snapshot = buildPersistentBrainSnapshot(nullptr, &candidate.brainConfig);
    prodigyProjectMasterAuthorityCandidate(snapshot, candidate);
    return submitPersistentBrainSnapshotCandidate(std::move(snapshot), requireConfirmedSnapshot(std::move(completion)),
                                                  candidate.version == 12) == UpdateSelfPersistenceAdmission::admitted;
  }

  void respinApplication(ApplicationDeployment *deployment) override
  {
    Brain::respinApplication(deployment);
  }

  void pushSpinApplicationProgressToMothership(ApplicationDeployment *deployment, const String& message) override
  {
    Brain::pushSpinApplicationProgressToMothership(deployment, message);
  }

  void spinApplicationFailed(ApplicationDeployment *deployment, const String& message) override
  {
    Brain::spinApplicationFailed(deployment, message);
  }

  void spinApplicationFin(ApplicationDeployment *deployment) override
  {
    Brain::spinApplicationFin(deployment);
  }

  void onMasterAuthorityRuntimeStateApplied(void) override
  {
    applyPersistedTransportTLSAuthorityAsync({});
  }

  const ProdigyAuthorityEnrollment *committedAuthorityEnrollment() const override
  {
    return havePersistedBrainSnapshot ? &persistedBrainSnapshot.authorityEnrollment : nullptr;
  }

  bool persistAuthorityEnrollment(const ProdigyAuthorityEnrollment& next,
      const ProdigyApplicationIDFrontier& proposal, PersistenceCompletion completion) override
  {
    if (!enrollmentWritePending || !authorityEnrollmentPending() || !havePersistedBrainSnapshot ||
        persistedBrainSnapshot.authorityEnrollment != authorityEnrollment || haveAdmittedAuthoritativeTopology ||
        !ensurePersistentWriter() || persistentWriter->hasPending() || !canInstallApplicationIDFrontier(proposal) ||
        !prodigyEnrollmentHistoryValid(next, proposal, next.generation)) return false;
    auto snapshot = persistedBrainSnapshot;
    prodigyProjectAuthorityEnrollment(snapshot, next, proposal);
    return submitPersistentBrainSnapshotCandidate(std::move(snapshot),
        requireConfirmedSnapshot(std::move(completion)), true) == UpdateSelfPersistenceAdmission::admitted;
  }

  const ProdigyPersistentMasterAuthorityPackage *committedWorkerTransitionPackage(void) const override
  {
    return havePersistedBrainSnapshot ? &persistedBrainSnapshot.masterAuthority : nullptr;
  }

  bool persistLocalRuntimeState(void) override
  {
    // Bootstrap supersession commits during construction, before the live
    // writer exists. After activation every Ring caller must use the receipt
    // API below so no synchronous store access can reappear in production.
    if (runtimePersistenceStarted) return false;
    return persistBrainSnapshot(buildPersistentBrainSnapshot());
  }

  UpdateSelfPersistenceAdmission updateSelfPersistenceAdmission(void) override
  {
    ProdigyPersistentBrainSnapshot snapshot = buildPersistentBrainSnapshot();
    const auto projection = snapshotProjectionAdmission(snapshot);
    if (projection != UpdateSelfPersistenceAdmission::admitted) return projection;
    prodigyDeriveBrainPeersFromSnapshot(snapshot.brainPeers, snapshot);
    ProdigyPersistentBootState bootState = buildPersistentBootState(snapshot);
    const uint64_t retainedBytes = retainedBytesForSnapshot(snapshot, bootState);
    if (!retainedBytes || !ensurePersistentWriter())
    {
      std::fprintf(stderr, "ProdigyBrain snapshot admission rejected: %s\n",
                   !retainedBytes ? "snapshot accounting exceeded its bound" : "persistent writer unavailable");
      std::fflush(stderr);
      return UpdateSelfPersistenceAdmission::rejected;
    }
#if PRODIGY_DEBUG
    // The release path must retain the writer's established admission owner
    // without reading diagnostic accounting or consulting the trace gate.
    const ProdigyArtifactIO::AdmissionState state = persistentWriter->admissionState(retainedBytes);
    const ProdigyArtifactIO::Admission admission = state.admission;
    if (admission != lastUpdateSelfAdmission || state.requestedBytes != lastUpdateSelfAdmissionBytes ||
        state.retainedBytes != lastUpdateSelfAdmissionRetainedBytes || state.retainedJobs != lastUpdateSelfAdmissionJobs)
    {
      prodigyRuntimeTrace("updateProdigy persistence admission=%s requestedBytes=%llu retainedBytes=%llu retainedJobs=%u writerPending=%u\n",
                          prodigyArtifactIOAdmissionName(admission),
                          static_cast<unsigned long long>(state.requestedBytes),
                          static_cast<unsigned long long>(state.retainedBytes), unsigned(state.retainedJobs),
                          unsigned(persistentWriter->hasPending()));
      lastUpdateSelfAdmission = admission;
      lastUpdateSelfAdmissionBytes = state.requestedBytes;
      lastUpdateSelfAdmissionRetainedBytes = state.retainedBytes;
      lastUpdateSelfAdmissionJobs = state.retainedJobs;
    }
#else
    const ProdigyArtifactIO::Admission admission = persistentWriter->admission(retainedBytes);
#endif
    if (admission == ProdigyArtifactIO::Admission::admitted)
    {
      return UpdateSelfPersistenceAdmission::admitted;
    }
    if (admission == ProdigyArtifactIO::Admission::byteCapacity ||
        admission == ProdigyArtifactIO::Admission::jobCapacity)
    {
      return UpdateSelfPersistenceAdmission::backpressured;
    }
    std::fprintf(stderr, "ProdigyBrain snapshot admission rejected: admission=%s retainedBytes=%llu\n",
                 prodigyArtifactIOAdmissionName(admission), static_cast<unsigned long long>(retainedBytes));
    std::fflush(stderr);
    return UpdateSelfPersistenceAdmission::rejected;
  }

  // A completion is a durable receipt. A writer that is merely busy is not a
  // failure: the write waits for capacity through the shared bounded owner
  // and completes false only if it is refused, fails, is unconfirmed, or the
  // writer stalls. Owners that run their own retry use
  // persistLocalRuntimeStateWithResultAsync and see backpressured directly.
  void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
  {
    if (!completion)
    {
      persistLocalRuntimeStateWithResultAsync({});
      return;
    }
    persistLocalRuntimeStateWaitingForCapacity(0, std::move(completion));
  }

  void persistLocalRuntimeStateWaitingForCapacity(int64_t firstRefusalMs, PersistenceCompletion completion)
  {
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    persistLocalRuntimeStateWithResultAsync([this, lifetime, firstRefusalMs,
                                            completion = std::move(completion)](RuntimePersistenceResult result) mutable {
      if (result == RuntimePersistenceResult::backpressured && !lifetime.expired())
      {
        auto shared = std::make_shared<PersistenceCompletion>(std::move(completion));
        const int64_t first = firstRefusalMs ? firstRefusalMs : Time::msSinceBoot();
        if (waitForPersistenceCapacity(first,
                [this, first, shared] { persistLocalRuntimeStateWaitingForCapacity(first, std::move(*shared)); },
                [this, shared](int64_t waitedMs) {
                  reportStalledPersistence("runtime snapshot", masterAuthorityRuntimeState.generation, waitedMs);
                  (*shared)(false);
                })) return;
        completion = std::move(*shared);
      }
      completion(result == RuntimePersistenceResult::durable);
    });
  }

  void persistLocalRuntimeStateWithResultAsync(RuntimePersistenceCompletion completion) override
  {
    if (authorityEnrollmentPending())
    {
      if (completion) completion(RuntimePersistenceResult::backpressured);
      return;
    }
    if (!ensurePersistentWriter())
    {
      std::fprintf(stderr, "ProdigyBrain snapshot persistence rejected: persistent writer is unavailable\n");
      std::fflush(stderr);
      if (completion) completion(RuntimePersistenceResult::failed);
      return;
    }

    // Avoid capturing stale maps behind an in-flight v12 candidate. Reuse
    // the single ordinary retry below to rebuild after its Ring receipt.
    auto result = UpdateSelfPersistenceAdmission::backpressured;
    if (!(authorityCommitTimeoutMs && applicationIDCandidatePending()) &&
        persistentWriter->admission(1) != ProdigyArtifactIO::Admission::jobCapacity)
    {
      result = submitPersistentBrainSnapshotCandidate(buildPersistentBrainSnapshot(), completion);
    }
    if (result == UpdateSelfPersistenceAdmission::admitted) return;

    if (result == UpdateSelfPersistenceAdmission::rejected)
      std::fprintf(stderr, "ProdigyBrain snapshot persistence rejected by writer\n");
    if (completion)
    {
      // Callers that own a retry (the authority commit owner, the bool
      // receipt path and bundle exec, all through waitForPersistenceCapacity,
      // or a pending ACME lineage import) need to distinguish transient
      // writer backpressure from rejection.
      completion(result == UpdateSelfPersistenceAdmission::backpressured
                     ? RuntimePersistenceResult::backpressured : RuntimePersistenceResult::failed);
      return;
    }
    if (result == UpdateSelfPersistenceAdmission::backpressured &&
        !ordinaryRuntimeSnapshotBackpressureRetryQueued)
    {
      ordinaryRuntimeSnapshotBackpressureRetryQueued = true;
      const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
      if (!deferPersistenceBackpressureContinuation([this, lifetime] {
            if (lifetime.expired()) return;
            ordinaryRuntimeSnapshotBackpressureRetryQueued = false;
            persistLocalRuntimeStateAsync();
          }))
      {
        ordinaryRuntimeSnapshotBackpressureRetryQueued = false;
      }
    }
  }

  bool prepareForBundleExec(String& failure) override
  {
    if (persistentWriter || !livePersistentWriter.expired())
    {
      failure.assign("bundle exec requires receipt-driven persistence drain"_ctv);
      return false;
    }
    if (persistentStateStore.saveLocalBrainState(persistentLocalBrainState, &failure) == false)
    {
      return false;
    }

    persistentStateStore.close();
    failure.clear();
    return true;
  }

  // The final exec persistence is two ordered writes. The writer refuses one
  // synchronously while another local mutation or a full job queue holds its
  // capacity; nothing reached storage, so retry the same write once capacity
  // returns, through the shared bounded capacity wait. An admitted write that
  // fails, any other refusal, or a stalled writer stays terminal.
  bool deferBundleExecPersistence(int64_t firstRefusalMs, std::shared_ptr<ExecPersistenceState> state,
                                  std::function<void(bool, String)> finish, std::function<void()> retry)
  {
    return waitForPersistenceCapacity(firstRefusalMs, std::move(retry), [state, finish](int64_t waitedMs) mutable {
      reportStalledPersistence("bundle exec persistence", 0, waitedMs);
      state->failure.assign("final persistence stalled waiting for snapshot writer capacity"_ctv);
      finish(false, state->failure);
    });
  }

  void persistBundleExecRuntimeSnapshot(std::shared_ptr<ExecPersistenceState> state,
                                        std::function<void(bool, String)> finish, int64_t firstRefusalMs)
  {
    persistLocalRuntimeStateWithResultAsync([this, state, finish, firstRefusalMs](RuntimePersistenceResult result) mutable {
      if (result == RuntimePersistenceResult::durable)
      {
        persistBundleExecLocalState(state, finish, 0);
        return;
      }
      const int64_t first = firstRefusalMs ? firstRefusalMs : Time::msSinceBoot();
      if (result == RuntimePersistenceResult::backpressured &&
          deferBundleExecPersistence(first, state, finish, [this, state, finish, first] {
            persistBundleExecRuntimeSnapshot(state, finish, first);
          })) return;
      if (result == RuntimePersistenceResult::indeterminate)
        state->failure.assign("final runtime snapshot committed but boot state unconfirmed"_ctv);
      else
        state->failure.assign("final runtime snapshot persistence failed"_ctv);
      finish(false, state->failure);
    });
  }

  void persistBundleExecLocalState(std::shared_ptr<ExecPersistenceState> state,
                                   std::function<void(bool, String)> finish, int64_t firstRefusalMs)
  {
    const ProdigyArtifactIO::Admission admission = persistentWriter
        ? persistentWriter->submitLocalBrainMutationWithAdmission(persistentLocalBrainState,
              [](auto&, String&) { return true; },
              [state, finish](auto&& result) mutable {
                state->durable = result.durable;
                state->failure = result.failure;
                finish(state->durable, state->failure);
              })
        : ProdigyArtifactIO::Admission::submissionRejected;
    if (admission == ProdigyArtifactIO::Admission::admitted) return;
    if ((admission == ProdigyArtifactIO::Admission::jobCapacity ||
         admission == ProdigyArtifactIO::Admission::byteCapacity) &&
        deferBundleExecPersistence(firstRefusalMs ? firstRefusalMs : Time::msSinceBoot(), state, finish,
            [this, state, finish, first = firstRefusalMs ? firstRefusalMs : Time::msSinceBoot()] {
              persistBundleExecLocalState(state, finish, first);
            })) return;
    state->failure.assign("final local state persistence admission rejected"_ctv);
    finish(false, state->failure);
  }

  void prepareForBundleExecAsync(std::function<void(bool, String)> completion) override
  {
    auto callback = std::make_shared<std::function<void(bool, String)>>(std::move(completion));
    auto finish = [callback](bool ready, String failure) mutable {
      if (*callback)
      {
        auto completion = std::move(*callback);
        completion(ready, std::move(failure));
      }
    };
    auto persistForExec = [this, finish]() mutable {
      if (execPersistence->prepared)
      {
        finish(execPersistence->durable, execPersistence->failure);
        return;
      }
      execPersistence->prepared = true;
      if (!ensurePersistentWriter())
      {
        execPersistence->failure.assign("persistent writer unavailable for bundle exec"_ctv);
        finish(false, execPersistence->failure);
        return;
      }
      // The update-self continuation may have reset its phase immediately
      // before asking us to exec. Snapshot that live coordinator first: the
      // local-state mutation below only drains its own projection and cannot
      // substitute for a fresh Brain runtime receipt.
      persistBundleExecRuntimeSnapshot(execPersistence, finish, 0);
    };

    if (bundleExecExpectedSHA256.empty())
    {
      persistForExec();
      return;
    }
    if (!ensureArtifactIO())
    {
      finish(false, "bundle exec artifact I/O is unavailable"_ctv);
      return;
    }

    submitStagedBundleDigestForExec(bundleExecExpectedSHA256, std::move(persistForExec), std::move(finish), 0);
  }

  // The staged bundle digest check runs on the artifact worker. A full worker
  // queue refuses the submission before anything runs; that is backpressure,
  // not a failed exec preparation, so wait for a slot and resubmit (bounded).
  // A refused prepare is never retried by anyone else on the coordinator's own
  // exec path, so failing here would strand the rollout on the source build.
  // Each wait ends when the worker releases a job slot, not on a timer; after
  // this many refusals in a row the exec preparation fails with "approved
  // staged bundle digest admission rejected".
  static constexpr uint32_t maximumStagedBundleDigestSlotWaits = 20;

  void submitStagedBundleDigestForExec(String expectedDigest, std::function<void()> persistForExec,
                                       std::function<void(bool, String)> finish, uint32_t slotWaits)
  {
    struct StagedBundleDigest
    {
      bool computed = false;
      String digest = {};
      String failure = {};
    };
    auto stagedDigest = std::make_shared<StagedBundleDigest>();
    const String stagedPath = prodigyStagedBundlePath();
    const bool admitted = artifactIO->submit(0,
        [stagedDigest, stagedPath] {
          stagedDigest->computed = prodigyComputeFileSHA256Hex(
              stagedPath, stagedDigest->digest, &stagedDigest->failure);
        },
        [stagedDigest, expectedDigest, persistForExec, finish] mutable {
          if (stagedDigest->computed == false ||
              stagedDigest->digest.equals(expectedDigest) == false)
          {
            finish(false, "approved staged bundle digest mismatch"_ctv);
            return;
          }
          persistForExec();
        },
        [finish](std::exception_ptr) mutable {
          finish(false, "approved staged bundle digest worker failed"_ctv);
        });
    if (admitted) return;
    if (artifactIO->admission(0) == ProdigyArtifactIO::Admission::jobCapacity &&
        slotWaits < maximumStagedBundleDigestSlotWaits)
    {
      const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
      artifactIO->whenJobSlotAvailable(
          [this, lifetime, expectedDigest, persistForExec, finish, next = slotWaits + 1](bool available) mutable {
            if (lifetime.expired()) return;
            if (!available)
            {
              finish(false, "approved staged bundle digest worker stopped"_ctv);
              return;
            }
            submitStagedBundleDigestForExec(expectedDigest, std::move(persistForExec), std::move(finish), next);
          });
      return;
    }
    finish(false, "approved staged bundle digest admission rejected"_ctv);
  }

  bool quiescePersistenceForBundleExec() override
  {
    if (!execPersistence->prepared || !execPersistence->durable) return false;
    if (execPersistence->closed) return true;
    if (!persistentWriter || !persistentWriter->drainForExec()) return false;
    persistentStateStore.close();
    execPersistence->closed = true;
    return true;
  }

  bool quiesceProcessForBundleExec(void) override
  {
    const bool containerControlsQuiesced = thisNeuron == nullptr ||
                                         thisNeuron->quiesceContainerControlSocketsForBundleExec();
    const bool neuronArtifactsQuiesced = thisNeuron == nullptr || thisNeuron->quiesceArtifactIOForBundleExec();
    const bool retainedPidfdsQuiesced = ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec();
    const bool hostControlQuiesced = hostControlNetwork.shutdown();
    return containerControlsQuiesced && neuronArtifactsQuiesced && retainedPidfdsQuiesced && hostControlQuiesced;
  }

  bool localNeuronStateRefreshMayBypassIgnition(const Machine *machine, bool haveData) const override
  {
    return havePersistedBrainSnapshot && haveData == false && machine != nullptr && machine->isThisMachine;
  }

#ifdef PRODIGY_RUNTIME_PERSISTENCE_UNIT
  ProdigyBrain(ProdigyHostControlNetwork& network, std::shared_ptr<ProdigyPersistentStateWriter> writer)
      : hostControlNetwork(network), persistentWriter(std::move(writer)), runtimePersistenceStarted(true)
  {}

  uint32_t testPersistentSnapshotBuildCount() const
  {
    return persistentSnapshotBuildCount;
  }
#endif

  explicit ProdigyBrain(ProdigyHostControlNetwork& hostControlNetwork)
      : hostControlNetwork(hostControlNetwork)
  {
    if (havePersistedBrainSnapshot)
    {
      brainConfig = persistedBrainSnapshot.brainConfig;
      authorityEnrollment = persistedBrainSnapshot.authorityEnrollment;
      if (authorityEnrollment.phase == EnrollmentPhase::active)
        authorityCommitTimeoutMs = authorityEnrollment.timeoutMs;
      if (applyPersistentMasterAuthorityPackage(persistedBrainSnapshot.masterAuthority) == false)
      {
        basics_log("prodigy startup rejected invalid persistent master-authority state\n");
        _exit(EXIT_FAILURE);
      }
      restoreFailedDeploymentCleaner();
      metrics.importSamples(persistedBrainSnapshot.metricSamples);
    }

    prodigyBackfillBrainConfigSSHFromBootState(persistentBootState, brainConfig);

    transportCredentialBootstrapRequired = persistentLocalBrainState.transportCredentials.enabled;
    if (transportCredentialBootstrapRequired && masterAuthorityRuntimeState.transportCredentialEnrollments.empty())
    {
      if (!prodigyLocalTransportCredentialStateValid(persistentLocalBrainState) ||
          persistentLocalBrainState.transportCredentials.self.role != ProdigyTransportCredentialNodeRole::brain)
      {
        std::fprintf(stderr, "prodigy startup rejected internal transport authority seed\n");
        _exit(EXIT_FAILURE);
      }
      masterAuthorityRuntimeState.transportCredentialAuthorityRoot = persistentLocalBrainState.transportCredentialAuthorityRoot;
      if (brainConfig.clusterUUID == 0) brainConfig.clusterUUID = persistentLocalBrainState.ownerClusterUUID;
      prodigyTransportCredentialBootstrapLedger(persistentLocalBrainState.transportCredentials,
                                                masterAuthorityRuntimeState.transportCredentialEnrollments);
      masterAuthorityRuntimeState.generation = std::max(masterAuthorityRuntimeState.generation,
          persistentLocalBrainState.transportCredentials.committedAuthorityGeneration);
    }

    if (masterAuthorityRuntimeState.transportTLSAuthority.canMintForCluster() == false && persistentLocalBrainState.canMintTransportTLS())
    {
      prodigyBuildTransportTLSAuthority(persistentLocalBrainState, masterAuthorityRuntimeState.transportTLSAuthority);
    }

    refreshMasterAuthorityRuntimeStateFromLiveFields();

    if (brainConfig.runtimeEnvironment.configured() == false)
    {
      prodigyOwnRuntimeEnvironmentConfig(persistentBootState.runtimeEnvironment, brainConfig.runtimeEnvironment);
    }

    runtimeAwareIaaS = new RuntimeAwareBrainIaaS(&persistentStateStore,
                                     effectiveBootstrapConfig,
                                     persistentBootState,
                                     {.http = hostControlNetwork.http(), .delay = ProdigyHostDelayOperation::submission()});
    iaas = runtimeAwareIaaS;
    (void)configurePendingElasticAddressReleaseFence(masterAuthorityRuntimeState);
    (void)configureMachineRetirementProviderFence(masterAuthorityRuntimeState);
    dnsProvider = new ProdigyDefaultDNSProvider();
    configureDNSProviderRuntime({.http = hostControlNetwork.http(),
                                 .delay = ProdigyHostDelayOperation::submission()});

    const bool bootstrapSupersessionSingleBrain =
        havePersistedBrainSnapshot && clusterTopologyBrainCount(persistedBrainSnapshot.topology) == 1;
    String bootstrapSupersessionFailure = {};
    const auto& bootstrapReceipt = persistentBootState.bootstrapBundleSupersession;
    ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt expectedReceipt = {}, consumedReceipt = {};
    ProdigyPersistentLegacyControllerBootstrapConsumptionWitness legacyConsumptionWitness = {};
    bool matchingConsumedReceipt = false;
    if (bootstrapReceipt.present())
    {
      expectedReceipt.operationID = bootstrapReceipt.operationID;
      expectedReceipt.clusterUUID = bootstrapReceipt.clusterUUID;
      expectedReceipt.localMachineUUID = persistentLocalBrainState.uuid;
      expectedReceipt.targetControlSocketPath = bootstrapReceipt.targetControlSocketPath;
      expectedReceipt.expectedIncompleteWorkerBundleSHA256 = bootstrapReceipt.expectedIncompleteWorkerBundleSHA256;
      expectedReceipt.successorBundleSHA256 = bootstrapReceipt.successorBundleSHA256;
      expectedReceipt.localContainerCheckpointSHA256 = bootstrapReceipt.localContainerCheckpointSHA256;
      const bool haveConsumedReceipt = persistentStateStore.loadConsumedBootstrapBundleSupersessionReceipt(
          consumedReceipt, &bootstrapSupersessionFailure);
      if (!haveConsumedReceipt && bootstrapSupersessionFailure.size() > 0 &&
          bootstrapSupersessionFailure != "record not found"_ctv)
      {
        std::fprintf(stderr, "prodigy startup could not load consumed bootstrap receipt: %s\n", bootstrapSupersessionFailure.c_str());
        _exit(EXIT_FAILURE);
      }
      matchingConsumedReceipt = haveConsumedReceipt &&
          consumedReceipt.operationID == expectedReceipt.operationID &&
          consumedReceipt.clusterUUID == expectedReceipt.clusterUUID &&
          consumedReceipt.localMachineUUID == expectedReceipt.localMachineUUID &&
          consumedReceipt.targetControlSocketPath.equals(expectedReceipt.targetControlSocketPath) &&
          consumedReceipt.expectedIncompleteWorkerBundleSHA256.equals(expectedReceipt.expectedIncompleteWorkerBundleSHA256) &&
          consumedReceipt.successorBundleSHA256.equals(expectedReceipt.successorBundleSHA256) &&
          consumedReceipt.localContainerCheckpointSHA256.equals(expectedReceipt.localContainerCheckpointSHA256);
      if (haveConsumedReceipt && consumedReceipt.operationID == expectedReceipt.operationID && !matchingConsumedReceipt)
      {
        std::fprintf(stderr, "prodigy startup rejected changed identity for a consumed bootstrap operation\n");
        _exit(EXIT_FAILURE);
      }
      if (matchingConsumedReceipt &&
          bootstrapReceipt.mode == ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap)
      {
        String witnessFailure = {};
        const bool haveWitness = persistentStateStore.loadLegacyControllerBootstrapConsumptionWitness(
            legacyConsumptionWitness, &witnessFailure);
        if (haveWitness && !prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
                               legacyConsumptionWitness, expectedReceipt))
        {
          std::fprintf(stderr, "prodigy startup rejected mismatched legacy bootstrap consumption witness\n");
          _exit(EXIT_FAILURE);
        }
        if (!haveWitness && !witnessFailure.empty() && witnessFailure != "record not found"_ctv)
        {
          std::fprintf(stderr, "prodigy startup could not load legacy bootstrap consumption witness: %s\n",
                       witnessFailure.c_str());
          _exit(EXIT_FAILURE);
        }
        matchingConsumedReceipt = haveWitness;
      }
    }
    if (consumeBootstrapBundleSupersessionReceipt(persistentBootState, bootstrapSupersessionSingleBrain,
                                                 persistentLocalBrainState.uuid, persistentLocalBrainState.ownerClusterUUID,
                                                 &bootstrapSupersessionFailure, nullptr, matchingConsumedReceipt,
                                                 persistedBrainSnapshotAuthoritySHA256.empty()
                                                     ? nullptr : &persistedBrainSnapshotAuthoritySHA256) == false)
    {
      std::fprintf(stderr, "prodigy startup rejected bootstrap bundle supersession: %s\n", bootstrapSupersessionFailure.c_str());
      _exit(EXIT_FAILURE);
    }
    // Persist only after receipt validation and durable authority acceptance.
    // The provider may keep the original inline boot input across later execs.
    if (bootstrapReceipt.present() && !matchingConsumedReceipt)
    {
      // Write the versioned companion first. Either possible torn ordering is
      // safe: matching requires the old identity record and this exact witness.
      if (bootstrapReceipt.mode == ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap)
      {
        legacyConsumptionWitness =
            prodigyLegacyControllerBootstrapConsumptionWitness(expectedReceipt);
        if (!persistentStateStore.saveLegacyControllerBootstrapConsumptionWitness(
                legacyConsumptionWitness, &bootstrapSupersessionFailure))
        {
          std::fprintf(stderr, "prodigy startup could not persist legacy bootstrap consumption witness: %s\n",
                       bootstrapSupersessionFailure.c_str());
          _exit(EXIT_FAILURE);
        }
      }
      if (!persistentStateStore.saveConsumedBootstrapBundleSupersessionReceipt(
              expectedReceipt, &bootstrapSupersessionFailure))
      {
        std::fprintf(stderr, "prodigy startup could not persist consumed bootstrap receipt: %s\n",
                     bootstrapSupersessionFailure.c_str());
        _exit(EXIT_FAILURE);
      }
    }
    runtimePersistenceStarted = true;
    runtimeAwareIaaS->setAsyncBootStatePersistence(
        [this](ProdigyPersistentBootState state, uint64_t retainedBytes, std::function<void(bool)> completion) {
          if (!ensurePersistentWriter()) return false;
          return prodigySubmitLiveBootState(std::move(state), retainedBytes, std::move(completion));
        });
  }

  ~ProdigyBrain()
  {
    persistenceLifetime.reset();
  }

  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    if (havePersistedBrainSnapshot &&
        (persistedBrainSnapshot.topology.version != 0 || persistedBrainSnapshot.topology.machines.empty() == false))
    {
      topology = persistedBrainSnapshot.topology;
      return true;
    }

    return prodigyResolveInitialTopologyFromBootState(persistentBootState, topology);
  }

  bool loadAuthoritativeClusterTopologyForMutation(ClusterTopology& topology) const override
  {
    // A dependent FIFO write must retain already admitted membership. This
    // view is only a mutation base; ordinary readers still await durability.
    if (haveAdmittedAuthoritativeTopology)
    {
      topology = admittedAuthoritativeTopology;
      return true;
    }
    return loadAuthoritativeClusterTopology(topology);
  }

  bool persistAuthoritativeClusterTopology(const ClusterTopology& topology) override
  {
    return false;
  }

  void persistAuthoritativeClusterTopologyAsync(ClusterTopology topology,
                                                 PersistenceCompletion completion = {}) override
  {
    prodigyNormalizeClusterTopologyPeerAddresses(topology);
    prodigyStripMachineHardwareCapturesFromClusterTopology(topology);
    if (!ProdigyPersistentStateWriter::detach(topology))
    {
      if (completion) completion(false);
      return;
    }
    if (haveAdmittedAuthoritativeTopology)
    {
      if (topology.version < admittedAuthoritativeTopology.version ||
          (topology.version == admittedAuthoritativeTopology.version && topology != admittedAuthoritativeTopology))
      {
        std::fprintf(stderr, "Prodigy topology persistence rejected conflicting snapshot candidateVersion=%llu admittedVersion=%llu\n",
                     static_cast<unsigned long long>(topology.version),
                     static_cast<unsigned long long>(admittedAuthoritativeTopology.version));
        if (completion) completion(false);
        return;
      }
      if (topology.version == admittedAuthoritativeTopology.version)
      {
        // The existing submission owns the only durable receipt for this
        // version.  Replays must wait for that receipt rather than claiming
        // durability before the worker has committed it.
        if (completion)
        {
          if (admittedAuthoritativeTopologyWaiters)
            admittedAuthoritativeTopologyWaiters->push_back(std::move(completion));
          else
            completion(false);
        }
        return;
      }
    }
    else
    {
      // An explicit topology is a complete replacement snapshot. Once a
      // durable topology exists, an older read-modify-write or a conflicting
      // same-version request must not resurrect membership that it omitted.
      const ClusterTopology *durableTopology = havePersistedBrainSnapshot
          ? &persistedBrainSnapshot.topology
          : (persistentBootState.initialTopology.machines.empty() == false
                 ? &persistentBootState.initialTopology
                 : nullptr);
      if (durableTopology &&
          (topology.version < durableTopology->version ||
           (topology.version == durableTopology->version && topology != *durableTopology)))
      {
        std::fprintf(stderr, "Prodigy topology persistence rejected conflicting snapshot candidateVersion=%llu durableVersion=%llu\n",
                     static_cast<unsigned long long>(topology.version),
                     static_cast<unsigned long long>(durableTopology->version));
        if (completion) completion(false);
        return;
      }
    }

    ProdigyPersistentBrainSnapshot snapshot = buildPersistentBrainSnapshot(&topology);
    if (snapshotProjectionAdmission(snapshot) != UpdateSelfPersistenceAdmission::admitted)
    {
      if (completion) completion(false);
      return;
    }
    prodigyDeriveBrainPeersFromSnapshot(snapshot.brainPeers, snapshot);
    ProdigyPersistentBootState bootState = buildPersistentBootState(snapshot);
    // An explicit authoritative topology, including one with no Brain peers,
    // owns its matching boot peer set rather than inheriting an older one.
    bootState.bootstrapConfig.bootstrapPeers = snapshot.brainPeers;
    const uint64_t retainedBytes = retainedBytesForSnapshot(snapshot, bootState);
    if (!retainedBytes || !ensurePersistentWriter()) { if (completion) completion(false); return; }
    auto waiters = std::make_shared<Vector<PersistenceCompletion>>();
    if (completion) waiters->push_back(std::move(completion));
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    const bool admitted = persistentWriter->submitSnapshotReturningRecords(std::move(snapshot), std::move(bootState), retainedBytes,
        [this, waiters, lifetime, topology](auto&& result, ProdigyPersistentBrainSnapshot&& written,
                                            ProdigyPersistentBootState&& writtenBootState) mutable {
          if (lifetime.expired()) return;
          const auto outcome = applySnapshotReceipt(result, std::move(written), std::move(writtenBootState));
          if (lifetime.expired()) return;
          const bool durable = outcome == RuntimePersistenceResult::durable;
          if (durable && thisBrain) thisBrain->sendNeuronSwitchboardOverlayRoutes();
          // A newer admitted topology can be queued before this Ring receipt.
          // Only the matching receipt may clear its shadow.
          if (haveAdmittedAuthoritativeTopology && topology == admittedAuthoritativeTopology)
          {
            haveAdmittedAuthoritativeTopology = false;
            admittedAuthoritativeTopology = {};
            admittedAuthoritativeTopologyWaiters.reset();
          }
          for (PersistenceCompletion& waiter : *waiters)
            if (waiter) waiter(durable);
        });
    if (!admitted)
    {
      for (PersistenceCompletion& waiter : *waiters)
        if (waiter) waiter(false);
      return;
    }
    // Publish the normalized full topology only after the writer accepted its
    // request. A later ordinary snapshot now carries this topology, peers, and
    // matching boot state; a rejected request cannot influence a later write.
    admittedAuthoritativeTopology = topology;
    haveAdmittedAuthoritativeTopology = true;
    admittedAuthoritativeTopologyWaiters = std::move(waiters);
  }
};

class ProdigyNeuron : public Neuron {
  ProdigyHostControlNetwork& hostControlNetwork;
  RuntimeAwareNeuronIaaS *runtimeAwareIaaS = nullptr;
  std::shared_ptr<ProdigyPersistentStateWriter> persistentWriter;
  TimeoutPacket osUpdatePersistenceRetry = {};
  bool osUpdatePersistencePending = false;
  bool osUpdatePersistenceReceipt = false;
  bool osUpdatePersistenceStoreClosed = false;
  String osUpdateTargetOSID, osUpdateTargetOSVersionID, osUpdateCommand;
  std::function<void(bool, String)> osUpdateCompletion = {};
  std::shared_ptr<uint8_t> osUpdatePersistenceLifetime = std::make_shared<uint8_t>(0);

  void queueOSUpdatePersistenceRetry()
  {
    osUpdatePersistenceRetry.clear();
    osUpdatePersistenceRetry.originator = this;
    osUpdatePersistenceRetry.setTimeoutMs(5);
    Ring::queueTimeout(&osUpdatePersistenceRetry);
  }

  void finishOSUpdatePersistence(bool success, String failure = {})
  {
    auto completion = std::move(osUpdateCompletion);
    osUpdatePersistencePending = false;
    osUpdatePersistenceReceipt = false;
    if (completion) completion(success, std::move(failure));
  }

  bool ensurePersistentWriter()
  {
    if (persistentWriter) return true;
    if (auto shared = livePersistentWriter.lock())
    {
      persistentWriter = std::move(shared);
      return true;
    }
    if (!artifactIO) return false;
    persistentWriter = std::make_shared<ProdigyPersistentStateWriter>(persistentStateStore, *artifactIO);
    livePersistentWriter = persistentWriter;
    return true;
  }

public:

  // The daemon is the one Neuron that runs as its machine's container runtime.
  bool ownsMachineRootCgroup(void) const override
  {
    return true;
  }

  explicit ProdigyNeuron(ProdigyHostControlNetwork& hostControlNetwork)
      : hostControlNetwork(hostControlNetwork)
  {
    if (!refreshDurableControlTransportCredentials())
    {
      std::fprintf(stderr, "prodigy startup rejected local Neuron transport enrollment\n");
      _exit(EXIT_FAILURE);
    }
    if (!verifyInheritedWorkerBundleExecCarrier())
    {
      std::fprintf(stderr, "prodigy startup rejected the protected worker exec identity\n");
      _exit(EXIT_FAILURE);
    }
    runtimeAwareIaaS = new RuntimeAwareNeuronIaaS(&persistentStateStore,
                                      effectiveBootstrapConfig,
                                      persistentBootState,
                                      {.http = hostControlNetwork.http(), .delay = ProdigyHostDelayOperation::submission()});
    liveRuntimeAwareNeuronIaaS = runtimeAwareIaaS;
    iaas = runtimeAwareIaaS;
    runtimeAwareIaaS->setAsyncBootStatePersistence(
        [this](ProdigyPersistentBootState state, uint64_t retainedBytes, std::function<void(bool)> completion) {
          if (!ensurePersistentWriter()) return false;
          return prodigySubmitLiveBootState(std::move(state), retainedBytes, std::move(completion));
        });
  }

  uint128_t persistedOwnerClusterUUID() const override
  {
    return persistentLocalBrainState.ownerClusterUUID;
  }

  bool refreshDurableControlTransportCredentials()
  {
    const auto& local = persistentLocalBrainState;
    if (!prodigyLocalTransportCredentialStateValid(local)) return false;
    controlTransportCredentialLifecycleProjection = local.transportCredentialLifecycleProjection;
    if (!local.transportCredentials.enabled)
    { controlTransportCredentials = {}; return true; }
    if (prodigyLocalNeuronTransportCredentialRevoked(local))
    {
      // Retain an explicit provisioned fence. No secret and no TLS fallback;
      // the colocated Brain may still have its separate valid enrollment.
      controlTransportCredentials = {};
      controlTransportCredentials.enabled = true;
      const auto& retired = local.transportCredentialLifecycleProjection.operation.predecessor;
      auto& self = controlTransportCredentials.self;
      self.operationUUID = retired.operationUUID; self.nodeUUID = retired.nodeUUID;
      self.clusterUUID = retired.clusterUUID; self.authorityEpoch = retired.authorityEpoch;
      self.keyEpoch = retired.keyEpoch; self.authorityGeneration = retired.authorityGeneration;
      self.rootAuthorityGeneration = local.transportCredentials.self.rootAuthorityGeneration;
      self.role = retired.role;
      controlTransportCredentials.committedAuthorityGeneration = local.transportCredentials.committedAuthorityGeneration;
      return true;
    }
    return prodigyBuildLocalNeuronTransportCredentialBootstrap(local, controlTransportCredentials);
  }

  bool beginAcceptedBrainTransportTLS(NeuronBrainControlStream *stream) override
  {
    // A durable receipt may outlive the connection that requested it. A new
    // accept reloads the existing local owner before choosing its credential.
    return refreshDurableControlTransportCredentials() && Neuron::beginAcceptedBrainTransportTLS(stream);
  }

  bool persistTransportCredentialLifecycleProjection(
      const ProdigyTransportCredentialLifecycleProjection& projection, std::function<void(bool)> completion) override
  {
    if (!ensurePersistentWriter()) return false;
    return persistentWriter->submitLocalBrainMutation(persistentLocalBrainState,
        [projection](auto& latest, String&) {
          ProdigyTransportCredentialBootstrap resultingNeuron;
          bool revoked = false;
          return prodigyApplyLocalTransportCredentialLifecycleProjection(latest, projection, resultingNeuron, revoked);
        },
        [completion = std::move(completion)](auto&& result) mutable {
          if (completion) completion(result.durable);
        });
  }

  bool persistTransportCredentialPeerProjection(
      const ProdigyTransportCredentialBootstrap& projection, std::function<void(bool)> completion) override
  {
    if (!ensurePersistentWriter()) return false;
    return persistentWriter->submitLocalBrainMutation(persistentLocalBrainState,
        [projection](auto& latest, String&) {
          ProdigyTransportCredentialBootstrap resultingNeuron;
          return prodigyApplyLocalTransportCredentialPeerProjection(latest, projection, resultingNeuron);
        },
        [completion = std::move(completion)](auto&& result) mutable {
          if (completion) completion(result.durable);
        });
  }

  bool quiesceProcessForBundleExec(void) override
  {
    const bool brainArtifactsQuiesced = thisBrain == nullptr || thisBrain->quiesceArtifactIOForBundleExec();
    const bool retainedPidfdsQuiesced = ContainerManager::quiesceRetainedNonChildPidfdPollsForBundleExec();
    const bool hostControlQuiesced = hostControlNetwork.shutdown();
    return brainArtifactsQuiesced && retainedPidfdsQuiesced && hostControlQuiesced;
  }

  bool startOperatingSystemUpdate(const String& targetOSID, const String& targetOSVersionID, const String& updateCommand, String *failure = nullptr) override
  {
    (void)targetOSID;
    (void)targetOSVersionID;
    (void)updateCommand;
    if (failure) failure->assign("os update requires receipt-driven persistence"_ctv);
    return false;
  }

  void startOperatingSystemUpdateAsync(String targetOSID, String targetOSVersionID, String updateCommand,
                                       std::function<void(bool, String)> completion) override
  {
    if (osUpdatePersistencePending)
    {
      String failure = {};
      failure.assign("os update persistence already pending"_ctv);
      completion(false, std::move(failure));
      return;
    }
    if (targetOSID.empty() || targetOSVersionID.empty() || updateCommand.empty())
    {
      String failure = {};
      failure.assign("os update target is incomplete"_ctv);
      completion(false, std::move(failure));
      return;
    }
    if (!ensurePersistentWriter())
    {
      String failure = {};
      failure.assign("persistent writer unavailable for os update"_ctv);
      completion(false, std::move(failure));
      return;
    }
    auto writer = persistentWriter;
    osUpdatePersistencePending = true;
    osUpdatePersistenceReceipt = false;
    osUpdatePersistenceStoreClosed = false;
    // Control-stream arguments may be non-owning views. This timer crosses
    // the call boundary, so retain owned bytes before queuing it.
    osUpdateTargetOSID.assign(targetOSID);
    osUpdateTargetOSVersionID.assign(targetOSVersionID);
    osUpdateCommand.assign(updateCommand);
    osUpdateCompletion = std::move(completion);
    const std::weak_ptr<uint8_t> lifetime = osUpdatePersistenceLifetime;
    const bool admitted = writer->submitLocalBrainMutation(persistentLocalBrainState,
        [](auto&, String&) { return true; },
        [this, lifetime](auto&& result) mutable {
          if (lifetime.expired()) return;
          if (!result.durable) { finishOSUpdatePersistence(false, result.failure); return; }
          osUpdatePersistenceReceipt = true;
          queueOSUpdatePersistenceRetry();
        });
    if (!admitted) finishOSUpdatePersistence(false, "os update persistence admission rejected"_ctv);
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet == &osUpdatePersistenceRetry)
    {
      if (result == -ECANCELED)
      {
        // A live cancellation is a terminal rejection for this request. The
        // destructor resets the lifetime first, making its own late CQE inert.
        if (osUpdatePersistenceLifetime && osUpdatePersistencePending)
          finishOSUpdatePersistence(false, "os update persistence retry cancelled"_ctv);
        return;
      }
      if (!osUpdatePersistencePending || !osUpdatePersistenceReceipt) return;
      auto writer = persistentWriter ? persistentWriter : livePersistentWriter.lock();
      if (writer && !writer->drainForExec()) { queueOSUpdatePersistenceRetry(); return; }
      if (!osUpdatePersistenceStoreClosed) { persistentStateStore.close(); osUpdatePersistenceStoreClosed = true; }
      String failure = {};
      const bool started = Neuron::startOperatingSystemUpdate(osUpdateTargetOSID, osUpdateTargetOSVersionID, osUpdateCommand, &failure);
      finishOSUpdatePersistence(started, std::move(failure));
      return;
    }
    Neuron::timeoutHandler(packet, result);
  }

  ~ProdigyNeuron()
  {
    osUpdatePersistenceLifetime.reset();
    osUpdatePersistenceRetry.clear();
    if (liveRuntimeAwareNeuronIaaS == runtimeAwareIaaS) liveRuntimeAwareNeuronIaaS = nullptr;
  }
};

#ifndef PRODIGY_RUNTIME_PERSISTENCE_UNIT
int main(int argc, char *argv[])
{
  // Runtime state holds TLS keys and credentials. Make owner-only the default
  // before any store, socket, or worker thread can create a file.
  ::umask(S_IRWXG | S_IRWXO);
  // This Mothership preflight must never initialize runtime state, enter the
  // event loop, or accept a configurable mount or file path.
  if (argc > 1 && !strcmp(argv[1], "--container-storage"))
  {
    if (argc != 3 || strcmp(argv[2], "prepare")) return EXIT_FAILURE;
    String failure;
    if (!prodigyEnforceSupportedKernel(failure) || !prodigyEnforceDevHostNetnsIsolation(failure) ||
        !ContainerManager::prepareContainerStorageRoot(failure))
    {
      std::fprintf(stderr, "container storage preparation failed: %s\n", failure.c_str());
      return EXIT_FAILURE;
    }
    std::printf("%s\n", prodigyContainerStorageProtocol);
    return EXIT_SUCCESS;
  }
  // Claim the predecessor's sealed exec carrier before any runtime work or
  // child launch; a malformed selector fails startup closed.
  if (!Neuron::claimInheritedWorkerBundleExecCarrier())
  {
    std::fprintf(stderr, "prodigy startup rejected the worker exec carrier\n");
    return EXIT_FAILURE;
  }

  String bootJSON;
  String failure;
  ProdigyStartupArguments startupArguments = {};
  if (prodigyParseStartupArguments(argc, argv, startupArguments, failure) == false)
  {
    std::fprintf(stderr, "%s\n", failure.c_str());
    return EXIT_FAILURE;
  }
  if (startupArguments.haveNetdev)
  {
    prodigySetPrimaryNetworkDeviceOverride(startupArguments.netdev);
  }
  const String& bootJSONPath = startupArguments.bootJSONPath;
  const String& transportTLSJSONPath = startupArguments.transportTLSJSONPath;
  const bool persistOnly = startupArguments.persistOnly;
  const bool printBootState = startupArguments.printBootState;
  const bool resetBrainSnapshot = startupArguments.resetBrainSnapshot;

  if (prodigyEnforceSupportedKernel(failure) == false)
  {
    std::fprintf(stderr, "%s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  if (bootJSONPath.size() > 0 && prodigyReadPrivateInputFile(bootJSONPath, bootJSON, failure) == false)
  {
    std::fprintf(stderr, "failed to load prodigy boot json file: %s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  if (prodigyEnforceDevHostNetnsIsolation(failure) == false)
  {
    std::fprintf(stderr, "%s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  Prodigy<ProdigyNeuron, ProdigyBrain, ProdigyHostControlNetwork>::prepareManagedSignalMask();

  if (loadProdigyStartupState(bootJSON, resetBrainSnapshot, failure) == false)
  {
    std::fprintf(stderr, "failed to load prodigy startup state: %s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  if (loadOrUpdateLocalBrainState(transportTLSJSONPath, failure) == false)
  {
    std::fprintf(stderr, "failed to load prodigy local brain state: %s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  std::fprintf(stderr,
               "prodigy startup nodeRole=%s bootstrapPeers=%u controlSocketPath=%s havePersistedBrainSnapshot=%d runtimeConfigured=%d\n",
               prodigyBootstrapNodeRoleName(persistentBootState.bootstrapConfig.nodeRole),
               uint32_t(effectiveBootstrapConfig.bootstrapPeers.size()),
               effectiveBootstrapConfig.controlSocketPath.c_str(),
               int(havePersistedBrainSnapshot),
               int(persistentBootState.runtimeEnvironment.configured()));

  if (resetBrainSnapshot)
  {
    String removeFailure;
    if (persistentStateStore.removeBrainSnapshot(&removeFailure) == false && removeFailure != "record not found"_ctv)
    {
      std::fprintf(stderr, "failed to reset persistent brain snapshot: %s\n", removeFailure.c_str());
      return EXIT_FAILURE;
    }

    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
    std::fprintf(stderr, "prodigy startup reset persistent brain snapshot\n");
  }

  if (persistOnly)
  {
    return EXIT_SUCCESS;
  }

  if (printBootState)
  {
    String renderedState;
    renderProdigyPersistentBootStateJSON(persistentBootState, renderedState, true);
    (void)std::fwrite(renderedState.data(), 1, size_t(renderedState.size()), stdout);
    (void)std::fputc('\n', stdout);
    (void)std::fflush(stdout);
    return EXIT_SUCCESS;
  }

  if (!initializeAuthorityEnrollment(startupArguments.authorityCommitTimeoutMs, failure))
  {
    std::fprintf(stderr, "failed to initialize Prodigy authority enrollment: %s\n", failure.c_str());
    return EXIT_FAILURE;
  }

  if (setgroups(0, nullptr) != 0)
  {
    std::fprintf(stderr, "failed to clear Prodigy supplementary groups: %s\n", std::strerror(errno));
    return EXIT_FAILURE;
  }
  int supplementaryGroupCount = getgroups(0, nullptr);
  if (supplementaryGroupCount != 0)
  {
    if (supplementaryGroupCount < 0)
    {
      std::fprintf(stderr, "failed to verify Prodigy supplementary groups: %s\n", std::strerror(errno));
    }
    else
    {
      std::fprintf(stderr, "failed to clear Prodigy supplementary groups: list remains nonempty\n");
    }
    return EXIT_FAILURE;
  }

  setenv("PRODIGY_MOTHERSHIP_SOCKET", effectiveBootstrapConfig.controlSocketPath.c_str(), 1);

  Prodigy<ProdigyNeuron, ProdigyBrain, ProdigyHostControlNetwork> prodigy;
  prodigyTraceMachineStage("runtime-prepare-start", persistentLocalBrainState.uuid);
  prodigy.prepare(argc, argv);
  prodigyTraceMachineStage("runtime-prepared", persistentLocalBrainState.uuid);
  prodigy.start();
  return EXIT_SUCCESS;
}
#endif
