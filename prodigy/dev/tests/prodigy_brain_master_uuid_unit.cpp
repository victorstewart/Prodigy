#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <services/debug.h>
#include <prodigy/brain/brain.h>
#include <prodigy/dev/tests/machine_inventory_fixture.h>
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/dev/tests/test_selector.h>
#include <prodigy/dev/tests/test_signal.h>

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <csignal>
#include <fcntl.h>
#include <sched.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
      if (const char *trace = std::getenv("PRODIGY_TEST_TRACE"); trace && std::strcmp(trace, "1") == 0)
      {
        std::fprintf(stderr, "PASS: %s\n", name);
      }
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      std::fflush(stderr);
      failed += 1;
    }
  }
};

static void testSigchldHandler(int, siginfo_t *, void *)
{
}

class ScopedSigchldAction {
public:

  struct sigaction previous = {};
  bool valid = false;

  ScopedSigchldAction(void)
  {
    valid = sigaction(SIGCHLD, nullptr, &previous) == 0;
  }

  ~ScopedSigchldAction()
  {
    if (valid)
    {
      sigaction(SIGCHLD, &previous, nullptr);
    }
  }
};

static bool testSigchldIsDefaultWaitable(void)
{
  struct sigaction action = {};
  if (sigaction(SIGCHLD, nullptr, &action) != 0)
  {
    return false;
  }

  return prodigySigchldIsDefaultWaitable(action);
}

class TestNeuron final : public NeuronBase {
public:

  void pushContainer(Container *container) override
  {
    (void)container;
  }

  void popContainer(Container *container) override
  {
    (void)container;
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    return true;
  }
};

class TestBrain final : public Brain {
public:

  uint32_t persistCalls = 0;
  uint32_t metroReachabilityChecks = 0;
  bool overrideMetroReachabilityCheck = false;
  bool forcedConnectedMajorityAfterMetroCheck = false;
  bool forcedReachableSwitchMajority = false;
  uint32_t neuronControlInstallFromBrainCalls = 0;
  bool overrideNeuronControlInstallFromBrain = false;
  bool forcedNeuronControlInstallFromBrain = false;
  uint32_t armMachineNeuronControlCalls = 0;
  bool observedNeuronRegisteredBeforeArm = true;
  bool overrideArmMachineNeuronControl = false;
  uint32_t selfElectionMachineInventoryAwaitCalls = 0;
  bool overrideSelfElectionMachineInventoryAwait = false;
  uint32_t selfElectionManagedSchemaReconcileCalls = 0;
  bool overrideSelfElectionManagedSchemaReconcile = false;
  bool forcedSelfElectionManagedSchemaReconcile = true;
  String forcedSelfElectionManagedSchemaReconcileFailure = {};
  bool exitRingAfterMachineRetirement = false;
  uint32_t machineRetirementCloseCallbacks = 0;
  bool exitRingAfterMothershipClose = false;
  uint32_t mothershipCloseCallbacks = 0;
  uint32_t machineRetirementFenceFailuresRemaining = 0;
  uint32_t machineRetirementFenceCreateCalls = 0;
  uint32_t updateSelfPersistenceAdmissionCalls = 0;
  bool overrideRetirementTopology = false;
  bool failRetirementTopologyPersist = false;
  uint32_t retirementTopologyPersistCalls = 0;
  ClusterTopology retirementTopology = {};
  bool failRuntimeStatePersist = false;
  bool holdRuntimeStatePersist = false;
  Vector<PersistenceCompletion> pendingRuntimeStatePersistence;
  uint32_t updateSelfPersistenceBackpressureResponses = 0;
  bool rejectUpdateSelfPersistenceAdmission = false;
  uint32_t updateSelfPersistenceWakeRegistrations = 0;
  std::function<void(bool)> deferredUpdateSelfPersistenceWake = {};

  void enableMachineRetirementAuthority(void)
  {
    weAreMaster = true;
    nBrains = 1;
    overrideRetirementTopology = true;
    retirementTopology.version = 1;
  }

  // Recovery finalization reconciles container retirements, which requires
  // the durable topology's Brain peers to acknowledge the current authority.
  // A production master always has that topology. Here it commissions exactly
  // this Brain, so no other peer needs to acknowledge.
  void provideAuthoritativeSingleBrainTopology(void)
  {
    nBrains = 1;
    overrideRetirementTopology = true;
    retirementTopology = {};
    retirementTopology.version = 1;
    ClusterMachine localAuthority = {};
    localAuthority.uuid = thisNeuron != nullptr ? thisNeuron->uuid : 0;
    localAuthority.isBrain = true;
    retirementTopology.machines.push_back(localAuthority);
  }

  // Recovery scheduling waits for the master authority snapshot's durable
  // receipt. Mark the current generation as the one the writer confirmed.
  void markMasterAuthorityRuntimeStateDurable(void)
  {
    masterAuthorityRuntimeStateDurable = true;
    durableMasterAuthorityRuntimeStateGeneration = masterAuthorityRuntimeState.generation;
  }

  void testReapRetiringMachines(void)
  {
    reapRetiringMachines();
  }

  void testEvacuateFailedMachineContainers(Machine *machine)
  {
    evacuateFailedMachineContainers(machine);
  }

  bool testActiveBrainRegistrationsReadyForMasterElection(void)
  {
    return activeBrainRegistrationsReadyForMasterElection();
  }

  bool testResolveFailoverMasterByActivePeerAddressOrder(bool& preferSelf, bool *sawActivePeer = nullptr)
  {
    return resolveFailoverMasterByActivePeerAddressOrder(preferSelf, sawActivePeer);
  }

  bool testShouldReconnectNeuronControl(NeuronView *neuron) const
  {
    return shouldReconnectNeuronControl(neuron);
  }

  void testDisarmNeuronControlReconnect(NeuronView *neuron)
  {
    disarmNeuronControlReconnect(neuron);
  }

  void testAbandonPeerSocketGeneration(BrainView *peer)
  {
    abandonSocketGeneration(peer);
  }

  void testAbandonNeuronSocketGeneration(NeuronView *neuron)
  {
    abandonSocketGeneration(neuron);
  }

  void testArmOutboundPeerReconnect(BrainView *peer, bool forceConnectorOwnership = false)
  {
    armOutboundPeerReconnect(peer, forceConnectorOwnership);
  }

  bool testShouldRetainMasterControlOnBrainLoss(void)
  {
    return shouldRetainMasterControlOnBrainLoss();
  }

  bool testShouldWeConnectToBrain(const BrainView *brain) const
  {
    return shouldWeConnectToBrain(brain);
  }

  bool testShouldReplaceActivePeerWithAcceptedStream(BrainView *brain, bool expectedUpdateFollowerReconnect) const
  {
    return shouldReplaceActivePeerWithAcceptedStream(brain, expectedUpdateFollowerReconnect);
  }

  bool testSelfElectAsMaster(const char *reason = "unit-test", bool replaceLiveMothershipListener = false)
  {
    return selfElectAsMaster(reason, replaceLiveMothershipListener);
  }

  bool testApplyQualifiedLiveMasterConflictDecision(bool retainSelf)
  {
    return applyQualifiedLiveMasterConflictDecision(retainSelf);
  }

  bool testLocalBrainEligibleForMasterElection(void) const
  {
    return localBrainEligibleForMasterElection();
  }

  void testSpinApplication(ApplicationDeployment *deployment)
  {
    spinApplication(deployment);
  }

  void testHandleMachineStateChange(Machine *machine, MachineState state)
  {
    handleMachineStateChange(machine, state);
  }

  void testElectBrainToMaster(BrainView *brain)
  {
    electBrainToMaster(brain);
  }

  bool testPeerMasterElectionPersistenceRetryPending(void) const
  {
    return pendingPeerMasterElectionPersistence.pending;
  }

  void testDeriveMasterBrain(bool allowExistingMasterClaims = true)
  {
    deriveMasterBrain(allowExistingMasterClaims);
  }

  void testDeriveMasterBrainIf(void)
  {
    deriveMasterBrainIf();
  }

  void testResumeMachineClaimsIfSchedulingReady(Machine *machine)
  {
    resumeMachineClaimsIfSchedulingReady(machine);
  }

  bool testReplayRestoredContainerInventory(void)
  {
    return replayRestoredContainerInventory();
  }

  void testBrainHandler(BrainView *brain, Message *message)
  {
    brainHandler(brain, message);
  }

  void testBrainMissing(BrainView *brain)
  {
    brainMissing(brain);
  }

  void testBrainFound(BrainView *brain)
  {
    brainFound(brain);
  }

  void testInitializeBrainPeerIfNeeded(BrainView *brain)
  {
    initializeBrainPeerIfNeeded(brain);
  }

  void testInitializeAllBrainPeersIfNeeded(void)
  {
    initializeAllBrainPeersIfNeeded();
  }

  bool testInstallBrainPeerSocket(BrainView *brain)
  {
    return installBrainPeerSocket(brain);
  }

  uint128_t testGetExistingMasterUUID(void) const
  {
    return getExistingMasterUUID();
  }

  uint128_t testUpdateSelfPeerTrackingKey(const BrainView *brain) const
  {
    return updateSelfPeerTrackingKey(brain);
  }

  void testCloseHandler(void *socket)
  {
    closeHandler(socket);
  }

  int createMachineRetirementFenceFD(void) override
  {
    machineRetirementFenceCreateCalls += 1;
    if (machineRetirementFenceFailuresRemaining > 0)
    {
      machineRetirementFenceFailuresRemaining -= 1;
      errno = EMFILE;
      return -1;
    }
    return Brain::createMachineRetirementFenceFD();
  }

  void closeHandler(void *socket) override
  {
    const bool completingMachineRetirement =
        retiringMachinesByNeuron.contains(static_cast<NeuronView *>(socket));
    const bool completingMothershipClose =
        closingMotherships.contains(static_cast<Mothership *>(socket));
    Brain::closeHandler(socket);
    if (completingMachineRetirement)
    {
      ++machineRetirementCloseCallbacks;
      if (exitRingAfterMachineRetirement)
      {
        Ring::exit = true;
      }
    }
    if (completingMothershipClose)
    {
      ++mothershipCloseCallbacks;
      if (exitRingAfterMothershipClose)
      {
        Ring::exit = true;
      }
    }
  }

  void testRecvHandler(void *socket, int result)
  {
    recvHandler(socket, result);
  }

  void testDestroyIdleMothershipStreamNow(Mothership *stream, const char *reason = "unit-test")
  {
    destroyIdleMothershipStreamNow(stream, reason);
  }

  void testConnectHandler(void *socket, int result)
  {
    connectHandler(socket, result);
  }

  void testNeuronHandler(NeuronView *neuron, Message *message)
  {
    neuronHandler(neuron, message);
  }

  void testRecoverDeploymentsAfterNeuronState(void)
  {
    recoverDeploymentsAfterNeuronState();
  }

  bool testContainerRetirementAuthorityAcknowledged(void) const
  {
    return containerRetirementAuthorityAcknowledged();
  }

  bool testNormalizeRecoveredUnmaterializedQueuedMiddle(ApplicationDeployment *head)
  {
    return normalizeRecoveredUnmaterializedQueuedMiddle(head);
  }

  bool testRecoveringPersistedNeuronInventory(void) const
  {
    return recoveringPersistedNeuronInventory;
  }

  bool testFinalizePersistedNeuronInventoryRecovery(void)
  {
    return finalizePersistedNeuronInventoryRecovery();
  }

  bool testPruneRecoveredInventoryOrphanWhiteholeLeases(void)
  {
    return pruneRecoveredInventoryOrphanWhiteholeLeases();
  }

  bool testRecoveryPersistenceRetryPending(void) const
  {
    return recoveryPersistenceRetryPending;
  }

  void testCapturePersistentMasterAuthorityPackage(ProdigyPersistentMasterAuthorityPackage& package) const
  {
    capturePersistentMasterAuthorityPackage(package);
  }

  void testRetryDeferredRecoveryPersistence(void)
  {
    retryDeferredRecoveryPersistence();
  }

  bool testFinalizePersistedNeuronInventoryRecoveryWithoutMesh(void)
  {
    Mesh *savedMesh = mesh;
    mesh = nullptr;
    bool finalized = finalizePersistedNeuronInventoryRecovery();
    mesh = savedMesh;
    return finalized;
  }

  uint128_t testPairingSecretFor(MeshNode *advertiser, MeshNode *subscriber, uint64_t service)
  {
    return mesh->pairingSecretFor(advertiser, subscriber, service);
  }

  void testDispatchTimeout(TimeoutPacket *packet)
  {
    dispatchTimeout(packet);
  }

  void testRunBrainPeerHeartbeatTick(void)
  {
    runBrainPeerHeartbeatTick();
  }

  void testAcceptHandler(void *socket, int fslot)
  {
    acceptHandler(socket, fslot);
  }

  bool testRestoreMachinesFromClusterTopology(const ClusterTopology& topology)
  {
    return restoreMachinesFromClusterTopology(topology);
  }

  Machine *testFindMachineByUUID(uint128_t uuid) const
  {
    return findMachineByUUID(uuid);
  }

  bool testArmMothershipUnixListener(bool replaceLiveListener = false)
  {
    return armMothershipUnixListener(replaceLiveListener);
  }

  bool testMothershipUnixSocketPathOwnedByLocalListener(void)
  {
    return mothershipUnixSocketPathOwnedByLocalListener();
  }

  void testUnlinkMothershipUnixSocketPath(const char *reason, bool requireLocalOwnership = true)
  {
    unlinkMothershipUnixSocketPath(reason, requireLocalOwnership);
  }

  bool testMothershipUnixListenerActive(void) const
  {
    if (mothershipUnixSocket.isFixedFile)
    {
      return mothershipUnixSocket.fslot >= 0;
    }

    return mothershipUnixSocket.fd >= 0;
  }

  void testRegisterActiveMothership(Mothership *stream)
  {
    mothership = stream;
    if (stream != nullptr)
    {
      activeMotherships.insert(stream);
    }
  }

  size_t testActiveMothershipCount(void) const
  {
    return activeMotherships.size();
  }

  bool testContainsActiveMothership(Mothership *stream) const
  {
    return activeMotherships.contains(stream);
  }

  Mothership *testCurrentMothership(void) const
  {
    return mothership;
  }

  bool testHasBrainWaiter(BrainView *brain) const
  {
    return brainWaiters.contains(brain);
  }

  TimeoutPacket *testGetBrainWaiter(BrainView *brain) const
  {
    if (auto it = brainWaiters.find(brain); it != brainWaiters.end())
    {
      return it->second;
    }

    return nullptr;
  }

  bool testHasBrainReconnectWaiter(BrainView *brain) const
  {
    return brainReconnectWaiters.contains(brain);
  }

  TimeoutPacket *testGetBrainReconnectWaiter(BrainView *brain) const
  {
    if (auto it = brainReconnectWaiters.find(brain); it != brainReconnectWaiters.end())
    {
      return it->second;
    }

    return nullptr;
  }

  void testArmBrainReconnectWaiter(
      BrainView *brain,
      int64_t delayMs,
      bool persistentReconnect)
  {
    armBrainReconnectWaiterIfAbsent(
        brain,
        delayMs,
        persistentReconnect,
        "unit-test");
  }

  bool testHasBrainLivenessWaiter(BrainView *brain) const
  {
    return brainLivenessWaiters.contains(brain);
  }

  TimeoutPacket *testGetBrainLivenessWaiter(BrainView *brain) const
  {
    if (auto it = brainLivenessWaiters.find(brain); it != brainLivenessWaiters.end())
    {
      return it->second;
    }

    return nullptr;
  }

  bool testHasNeuronReconnectWaiter(NeuronView *neuron) const
  {
    return neuronReconnectWaiters.contains(neuron);
  }

  TimeoutPacket *testGetNeuronReconnectWaiter(NeuronView *neuron) const
  {
    if (auto it = neuronReconnectWaiters.find(neuron); it != neuronReconnectWaiters.end())
    {
      return it->second;
    }

    return nullptr;
  }

  void testEraseNeuronReconnectWaiter(NeuronView *neuron)
  {
    if (auto it = neuronReconnectWaiters.find(neuron); it != neuronReconnectWaiters.end())
    {
      delete it->second;
      neuronReconnectWaiters.erase(it);
    }
  }

  void testRefreshMasterPeerLivenessWaiter(BrainView *brain, const char *reason = "unit-test")
  {
    refreshMasterPeerLivenessWaiter(brain, reason);
  }

  void testCancelBrainLivenessWaiter(BrainView *brain, const char *reason = "unit-test")
  {
    cancelBrainLivenessWaiter(brain, reason);
  }

  TimeoutPacket *testInsertBrainLivenessWaiter(BrainView *brain)
  {
    TimeoutPacket *timeout = new TimeoutPacket();
    timeout->flags = uint64_t(BrainTimeoutFlags::brainPeerLiveness);
    timeout->originator = brain;
    timeout->dispatcher = this;
    brainLivenessWaiters.insert_or_assign(brain, timeout);
    return timeout;
  }

  void testEraseBrainLivenessWaiter(BrainView *brain)
  {
    if (auto it = brainLivenessWaiters.find(brain); it != brainLivenessWaiters.end())
    {
      delete it->second;
      brainLivenessWaiters.erase(it);
    }
  }

  void testEraseBrainReconnectWaiter(BrainView *brain)
  {
    if (auto it = brainReconnectWaiters.find(brain); it != brainReconnectWaiters.end())
    {
      delete it->second;
      brainReconnectWaiters.erase(it);
    }
  }

  void testInsertBrainWaiter(BrainView *brain)
  {
    TimeoutPacket *timeout = new TimeoutPacket();
    timeout->originator = brain;
    timeout->dispatcher = this;
    brainWaiters.insert_or_assign(brain, timeout);
  }

  void testEraseBrainWaiter(BrainView *brain)
  {
    if (auto it = brainWaiters.find(brain); it != brainWaiters.end())
    {
      delete it->second;
      brainWaiters.erase(it);
    }
  }

  void pushSpinApplicationProgressToMothership(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  void spinApplicationFailed(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  bool persistLocalRuntimeState(void) override
  {
    persistCalls += 1;
    return failRuntimeStatePersist == false;
  }

  void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
  {
    if (holdRuntimeStatePersist)
    {
      pendingRuntimeStatePersistence.push_back(std::move(completion));
      return;
    }
    const bool durable = persistLocalRuntimeState();
    if (completion)
    {
      completion(durable);
    }
  }

  void finishRuntimeStatePersistence(bool durable)
  {
    Vector<PersistenceCompletion> pending = std::move(pendingRuntimeStatePersistence);
    pendingRuntimeStatePersistence.clear();
    for (PersistenceCompletion& completion : pending)
    {
      if (completion)
      {
        completion(durable);
      }
    }
  }

  UpdateSelfPersistenceAdmission updateSelfPersistenceAdmission(void) override
  {
    ++updateSelfPersistenceAdmissionCalls;
    if (rejectUpdateSelfPersistenceAdmission)
    {
      return UpdateSelfPersistenceAdmission::rejected;
    }
    if (updateSelfPersistenceBackpressureResponses > 0)
    {
      --updateSelfPersistenceBackpressureResponses;
      return UpdateSelfPersistenceAdmission::backpressured;
    }
    return UpdateSelfPersistenceAdmission::admitted;
  }

  bool deferUpdateSelfPersistenceBackpressureContinuation(std::function<void(bool)> continuation) override
  {
    if (!continuation || deferredUpdateSelfPersistenceWake) return false;
    ++updateSelfPersistenceWakeRegistrations;
    deferredUpdateSelfPersistenceWake = std::move(continuation);
    return true;
  }

  void fireUpdateSelfPersistenceWake(bool available)
  {
    if (deferredUpdateSelfPersistenceWake) deferredUpdateSelfPersistenceWake(available);
  }

  void checkMetroReachabilityForMasterFailover(bool& connectedMajority, bool& reachableSwitchMajority) override
  {
    metroReachabilityChecks += 1;
    if (overrideMetroReachabilityCheck)
    {
      connectedMajority = forcedConnectedMajorityAfterMetroCheck;
      reachableSwitchMajority = forcedReachableSwitchMajority;
      return;
    }

    Brain::checkMetroReachabilityForMasterFailover(connectedMajority, reachableSwitchMajority);
  }

protected:

  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    if (overrideRetirementTopology)
    {
      topology = retirementTopology;
      return true;
    }
    return Brain::loadAuthoritativeClusterTopology(topology);
  }

  bool persistAuthoritativeClusterTopology(const ClusterTopology& topology) override
  {
    if (overrideRetirementTopology)
    {
      retirementTopologyPersistCalls += 1;
      if (failRetirementTopologyPersist)
      {
        return false;
      }
      retirementTopology = topology;
      return true;
    }
    return Brain::persistAuthoritativeClusterTopology(topology);
  }

  void armMachineNeuronControl(Machine *machine) override
  {
    armMachineNeuronControlCalls += 1;
    observedNeuronRegisteredBeforeArm = observedNeuronRegisteredBeforeArm && machine != nullptr && neurons.contains(&machine->neuron);

    if (overrideArmMachineNeuronControl)
    {
      return;
    }

    Brain::armMachineNeuronControl(machine);
  }

  bool installNeuronControlSocketFromBrain(NeuronView *neuron) override
  {
    neuronControlInstallFromBrainCalls += 1;
    if (overrideNeuronControlInstallFromBrain)
    {
      if (forcedNeuronControlInstallFromBrain && neuron != nullptr)
      {
        neuron->setIPVersion(AF_INET);
        neuron->setDaddr(IPAddress("127.0.0.1", false), uint16_t(ReservedPorts::neuron));
        if (neuron->isNonBlocking == false)
        {
          neuron->setNonBlocking();
        }
      }

      return forcedNeuronControlInstallFromBrain;
    }

    return Brain::installNeuronControlSocketFromBrain(neuron);
  }

  void awaitSelfElectionMachineInventoryIfNeeded(CoroutineStack *coro, uint32_t suspendIndex) override
  {
    if (overrideSelfElectionMachineInventoryAwait && coro != nullptr && suspendIndex < coro->nextSuspendIndex())
    {
      selfElectionMachineInventoryAwaitCalls += 1;
      coro->co_consume();
      return;
    }

    Brain::awaitSelfElectionMachineInventoryIfNeeded(coro, suspendIndex);
  }

  void reconcileManagedMachineSchemasOnSelfElectionAsync(PersistenceCompletion completion) override
  {
    selfElectionManagedSchemaReconcileCalls += 1;
    if (overrideSelfElectionManagedSchemaReconcile)
    {
      if (completion) completion(forcedSelfElectionManagedSchemaReconcile);
      return;
    }
    Brain::reconcileManagedMachineSchemasOnSelfElectionAsync(std::move(completion));
  }

public:
  // Management endpoint runtime hooks: record, never bind a real port.
  uint32_t managementEndpointStarts = 0;
  uint32_t managementEndpointStops = 0;
  uint32_t managementEndpointUpdates = 0;
  uint16_t managementEndpointStartedPort = 0;
  String managementEndpointControlPath = {};
  bool managementEndpointLastMaster = false;
  IPAddress managementEndpointLastRelayTarget = {};
  uint16_t managementEndpointLastRelayPort = 0;
  Vector<IPAddress> managementEndpointLastRelayPeers = {};

  bool failManagementEndpointStart = false;
  int64_t managementEndpointClockMs = 0;

  int64_t managementEndpointNowMs(void) const override
  {
    return managementEndpointClockMs;
  }

  bool startManagementEndpointRuntime(const ProdigyManagementEndpointRuntime::Config& config, String *failure) override
  {
    managementEndpointStarts += 1;
    managementEndpointStartedPort = config.port;
    managementEndpointControlPath.assign(config.controlSocketPath);
    if (failManagementEndpointStart)
    {
      if (failure) failure->assign("bind failed"_ctv);
      return false;
    }
    return true;
  }

  void stopManagementEndpointRuntime(void) override
  {
    managementEndpointStops += 1;
  }

  void updateManagementEndpointRuntime(bool master, const IPAddress& relayTarget, uint16_t relayPort,
                                       const Vector<IPAddress>& relayPeers) override
  {
    managementEndpointUpdates += 1;
    managementEndpointLastMaster = master;
    managementEndpointLastRelayTarget = relayTarget;
    managementEndpointLastRelayPort = relayPort;
    managementEndpointLastRelayPeers = relayPeers;
  }
};

class NoopBrainIaaS : public BrainIaaS {
public:

  void boot(void) override {}

  void spinMachines(CoroutineStack *coro, MachineLifetime lifetime, const MachineConfig& config, uint32_t count, bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    (void)coro;
    (void)lifetime;
    (void)config;
    (void)count;
    (void)newMachines;
    error.clear();
  }

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    (void)coro;
    (void)metro;
    (void)machines;
  }

  void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) override
  {
    (void)coro;
    (void)selfUUID;
    (void)brains;
    selfIsBrain = false;
  }

  void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.clear();
  }

  void reportHardwareFailure(uint128_t uuid, const String& report) override
  {
    (void)uuid;
    (void)report;
  }

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) override
  {
    (void)coro;
    (void)decommissionedIDs;
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.clear();
  }

  uint32_t supportedMachineKindsMask() const override
  {
    return 0;
  }
};

class TrackingBrainIaaS final : public NoopBrainIaaS {
public:

  bool providerFenceActive = false;
  bool rejectProviderFence = false;
  Vector<bool> providerFenceTransitions;
  uint32_t destroyCalls = 0;
  String destroyedCloudID;

  bool setProviderReconfigurationFenceActive(bool active) override
  {
    providerFenceTransitions.push_back(active);
    if (rejectProviderFence)
    {
      return false;
    }
    providerFenceActive = active;
    return true;
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    destroyCalls += 1;
    destroyedCloudID.assign(cloudID);
    failure.clear();
  }
};

static void suspendAndPopulateMachines(CoroutineStack& coro, bytell_hash_set<Machine *>& machines, Machine *machine, bool *resumed)
{
  co_await coro.suspend();

  if (machine != nullptr)
  {
    machines.insert(machine);
  }

  if (resumed != nullptr)
  {
    *resumed = true;
  }
}

static void suspendAndAppendMachineClaim(CoroutineStack& coro,
                                         Machine *machine,
                                         MachineTicket *appendedTicket,
                                         uint32_t *resumeCount,
                                         bool *reallocated)
{
  co_await coro.suspend();

  *resumeCount += 1;
  Machine::Claim *beforeAppend = machine->claims.data();
  Machine::Claim appended = {};
  appended.ticket = appendedTicket;
  appended.nFit = 3;
  machine->claims.push_back(std::move(appended));
  *reallocated = machine->claims.data() != beforeAppend;
}

static void suspendAndCountMachineClaimResume(CoroutineStack& coro, uint32_t *resumeCount)
{
  co_await coro.suspend();

  *resumeCount += 1;
}

class SuspendedGetMachinesBrainIaaS final : public NoopBrainIaaS {
public:

  Machine *machineToPublish = nullptr;
  bool resumedAfterSuspend = false;
  uint32_t getMachinesCalls = 0;

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    (void)metro;
    getMachinesCalls += 1;

    if (coro == nullptr)
    {
      if (machineToPublish != nullptr)
      {
        machines.insert(machineToPublish);
      }
      return;
    }

    suspendAndPopulateMachines(*coro, machines, machineToPublish, &resumedAfterSuspend);
  }
};

class StateUploadingGetMachinesBrainIaaS final : public NoopBrainIaaS {
public:

  TestBrain *brain = nullptr;
  Machine *machine = nullptr;
  ContainerPlan plan = {};
  bool deploymentPresentAtUpload = false;
  bool uploaded = false;

  void uploadPlan(const ContainerPlan& uploadedPlan)
  {
    String upload = {};
    uint32_t headerOffset = Message::appendHeader(upload, NeuronTopic::stateUpload);
    struct local_container_subnet6 fragment = {};
    fragment.dpfx = brain->brainConfig.datacenterFragment;
    fragment.mpfx[0] = static_cast<uint8_t>((machine->fragment >> 16) & 0xFF);
    fragment.mpfx[1] = static_cast<uint8_t>((machine->fragment >> 8) & 0xFF);
    fragment.mpfx[2] = static_cast<uint8_t>(machine->fragment & 0xFF);
    Message::appendAlignedBuffer<Alignment::one>(upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
    String serializedPlan = {};
    BitseryEngine::serialize(serializedPlan, uploadedPlan);
    Message::appendValue(upload, serializedPlan);
    Message::finish(upload, headerOffset);

    brain->testNeuronHandler(&machine->neuron, reinterpret_cast<Message *>(upload.data()));
    uploaded = true;
  }

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    (void)coro;
    (void)metro;
    failure.clear();
    if (brain == nullptr || machine == nullptr)
    {
      return;
    }

    machines.insert(machine);
    deploymentPresentAtUpload = brain->deployments.contains(plan.config.deploymentID());
    uploadPlan(plan);
  }
};

static bool stringContainsText(const String& haystack, const char *needle)
{
  const uint64_t length = std::strlen(needle);
  if (length > haystack.size()) return false;
  for (uint64_t offset = 0; offset + length <= haystack.size(); ++offset)
    if (std::memcmp(haystack.data() + offset, needle, length) == 0) return true;
  return false;
}

static BrainView *makePeer(uint128_t uuid, int64_t boottimens, uint32_t private4 = 0, const char *peerAddressText = nullptr)
{
  BrainView *peer = new BrainView();
  peer->uuid = uuid;
  peer->boottimens = boottimens;
  peer->registrationFresh = (uuid != 0 && boottimens != 0);
  peer->private4 = private4;
  if (peerAddressText != nullptr)
  {
    peer->peerAddress = IPAddress(peerAddressText, std::strchr(peerAddressText, ':') != nullptr);
    peer->peerAddressText.assign(peerAddressText);
  }
  return peer;
}

static ClusterMachine makeRetirementIdentity(
    uint128_t uuid,
    const char *cloudID = nullptr,
    const char *address = nullptr,
    int64_t creationTimeMs = 1)
{
  ClusterMachine identity = {};
  identity.uuid = uuid;
  identity.creationTimeMs = creationTimeMs;
  if (cloudID != nullptr)
  {
    identity.hasCloud = true;
    identity.backing = ClusterMachineBacking::cloud;
    identity.cloud.cloudID.assign(cloudID);
  }
  if (address != nullptr)
  {
    identity.ssh.address.assign(address);
    prodigyAppendUniqueClusterMachineAddress(identity.addresses.privateAddresses, address, 24);
  }
  return identity;
}

static bool installRetirementCarrier(
    TestBrain& brain,
    uint64_t retirementID,
    const ClusterMachine& identity,
    uint64_t topologyVersion = 0,
    bool evacuationComplete = false,
    bool destroyRequired = false,
    bool destroySucceeded = false)
{
  TestBrain::RetiredMachineIdentity retirement = {};
  retirement.id = retirementID;
  retirement.topologyVersion = topologyVersion;
  retirement.machine = identity;
  retirement.evacuationComplete = evacuationComplete;
  retirement.destroyRequired = destroyRequired;
  retirement.destroySucceeded = destroySucceeded;
  retirement.providerAbsent = identity.cloud.cloudID.empty();
  brain.retiredMachineIdentities.insert_or_assign(retirementID, std::move(retirement));
  brain.nextRetiredMachineIdentityID = retirementID + 1;
  return brain.writeMachineRetirementJournalCarrier();
}

static void makePeerDurablyActive(
    TestBrain& brain,
    BrainView *peer,
    uint64_t generation,
    int fslot)
{
  peer->connected = true;
  peer->isFixedFile = true;
  peer->fslot = fslot;
  TestBrain::MasterAuthorityReplicationPeerState& tracking =
      brain.masterAuthorityReplicationByPeer[peer];
  tracking.uuid = peer->uuid;
  tracking.bootNs = peer->boottimens;
  tracking.acknowledgedGeneration = generation;
}

class ScopedRing final {
public:

  bool created = false;

  ScopedRing()
  {
    if (Ring::getRingFD() <= 0)
    {
      Ring::createRing(8, 8, 32, 32, -1, -1, 0);
      created = true;
    }
  }

  ~ScopedRing()
  {
    if (created)
    {
      Ring::shutdownForExec();
    }
  }
};

class ArtifactIOExecQuiesceWaiter final : public TimeoutDispatcher {
public:
  ProdigyArtifactIO *artifactIO = nullptr;
  TimeoutPacket retry = {};
  bool complete = false;
  bool timedOut = false;
  uint32_t retries = 0;

  explicit ArtifactIOExecQuiesceWaiter(ProdigyArtifactIO *owner) : artifactIO(owner)
  {
    retry.dispatcher = this;
  }

  void queue(TimeoutPacket& packet, uint64_t milliseconds)
  {
    packet.clear();
    packet.setTimeoutMs(milliseconds);
    Ring::queueTimeout(&packet);
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet == &retry)
    {
      if (artifactIO != nullptr && artifactIO->quiesceForExec())
      {
        complete = true;
        Ring::exit = true;
      }
      else if (++retries < 300'000)
      {
        // A hang guard, not a deadline: the I/O worker finishes whatever disk
        // work it holds and exits when the scheduler runs it, which a loaded
        // host or shared disk can delay well past a second. 300'000 retries of
        // at least 1 ms is five minutes or more.
        queue(retry, 1);
      }
      else
      {
        timedOut = true;
        Ring::exit = true;
      }
    }
  }

  bool wait(void)
  {
    if (artifactIO == nullptr) return false;
    if (artifactIO->quiesceForExec()) return true;
    queue(retry, 1);
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    return complete && timedOut == false;
  }
};

static bool quiesceBrainArtifactIOForTest(BrainBase& brain)
{
  if (brain.artifactIO == nullptr)
  {
    return true;
  }

  ArtifactIOExecQuiesceWaiter waiter(brain.artifactIO.get());
  if (waiter.wait() == false)
  {
    return false;
  }

  brain.artifactIO.reset();
  return true;
}

class RingExitDeadline final : public TimeoutDispatcher {
public:

  TimeoutPacket packet = {};
  bool fired = false;

  explicit RingExitDeadline(int64_t timeoutMs)
  {
    packet.dispatcher = this;
    packet.setTimeoutMs(timeoutMs);
  }

  void arm(void)
  {
    Ring::queueTimeout(&packet);
  }

  void dispatchTimeout(TimeoutPacket *completed) override
  {
    if (completed == &packet)
    {
      fired = true;
      Ring::exit = true;
    }
  }
};

// Drive the production Brain send/receive callbacks through Ring while the
// other end deliberately drains only a small amount per tick.  This keeps a
// fragmented artifact in flight long enough for many actual heartbeat request
// and response frames without opening a listener or leaving the process netns.
class PacedArtifactHeartbeatPeer final : public TimeoutDispatcher {
public:
  TestSuite& suite;
  TestBrain& brain;
  BrainView& peer;
  int remoteFD = -1;
  ProdigyArtifactStream remote = {};
  TimeoutPacket tick = {};
  TimeoutPacket deadline = {};
  uint32_t completedArtifacts = 0;
  uint32_t ticks = 0;
  uint32_t heartbeatRequests = 0;
  uint32_t heartbeatResponsesSent = 0;
  uint32_t controlFramesQueued = 0;
  uint32_t controlFramesReceived = 0;
  uint32_t controlsQueuedWithCiphertext = 0;
  uint32_t targetHeartbeats = 30;
  uint32_t targetControls = 0;
  bool useTransportTLS = false;
  bool parseFailed = false;
  bool deadlineFired = false;

  PacedArtifactHeartbeatPeer(TestSuite& testSuite, TestBrain& testBrain,
                             BrainView& testPeer, int fd, bool tls = false,
                             uint32_t heartbeats = 30, uint32_t controls = 0)
      : suite(testSuite), brain(testBrain), peer(testPeer), remoteFD(fd),
        targetHeartbeats(heartbeats), targetControls(controls), useTransportTLS(tls)
  {
    remote.rBuffer.reserve(8192);
    remote.wBuffer.reserve(8192);
    tick.dispatcher = this;
    deadline.dispatcher = this;
    tick.setTimeoutMs(1);
    deadline.setTimeoutMs(2000);
  }

  void arm(void)
  {
    Ring::queueTimeout(&tick);
    Ring::queueTimeout(&deadline);
  }

  void drainRemote(void)
  {
    uint8_t bytes[4096] = {};
    const ssize_t received = ::recv(remoteFD, bytes, sizeof(bytes), MSG_DONTWAIT);
    if (received > 0)
    {
      if (useTransportTLS)
      {
        if (remote.rBuffer.remainingCapacity() < uint32_t(received))
        {
          remote.rBuffer.reserve(remote.rBuffer.size() + uint32_t(received));
        }
        std::memcpy(remote.rBuffer.pTail(), bytes, uint32_t(received));
        parseFailed = parseFailed || remote.decryptTransportTLS(uint32_t(received)) == false;
      }
      else
      {
        remote.rBuffer.append(bytes, uint32_t(received));
      }
      bool framingFailed = false;
      String failure = {};
      remote.extractMessages<Message>([&](Message *message) {
        if (message->topic == ProdigyBulkTransfer::fragmentTopic)
        {
          const auto result = remote.artifacts.consume(
              message,
              [&](String&&) { completedArtifacts += 1; },
              &failure);
          framingFailed = framingFailed || result == ProdigyBulkTransfer::ConsumeResult::invalid;
          return;
        }
        if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState)
        {
          uint8_t *args = message->args;
          String payload = {};
          Message::extractToString(args, payload);
          if (payload.size() < 64_KB ||
              uint8_t(payload[0]) != uint8_t(controlFramesReceived))
          {
            framingFailed = true;
            return;
          }
          controlFramesReceived += 1;
          return;
        }
        if (BrainTopic(message->topic) != BrainTopic::peerHeartbeat || message->isEcho())
        {
          framingFailed = true;
          return;
        }
        uint8_t *args = message->args;
        bool response = true;
        uint64_t nonce = 0;
        if (!Message::extractArg<ArgumentNature::fixed>(args, response) ||
            !Message::extractArg<ArgumentNature::fixed>(args, nonce) || response)
        {
          framingFailed = true;
          return;
        }
        heartbeatRequests += 1;
        Message::construct(remote.wBuffer, uint16_t(BrainTopic::peerHeartbeat), true, nonce);
      }, true, UINT32_MAX, 16, ProdigyWire::maxControlFrameBytes, framingFailed);
      parseFailed = parseFailed || framingFailed || failure.empty() == false;
    }

    const uint32_t available = remote.nBytesToSend();
    if (available > 0)
    {
      const ssize_t sent = ::send(remoteFD, remote.pBytesToSend(), available, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (sent > 0)
      {
        if (remote.transportTLSEnabled() == false || remote.wBuffer.outstandingBytes() > 0)
        {
          heartbeatResponsesSent += 1;
        }
        remote.consumeSentBytes(uint32_t(sent), false);
      }
      else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
      {
        parseFailed = true;
      }
    }
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet == &deadline)
    {
      deadlineFired = true;
      Ring::exit = true;
      return;
    }
    if (packet != &tick)
    {
      parseFailed = true;
      Ring::exit = true;
      return;
    }

    drainRemote();
    // Once the transfer has completed and the workload has observed its
    // requested replies, do not create a new probe merely because the Ring timer
    // fired before the last queued echo was received.  Keep pumping the real
    // peer until that already-issued nonce is acknowledged.
    if (completedArtifacts == 1 && controlFramesReceived == targetControls && peer.lastHeartbeatAckNonce >= targetHeartbeats)
    {
      if (peer.lastHeartbeatAckNonce == peer.lastHeartbeatSentNonce)
      {
        Ring::exit = true;
        return;
      }
      tick.setTimeoutMs(1);
      Ring::queueTimeout(&tick);
      return;
    }
    ticks += 1;
    brain.testRunBrainPeerHeartbeatTick();
    if (controlFramesQueued < targetControls &&
        (peer.hasBufferedTransportCiphertext() || peer.pendingSend || (ticks % 5) == 0))
    {
      String payload = {};
      payload.reserve(96_KB);
      payload.append(uint8_t(controlFramesQueued));
      while (payload.size() < 96_KB)
      {
        payload.append(uint8_t(payload.size()));
      }
      if (peer.hasBufferedTransportCiphertext() || peer.pendingSend)
      {
        controlsQueuedWithCiphertext += 1;
      }
      brain.queueBrainReplication(BrainTopic::replicateMasterAuthorityState, payload);
      controlFramesQueued += 1;
    }
    drainRemote();

    if (peer.lastHeartbeatAckNonce >= targetHeartbeats && completedArtifacts == 1 &&
        controlFramesReceived == targetControls &&
        peer.lastHeartbeatAckNonce == peer.lastHeartbeatSentNonce)
    {
      Ring::exit = true;
      return;
    }
    tick.setTimeoutMs(1);
    Ring::queueTimeout(&tick);
  }
};

static bool configurePacedTransportTLSRuntime(
    uint128_t uuid, const String& rootCertPem, const String& rootKeyPem,
    const String& certPem, const String& keyPem, String *failure)
{
  ProdigyTransportTLSBootstrap bootstrap = {};
  bootstrap.uuid = uuid;
  bootstrap.transport.generation = 1;
  bootstrap.transport.clusterRootCertPem = rootCertPem;
  bootstrap.transport.clusterRootKeyPem = rootKeyPem;
  bootstrap.transport.localCertPem = certPem;
  bootstrap.transport.localKeyPem = keyPem;
  return ProdigyTransportTLSRuntime::configure(bootstrap, failure);
}

template <typename... Args>
static Message *buildBrainMessage(String& buffer, BrainTopic topic, Args&&...args)
{
  buffer.clear();
  if (topic == BrainTopic::registration)
  {
    Message::construct(buffer, topic, std::forward<Args>(args)..., "test-kernel"_ctv, "portablelinux"_ctv, "1"_ctv);
  }
  else
  {
    Message::construct(buffer, topic, std::forward<Args>(args)...);
  }
  return reinterpret_cast<Message *>(buffer.data());
}

template <typename... Args>
static Message *buildNeuronMessage(String& buffer, NeuronTopic topic, Args&&...args)
{
  buffer.clear();
  Message::construct(buffer, topic, std::forward<Args>(args)...);
  return reinterpret_cast<Message *>(buffer.data());
}

template <typename... Args>
static Message *buildBrainEcho(String& buffer, BrainTopic topic, Args&&...args)
{
  buffer.clear();
  Message::appendEcho(buffer, topic, std::forward<Args>(args)...);
  return reinterpret_cast<Message *>(buffer.data());
}

static DeploymentPlan makeDeploymentPlan(uint16_t applicationID, uint64_t versionID)
{
  DeploymentPlan plan = {};
  plan.config.type = ApplicationType::stateless;
  plan.config.applicationID = applicationID;
  plan.config.versionID = versionID;
  plan.config.filesystemMB = 64;
  plan.config.storageMB = 128;
  plan.config.memoryMB = 256;
  plan.config.nLogicalCores = 1;
  plan.config.msTilHealthy = 1000;
  plan.config.sTilHealthcheck = 5;
  plan.config.sTilKillable = 30;
  plan.minimumSubscriberCapacity = 1;
  plan.isStateful = false;
  plan.stateless.nBase = 1;
  plan.stateless.maxPerRackRatio = 1.0f;
  plan.stateless.maxPerMachineRatio = 1.0f;
  plan.canaryCount = 1;
  plan.canariesMustLiveForMinutes = 5;
  plan.moveConstructively = true;
  return plan;
}

template <typename Handler>
static void forEachMessageInBuffer(String& buffer, Handler&& handler)
{
  uint8_t *cursor = buffer.data();
  uint8_t *end = buffer.data() + buffer.size();

  while (cursor < end)
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    if (message->size == 0)
    {
      break;
    }

    handler(message);
    cursor += message->size;
  }
}

static bool queuedBrainBundleUpdateOrTransition(String& buffer)
{
  bool found = false;
  forEachMessageInBuffer(buffer, [&](Message *message) {
    const BrainTopic topic = BrainTopic(message->topic);
    found = found || topic == BrainTopic::updateBundle || topic == BrainTopic::transitionToNewBundle;
  });
  return found;
}

static void runPendingDesignatedMasterRecoveryFixtures(TestSuite& suite)
{
  // These fixtures exercise the real missing-peer and gossip owners.  A
  // synthetic fixed-file index is not a transport: reconnect cleanup may
  // legitimately retire it, so give every participating peer an owned
  // descriptor and keep its other end until fixture teardown.
  auto installFixturePeerSocket = [&](BrainView *peer) {
    int fds[2] = {-1, -1};
    const bool created = peer != nullptr && ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0;
    suite.expect(created, "pending_designated_master_fixture_creates_peer_socket");
    if (!created) return -1;
    peer->fd = fds[0];
    Ring::installFDIntoFixedFileSlot(peer);
    const bool installed = peer->isFixedFile && peer->fslot >= 0;
    suite.expect(installed, "pending_designated_master_fixture_installs_peer_socket");
    if (!installed)
    {
      if (peer->fd >= 0) ::close(peer->fd);
      peer->fd = -1;
      ::close(fds[1]);
      return -1;
    }
    return fds[1];
  };
  auto cleanupFixturePeerSocket = [](BrainView *peer, int otherFD) {
    if (peer != nullptr)
    {
      if (peer->isFixedFile) Ring::uninstallFromFixedFileSlot(peer);
      else if (peer->fd >= 0) ::close(peer->fd);
    }
    if (otherFD >= 0) ::close(otherFD);
  };

  {
    ScopedRing scopedRing = {};

    char socketDirectoryTemplate[] = "/tmp/prodigy-pending-master-XXXXXX";
    char *socketDirectory = ::mkdtemp(socketDirectoryTemplate);
    suite.expect(socketDirectory != nullptr,
                 "brain_missing_pending_designated_master_majority_socket_directory_created");
    if (socketDirectory == nullptr)
    {
      return;
    }
    String socketPath = {};
    socketPath.assign(socketDirectory);
    socketPath.append("/mothership.sock"_ctv);
    prodigyTestRequireSocketPathFits(std::string_view(reinterpret_cast<const char *>(socketPath.data()), socketPath.size()));
    ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x123);
    brain.hasCompletedInitialMasterElection = true;
    brain.noMasterYet = true;
    brain.weAreMaster = false;
    brain.overrideMetroReachabilityCheck = true;
    brain.forcedConnectedMajorityAfterMetroCheck = true;
    brain.forcedReachableSwitchMajority = true;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *designatedPeer = makePeer(uint128_t(0x220), 20, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    designatedPeer->connected = true;
    const int designatedPeerFD = installFixturePeerSocket(designatedPeer);
    brain.pendingDesignatedMasterPeerKey = designatedPeer->uuid;
    brain.brains.insert(designatedPeer);

    BrainView *reachablePeer = makePeer(uint128_t(0x200), 21, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    reachablePeer->connected = true;
    reachablePeer->isMasterMissing = true;
    const int reachablePeerFD = installFixturePeerSocket(reachablePeer);
    brain.brains.insert(reachablePeer);

    brain.testBrainMissing(designatedPeer);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(reachablePeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    suite.expect(designatedPeer->quarantined,
                 "brain_missing_pending_designated_master_quarantines_unavailable_designated_peer");
    suite.expect(sawMasterMissingFrame,
                 "brain_missing_pending_designated_master_gossips_to_reachable_majority_peer");
    suite.expect(brain.weAreMaster && brain.noMasterYet == false && brain.pendingDesignatedMasterPeerKey == 0,
                 "brain_missing_pending_designated_master_majority_agreement_elects_and_clears_designation");

    brain.brains.erase(designatedPeer);
    brain.brains.erase(reachablePeer);
    cleanupFixturePeerSocket(designatedPeer, designatedPeerFD);
    cleanupFixturePeerSocket(reachablePeer, reachablePeerFD);
    delete designatedPeer;
    delete reachablePeer;
    ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
    ::unlink(socketPath.c_str());
    ::rmdir(socketDirectory);
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = true;
    brain.weAreMaster = false;

    BrainView *designatedPeer = makePeer(uint128_t(0x420), 30, IPAddress("10.0.0.21", false).v4, "10.0.0.21");
    designatedPeer->connected = true;
    const int designatedPeerFD = installFixturePeerSocket(designatedPeer);
    brain.pendingDesignatedMasterPeerKey = designatedPeer->uuid;
    brain.brains.insert(designatedPeer);

    BrainView *ordinaryPeer = makePeer(uint128_t(0x430), 31, IPAddress("10.0.0.22", false).v4, "10.0.0.22");
    ordinaryPeer->connected = true;
    const int ordinaryPeerFD = installFixturePeerSocket(ordinaryPeer);
    brain.brains.insert(ordinaryPeer);

    brain.testBrainMissing(ordinaryPeer);

    suite.expect(ordinaryPeer->quarantined,
                 "brain_missing_pending_designated_master_quarantines_unavailable_ordinary_peer");
    suite.expect(brain.isMasterMissing == false,
                 "brain_missing_pending_designated_master_does_not_treat_ordinary_peer_as_master");
    suite.expect(designatedPeer->wBuffer.size() == 0,
                 "brain_missing_pending_designated_master_does_not_gossip_for_ordinary_peer");

    brain.brains.erase(designatedPeer);
    brain.brains.erase(ordinaryPeer);
    cleanupFixturePeerSocket(designatedPeer, designatedPeerFD);
    cleanupFixturePeerSocket(ordinaryPeer, ordinaryPeerFD);
    delete designatedPeer;
    delete ordinaryPeer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 4;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;
    brain.noMasterYet = true;
    brain.weAreMaster = false;
    brain.overrideMetroReachabilityCheck = true;
    brain.forcedConnectedMajorityAfterMetroCheck = false;
    brain.forcedReachableSwitchMajority = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.30", false);
    brain.localBrainPeerAddressText = "10.0.0.30"_ctv;

    BrainView *designatedPeer = makePeer(uint128_t(0x520), 40, IPAddress("10.0.0.31", false).v4, "10.0.0.31");
    designatedPeer->connected = true;
    const int designatedPeerFD = installFixturePeerSocket(designatedPeer);
    brain.pendingDesignatedMasterPeerKey = designatedPeer->uuid;
    brain.brains.insert(designatedPeer);

    BrainView *reachablePeer = makePeer(uint128_t(0x530), 41, IPAddress("10.0.0.32", false).v4, "10.0.0.32");
    reachablePeer->connected = true;
    reachablePeer->isMasterMissing = true;
    const int reachablePeerFD = installFixturePeerSocket(reachablePeer);
    brain.brains.insert(reachablePeer);

    brain.testBrainMissing(designatedPeer);

    suite.expect(brain.metroReachabilityChecks == 1,
                 "brain_missing_pending_designated_master_checks_insufficient_majority");
    suite.expect(brain.isMasterMissing == false && brain.noMasterYet && brain.weAreMaster == false && reachablePeer->isMasterBrain == false,
                 "brain_missing_pending_designated_master_insufficient_majority_does_not_elect");

    brain.brains.erase(designatedPeer);
    brain.brains.erase(reachablePeer);
    cleanupFixturePeerSocket(designatedPeer, designatedPeerFD);
    cleanupFixturePeerSocket(reachablePeer, reachablePeerFD);
    delete designatedPeer;
    delete reachablePeer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.hasCompletedInitialMasterElection = true;
    brain.noMasterYet = false;
    brain.weAreMaster = false;

    BrainView *commandPeer = makePeer(uint128_t(0x620), 50, IPAddress("10.0.0.41", false).v4, "10.0.0.41");
    commandPeer->connected = true;
    const int commandPeerFD = installFixturePeerSocket(commandPeer);
    brain.brains.insert(commandPeer);

    BrainView *designatedPeer = makePeer(uint128_t(0x630), 51, IPAddress("10.0.0.42", false).v4, "10.0.0.42");
    designatedPeer->connected = false;
    designatedPeer->quarantined = true;
    const int designatedPeerFD = installFixturePeerSocket(designatedPeer);
    brain.brains.insert(designatedPeer);

    String buffer = {};
    Message *message = buildBrainMessage(buffer,
                                         BrainTopic::relinquishMasterStatus,
                                         uint8_t(0),
                                         designatedPeer->uuid);
    brain.testBrainHandler(commandPeer, message);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(commandPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    suite.expect(brain.pendingDesignatedMasterPeerKey == designatedPeer->uuid,
                 "relinquish_unavailable_designated_master_preserves_designation_for_recovery");
    suite.expect(brain.isMasterMissing,
                 "relinquish_unavailable_designated_master_starts_majority_recovery");
    suite.expect(sawMasterMissingFrame,
                 "relinquish_unavailable_designated_master_gossips_to_command_peer");

    brain.brains.erase(commandPeer);
    brain.brains.erase(designatedPeer);
    cleanupFixturePeerSocket(commandPeer, commandPeerFD);
    cleanupFixturePeerSocket(designatedPeer, designatedPeerFD);
    delete commandPeer;
    delete designatedPeer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.hasCompletedInitialMasterElection = true;
    brain.noMasterYet = true;
    brain.weAreMaster = false;

    BrainView *commandPeer = makePeer(uint128_t(0x720), 60, IPAddress("10.0.0.51", false).v4, "10.0.0.51");
    commandPeer->connected = true;
    const int commandPeerFD = installFixturePeerSocket(commandPeer);
    brain.brains.insert(commandPeer);

    BrainView *designatedPeer = makePeer(uint128_t(0x730), 61, IPAddress("10.0.0.52", false).v4, "10.0.0.52");
    designatedPeer->connected = false;
    designatedPeer->quarantined = true;
    const int designatedPeerFD = installFixturePeerSocket(designatedPeer);
    brain.pendingDesignatedMasterPeerKey = designatedPeer->uuid;
    brain.brains.insert(designatedPeer);

    String buffer = {};
    Message *message = buildBrainMessage(buffer,
                                         BrainTopic::peerHeartbeat,
                                         false,
                                         uint64_t(1));
    brain.testBrainHandler(commandPeer, message);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(commandPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    suite.expect(brain.isMasterMissing,
                 "peer_heartbeat_restored_unavailable_designated_master_starts_majority_recovery");
    suite.expect(sawMasterMissingFrame,
                 "peer_heartbeat_restored_unavailable_designated_master_gossips_to_surviving_peer");

    brain.brains.erase(commandPeer);
    brain.brains.erase(designatedPeer);
    cleanupFixturePeerSocket(commandPeer, commandPeerFD);
    cleanupFixturePeerSocket(designatedPeer, designatedPeerFD);
    delete commandPeer;
    delete designatedPeer;
  }
}

static void runStrandedFollowerReconnectFixture(TestSuite& suite)
{
  ScopedRing scopedRing = {};

  TestBrain brain = {};
  brain.localBrainPeerAddress = IPAddress("127.0.0.20", false);
  brain.localBrainPeerAddressText = "127.0.0.20"_ctv;
  brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"127.0.0.20"_ctv, 32});
  brain.brainPeerHeartbeatIntervalMs = 1;
  brain.brainPeerHeartbeatTimeoutMs = 1000;

  BrainView strandedPeer = {};
  strandedPeer.uuid = uint128_t(0x0613);
  strandedPeer.boottimens = 223;
  strandedPeer.peerAddress = IPAddress("127.0.0.18", false);
  strandedPeer.peerAddressText = "127.0.0.18"_ctv;
  strandedPeer.quarantined = true;
  strandedPeer.reconnectAfterClose = true;
  int stalePair[2] = {-1, -1};
  suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stalePair) == 0,
               "stranded_follower_reconnect_fixture_creates_direct_fd");
  if (stalePair[0] >= 0)
  {
    brain.brains.insert(&strandedPeer);
    brain.testArmBrainReconnectWaiter(&strandedPeer, 1, true);
    TimeoutPacket *reconnect = brain.testGetBrainReconnectWaiter(&strandedPeer);
    suite.expect(reconnect != nullptr, "stranded_follower_reconnect_arms_timeout");
    strandedPeer.fd = stalePair[0];
    if (reconnect != nullptr)
    {
      brain.testDispatchTimeout(reconnect);
    }
    suite.expect(brain.testHasBrainReconnectWaiter(&strandedPeer) == false,
                 "stranded_follower_reconnect_timeout_consumes_waiter");
    suite.expect(strandedPeer.connectAttemptPending(), "stranded_follower_reconnect_redials_expired_direct_fd");
    suite.expect(strandedPeer.isFixedFile && strandedPeer.fslot >= 0,
                 "stranded_follower_reconnect_replaces_direct_fd");
    brain.brains.erase(&strandedPeer);
    if (strandedPeer.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&strandedPeer);
    }
    else if (strandedPeer.fd >= 0)
    {
      ::close(strandedPeer.fd);
    }
    if (stalePair[1] >= 0)
    {
      ::close(stalePair[1]);
    }
  }
  {
    // A missing-master transition can consume the retry timer created by the
    // close path. A canonical follower must still reconnect after quarantine,
    // including when it is the only remaining voter until the master restarts.
    TestBrain follower = {};
    follower.iaas = new NoopBrainIaaS();
    follower.nBrains = 3;
    follower.noMasterYet = false;
    follower.weAreMaster = false;
    follower.localBrainPeerAddress = IPAddress("127.0.0.1", false);
    follower.localBrainPeerAddressText = "127.0.0.1"_ctv;
    follower.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});
    BrainView master = {};
    master.uuid = uint128_t(0x0713);
    master.boottimens = 223;
    master.isMasterBrain = true;
    master.weConnectToIt = true;
    master.reconnectAfterClose = true;
    master.peerAddress = IPAddress("127.0.0.18", false);
    master.peerAddressText = "127.0.0.18"_ctv;
    master.connectTimeoutMs = 250;
    master.nDefaultAttemptsBudget = 4;
    follower.brains.insert(&master);
    follower.testArmBrainReconnectWaiter(&master, 1000, true);
    suite.expect(follower.testHasBrainReconnectWaiter(&master),
                 "missing_master_follower_starts_with_close_owned_retry");
    follower.testBrainMissing(&master);
    suite.expect(master.quarantined && follower.isMasterMissing && !follower.weAreMaster,
                 "missing_master_follower_preserves_quorum_fence");
    suite.expect(master.connectAttemptPending(),
                 "missing_master_follower_resumes_connect_after_canceling_close_retry");
    suite.expect(master.isFixedFile && master.fslot >= 0,
                 "missing_master_follower_installs_reconnecting_transport");
    follower.brains.erase(&master);
    if (master.isFixedFile) Ring::uninstallFromFixedFileSlot(&master);
    else if (master.fd >= 0) ::close(master.fd);
  }
  {
    // The same current-master report can arrive again after the peer is
    // already quarantined.  Its persistent retry is the only reconnect owner
    // then: retaining it must not leave an inert fixed-file generation or
    // create a second concurrent connect.
    TestBrain follower = {};
    follower.iaas = new NoopBrainIaaS();
    follower.nBrains = 3;
    follower.noMasterYet = false;
    follower.weAreMaster = false;
    follower.localBrainPeerAddress = IPAddress("127.0.0.1", false);
    follower.localBrainPeerAddressText = "127.0.0.1"_ctv;
    follower.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});
    BrainView master = {};
    master.uuid = uint128_t(0x0714);
    master.boottimens = 224;
    master.isMasterBrain = true;
    master.quarantined = true;
    master.reconnectAfterClose = true;
    master.peerAddress = IPAddress("127.0.0.19", false);
    master.peerAddressText = "127.0.0.19"_ctv;
    master.connectTimeoutMs = 250;
    master.nDefaultAttemptsBudget = 4;
    int stalePair[2] = {-1, -1};
    const bool madePair = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stalePair) == 0;
    suite.expect(madePair, "missing_master_repeated_follower_creates_owned_stale_transport");
    if (madePair)
    {
      master.fd = stalePair[0];
      Ring::installFDIntoFixedFileSlot(&master);
      suite.expect(master.isFixedFile && master.fslot >= 0,
                    "missing_master_repeated_follower_installs_owned_stale_transport");
      follower.brains.insert(&master);
      follower.testArmBrainReconnectWaiter(&master, 1000, true);
      TimeoutPacket *firstRetry = follower.testGetBrainReconnectWaiter(&master);
      suite.expect(firstRetry != nullptr && !master.isFixedFile && master.fd < 0,
                    "missing_master_repeated_follower_owns_persistent_retry_after_retiring_stale_transport");

      follower.testBrainMissing(&master);
      TimeoutPacket *retainedRetry = follower.testGetBrainReconnectWaiter(&master);
      suite.expect(retainedRetry != nullptr && master.connectAttemptPending() == false &&
                       master.isFixedFile == false && master.fd < 0,
                   "missing_master_repeated_follower_preserves_persistent_retry_without_concurrent_io");
      if (retainedRetry != nullptr)
      {
        follower.testDispatchTimeout(retainedRetry);
      }
      suite.expect(follower.testHasBrainReconnectWaiter(&master) == false && master.connectAttemptPending() &&
                       master.isFixedFile && master.fslot >= 0,
                   "missing_master_repeated_follower_retry_callback_redials_owned_transport");
      follower.brains.erase(&master);
      if (master.isFixedFile) Ring::uninstallFromFixedFileSlot(&master);
      else if (master.fd >= 0) ::close(master.fd);
      ::close(stalePair[1]);
    }
  }

}

// A failed first outbound connect has transportEpoch == 0.  Drive its real
// close CQE rather than calling closeHandler on a pre-activated transport: the
// latter cannot cover the epoch-zero duplicate-close guard.
static void runInitialConnectFailureRetryFixture(TestSuite& suite)
{
  ScopedRing scopedRing = {};

  TestBrain brain = {};
  brain.iaas = new NoopBrainIaaS();
  brain.nBrains = 3;
  brain.weAreMaster = false;
  brain.noMasterYet = false;
  brain.localBrainPeerAddress = IPAddress("127.0.0.1", false);
  brain.localBrainPeerAddressText = "127.0.0.1"_ctv;
  brain.localBrainPeerAddresses.push_back(
      ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});

  BrainView *peer = makePeer(uint128_t(0x31f1), 101, IPAddress("127.0.0.18", false).v4, "127.0.0.18");
  peer->registrationFresh = false;
  peer->weConnectToIt = true;
  peer->reconnectAfterClose = true;
  peer->connectTimeoutMs = 250;
  peer->nDefaultAttemptsBudget = 7;
  peer->nAttemptsBudget = 7;
  brain.brains.insert(peer);

  int pair[2] = {-1, -1};
  const bool madePair = (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
  suite.expect(madePair, "initial_connect_failure_retry_creates_transport_fixture");
  if (madePair)
  {
    peer->fd = pair[0];
    Ring::installFDIntoFixedFileSlot(peer);
    suite.expect(peer->isFixedFile && peer->fslot >= 0,
                 "initial_connect_failure_retry_installs_initial_fixed_transport");
    suite.expect(peer->uuid != 0 && peer->transportEpoch == 0,
                 "initial_connect_failure_retry_starts_known_follower_at_epoch_zero");

    RingInterface *previousInterfacer = Ring::interfacer;
    auto previousLifecycler = Ring::lifecycler;
    Ring::interfacer = &brain;
    Ring::lifecycler = nullptr;
    brain.testConnectHandler(peer, -ECONNREFUSED);
    suite.expect(Ring::socketIsClosing(peer),
                 "initial_connect_failure_retry_failed_connect_queues_production_close");

    RingExitDeadline completionDeadline(40);
    Ring::exit = false;
    completionDeadline.arm();
    Ring::start();
    Ring::exit = false;
    Ring::interfacer = previousInterfacer;
    Ring::lifecycler = previousLifecycler;

    TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
    suite.expect(peer->transportEpoch == 0 && peer->queuedCloseTransportEpoch == 0,
                 "initial_connect_failure_retry_close_completion_retains_epoch_zero_identity");
    suite.expect(reconnectWaiter != nullptr,
                 "initial_connect_failure_retry_close_completion_arms_reconnect_waiter");
    suite.expect(peer->isFixedFile == false && peer->fslot < 0 && peer->connectAttemptPending() == false,
                 "initial_connect_failure_retry_defers_redial_until_waiter");

    const uint32_t attemptsBeforeDuplicateClose = peer->nConnectionAttempts;
    const uint32_t budgetBeforeDuplicateClose = peer->nAttemptsBudget;
    const int64_t deadlineBeforeDuplicateClose = peer->attemptDeadlineMs;
    brain.testCloseHandler(peer);
    suite.expect(brain.testGetBrainReconnectWaiter(peer) == reconnectWaiter,
                 "initial_connect_failure_retry_duplicate_close_preserves_reconnect_waiter");
    suite.expect(peer->nConnectionAttempts == attemptsBeforeDuplicateClose &&
                     peer->nAttemptsBudget == budgetBeforeDuplicateClose &&
                     peer->attemptDeadlineMs == deadlineBeforeDuplicateClose,
                 "initial_connect_failure_retry_duplicate_close_preserves_retry_budget");
    suite.expect(peer->isFixedFile == false && peer->fslot < 0 && peer->connectAttemptPending() == false,
                 "initial_connect_failure_retry_duplicate_close_does_not_redial");

    if (reconnectWaiter != nullptr)
    {
      brain.testDispatchTimeout(reconnectWaiter);
    }
    suite.expect(brain.testHasBrainReconnectWaiter(peer) == false,
                 "initial_connect_failure_retry_waiter_dispatch_consumes_waiter");
    const IPAddress loopbackSource("127.0.0.1", false);
    suite.expect(peer->saddrLen == sizeof(struct sockaddr_in) &&
                     peer->saddr<struct sockaddr_in>()->sin_family == AF_INET &&
                     peer->saddr<struct sockaddr_in>()->sin_addr.s_addr == loopbackSource.v4,
                 "initial_connect_failure_retry_configures_loopback_source");
    const bool retryArmed = peer->isFixedFile && peer->fslot >= 0 && peer->connectAttemptPending();
    suite.expect(retryArmed, "initial_connect_failure_retry_waiter_dispatch_arms_new_connect");
  }

  if (peer->isFixedFile)
  {
    Ring::uninstallFromFixedFileSlot(peer);
  }
  else if (peer->fd >= 0)
  {
    ::close(peer->fd);
  }
  if (pair[1] >= 0)
  {
    ::close(pair[1]);
  }
  brain.brains.erase(peer);
  delete peer;
}

// A canonical connector can lose a prior master after its close CQE has
// already armed reconnect and missing waiters. When that missing waiter fires,
// it cancels the reconnect waiter and configures a raw socket while still a
// follower. Promotion then makes heartbeat convergence responsible for retiring
// that stale raw generation and rearming the canonical connect.
static void runPromotedCanonicalConnectorRecoveryFixture(TestSuite& suite, TestNeuron& neuron)
{
  ScopedRing scopedRing = {};

  TestBrain brain = {};
  brain.iaas = new NoopBrainIaaS();
  brain.nBrains = 3;
  brain.weAreMaster = false;
  brain.noMasterYet = false;
  brain.localBrainPeerAddress = IPAddress("127.0.0.1", false);
  brain.localBrainPeerAddressText = "127.0.0.1"_ctv;
  brain.localBrainPeerAddresses.push_back(
      ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});

  const uint128_t savedNeuronUUID = neuron.uuid;
  neuron.uuid = uint128_t(0x490f);
  BrainView *peer = makePeer(uint128_t(0xa977), 102, IPAddress("127.0.0.18", false).v4, "127.0.0.18");
  peer->connected = true;
  peer->isMasterBrain = true;
  peer->existingMasterUUID = peer->uuid;
  peer->weConnectToIt = brain.testShouldWeConnectToBrain(peer);
  peer->connectTimeoutMs = 250;
  peer->nDefaultAttemptsBudget = 4;
  brain.brains.insert(peer);

  suite.expect(peer->weConnectToIt,
               "promoted_canonical_connector_recovery_lower_uuid_owns_outbound_link");

  int pair[2] = {-1, -1};
  int peerFD = -1;
  const bool installed = (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
  suite.expect(installed,
               "promoted_canonical_connector_recovery_installs_prior_master_transport");
  if (installed)
  {
    peer->fd = pair[0];
    peerFD = pair[1];
    Ring::installFDIntoFixedFileSlot(peer);
    suite.expect(peer->isFixedFile && peer->fslot >= 0,
                 "promoted_canonical_connector_recovery_installs_prior_master_fixed_slot");
    RingInterface *previousInterfacer = Ring::interfacer;
    auto previousLifecycler = Ring::lifecycler;
    Ring::interfacer = &brain;
    Ring::lifecycler = nullptr;
    Ring::queueClose(peer);
    RingExitDeadline closeDeadline(40);
    Ring::exit = false;
    closeDeadline.arm();
    Ring::start();
    Ring::exit = false;
    Ring::interfacer = previousInterfacer;
    Ring::lifecycler = previousLifecycler;

    TimeoutPacket *missingWaiter = brain.testGetBrainWaiter(peer);
    suite.expect(closeDeadline.fired,
                 "promoted_canonical_connector_recovery_runs_post_close_wait_window");
    suite.expect(missingWaiter != nullptr && brain.testHasBrainReconnectWaiter(peer),
                 "promoted_canonical_connector_recovery_close_arms_missing_and_reconnect_waiters");
    if (missingWaiter != nullptr)
    {
      brain.testDispatchTimeout(missingWaiter);
    }

    suite.expect(peer->quarantined && peer->isFixedFile && peer->fslot >= 0 &&
                     peer->connectAttemptPending() && brain.testHasBrainReconnectWaiter(peer) == false,
                 "promoted_canonical_connector_recovery_missing_follower_already_resumes_connect");

    const int reconnectSlot = peer->fslot;
    const uint32_t reconnectEpoch = peer->transportEpoch;
    brain.weAreMaster = true;
    brain.testRunBrainPeerHeartbeatTick();
    suite.expect(peer->connectAttemptPending() && peer->fslot == reconnectSlot &&
                     peer->transportEpoch == reconnectEpoch,
                 "promoted_canonical_connector_recovery_promoted_heartbeat_preserves_pending_connect");
  }

  brain.testEraseBrainWaiter(peer);
  brain.testEraseBrainReconnectWaiter(peer);
  if (peer->isFixedFile)
  {
    Ring::uninstallFromFixedFileSlot(peer);
  }
  else if (peer->fd >= 0)
  {
    ::close(peer->fd);
  }
  if (peerFD >= 0)
  {
    ::close(peerFD);
  }
  brain.brains.erase(peer);
  delete peer;
  neuron.uuid = savedNeuronUUID;
}

static bool queuedRegistrationAdvertisesMaster(String& buffer, uint128_t& advertisedMasterUUID)
{
  bool found = false;
  forEachMessageInBuffer(buffer, [&](Message *message) {
    if (found || BrainTopic(message->topic) != BrainTopic::registration)
    {
      return;
    }

    uint8_t *args = message->args;
    uint128_t registeredUUID = 0;
    int64_t registeredBoottimens = 0;
    uint64_t registeredVersion = 0;
    uint128_t existingMasterUUID = 0;
    if (Message::extractArg<ArgumentNature::fixed>(args, registeredUUID) &&
        Message::extractArg<ArgumentNature::fixed>(args, registeredBoottimens) &&
        Message::extractArg<ArgumentNature::fixed>(args, registeredVersion) &&
        Message::extractArg<ArgumentNature::fixed>(args, existingMasterUUID))
    {
      advertisedMasterUUID = existingMasterUUID;
      found = true;
    }
  });
  return found;
}

// The Mothership management endpoint: configured only through the master,
// replicated as authority state, served on every Brain. The master serves
// locally; a follower relays to the current master.
static void runManagementEndpointLifecycleFixtures(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  char socketDirectoryTemplate[] = "/tmp/prodigy-brain-mgmt-XXXXXX";
  char *socketDirectory = ::mkdtemp(socketDirectoryTemplate);
  suite.expect(socketDirectory != nullptr, "management_endpoint_socket_dir_created");
  if (socketDirectory == nullptr) return;
  String socketPath = {};
  socketPath.assign(socketDirectory);
  socketPath.append("/mothership.sock"_ctv);
  prodigyTestRequireSocketPathFits(std::string_view(reinterpret_cast<const char *>(socketPath.data()), socketPath.size()));
  const char *previousSocketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
  String previousSocketPathText = {};
  if (previousSocketPath != nullptr) previousSocketPathText.assign(previousSocketPath);
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  MothershipManagementEndpointConfig endpoint = {};
  endpoint.address[0] = 0x20;
  endpoint.address[1] = 0x01;
  endpoint.address[2] = 0x0d;
  endpoint.address[3] = 0xb8;
  endpoint.address[15] = 0x42;
  endpoint.port = 8443;
  endpoint.clusterStaticPrivateKey.fill(0xA5);
  endpoint.mothershipStaticPublicKey.fill(0x5C);
  endpoint.psk.fill(0x3E);

  {
    TestBrain brain = {};
    NoopBrainIaaS provider = {};
    brain.iaas = &provider;
    brain.brainConfig.clusterUUID = uint128_t(0x77);
    brain.weAreMaster = false;

    // Only the master accepts configuration.
    MothershipManagementEndpointConfigureRequest request = {};
    request.config = endpoint;
    String failure = {};
    suite.expect(!brain.applyMothershipManagementEndpointConfigure(request, failure) && failure.size() > 0,
                 "management_endpoint_configure_is_refused_on_a_follower");

    // A replicated config starts the runtime on a follower, relaying to the
    // live master's peer address.
    BrainView *first = makePeer(uint128_t(0x201), 20, 0, "10.0.0.12");
    first->isMasterBrain = true;
    first->connected = true;
    first->isFixedFile = true;
    first->fslot = 71;
    BrainView *second = makePeer(uint128_t(0x202), 21, 0, "fd00:10::13");
    second->connected = true;
    second->isFixedFile = true;
    second->fslot = 72;
    brain.brains.insert(first);
    brain.brains.insert(second);
    ProdigyPersistentMasterAuthorityPackage package = {};
    package.runtimeState.generation = 38;
    package.runtimeState.mothershipManagementEndpoint = endpoint;
    package.runtimeState.lateLaunchHealthGraces.push_back(
        {uint128_t(0x38A1), 0x38A2000000000001, Time::now<TimeResolution::ms>() + 30000});
    String bytes = {};
    BitseryEngine::serialize(bytes, package);
    ProdigyPersistentMasterAuthorityPackage restored = {};
    suite.expect(BitseryEngine::deserializeSafe(bytes, restored) &&
                     brain.applyPersistentMasterAuthorityPackage(restored) &&
                     brain.lateLaunchHealthGraces == package.runtimeState.lateLaunchHealthGraces,
                 "management_endpoint_follower_restores_held_launch_and_original_deadline");
    suite.expect(brain.managementEndpointStarts == 1 && brain.managementEndpointStartedPort == 8443 &&
                     brain.managementEndpointControlPath.equals(socketPath),
                 "management_endpoint_replicated_config_starts_the_runtime_on_a_follower");
    suite.expect(brain.managementEndpointUpdates == 1 && brain.managementEndpointLastMaster == false &&
                     brain.managementEndpointLastRelayTarget.equals(first->peerAddress) &&
                     brain.managementEndpointLastRelayPort == 8443 && brain.managementEndpointLastRelayPeers.size() == 2,
                 "management_endpoint_follower_relays_to_the_current_master");

    const in6_addr mapped = TestBrain::managementEndpointRelayPeerAddress(first->peerAddress);
    const uint8_t expectedMapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 12};
    const in6_addr native = TestBrain::managementEndpointRelayPeerAddress(second->peerAddress);
    suite.expect(std::memcmp(mapped.s6_addr, expectedMapped, 16) == 0 &&
                     std::memcmp(native.s6_addr, second->peerAddress.v6, 16) == 0,
                 "management_endpoint_relay_peers_map_ipv4_to_v4_mapped_ipv6");

    // Nothing changed: no restart, no update.
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 1 && brain.managementEndpointUpdates == 1,
                 "management_endpoint_reconcile_is_idle_when_nothing_changed");

    // The relay target follows a master change.
    first->isMasterBrain = false;
    second->isMasterBrain = true;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointUpdates == 2 && brain.managementEndpointLastRelayTarget.equals(second->peerAddress) &&
                     brain.managementEndpointStarts == 1,
                 "management_endpoint_relay_target_follows_the_master");

    MothershipConnectivityStatusReport followerReport = {};
    brain.describeMothershipManagementEndpoint(followerReport);
    String followerLine = {};
    followerReport.stringify(followerLine);
    suite.expect(stringContainsText(followerLine, "managementEndpoint+ssh [2001:db8::42]:8443") &&
                     stringContainsText(followerLine, "role=relay->fd00:10::13") &&
                     stringContainsText(followerLine, "outside every registered switchboardFleet prefix") &&
                     stringContainsText(followerLine, "no machine BGP-announces it") &&
                     !stringContainsText(followerLine, "cannot steer"),
                 "management_endpoint_status_line_reports_relay_and_unavailable_steering");

    // With no live master the follower still listens but cannot relay.
    second->isMasterBrain = false;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointLastRelayPort == 0 && brain.managementEndpointLastRelayTarget.isNull(),
                 "management_endpoint_follower_without_master_clears_the_relay_target");

    brain.brains.erase(first);
    brain.brains.erase(second);
    delete first;
    delete second;

    // A rotated config restarts the runtime with the new port.
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.port = 9443;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStops == 1 && brain.managementEndpointStarts == 2 &&
                     brain.managementEndpointStartedPort == 9443,
                 "management_endpoint_config_change_restarts_the_runtime");
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.port = 8443;
    brain.reconcileMothershipManagementEndpoint();

    // Election makes the runtime serve locally and the master accept
    // configuration; forfeit returns it to relaying.
    Machine self = {};
    self.uuid = thisNeuron ? thisNeuron->uuid : uint128_t(0);
    self.fragment = 0x11;
    Machine sibling = {};
    sibling.uuid = uint128_t(0x9902);
    sibling.fragment = 0x12;
    brain.machines.insert(&self);
    brain.machines.insert(&sibling);
    brain.machinesByUUID.insert_or_assign(self.uuid, &self);
    brain.machinesByUUID.insert_or_assign(sibling.uuid, &sibling);
    const bool elected = brain.testSelfElectAsMaster("management-endpoint");
    suite.expect(elected && brain.weAreMaster && brain.managementEndpointLastMaster,
                 "management_endpoint_master_flag_follows_election");
    suite.expect(elected && brain.masterAuthorityRuntimeState.mothershipManagementEndpoint == endpoint &&
                     brain.lateLaunchHealthGraces == package.runtimeState.lateLaunchHealthGraces &&
                     brain.masterAuthorityRuntimeState.lateLaunchHealthGraces == package.runtimeState.lateLaunchHealthGraces,
                 "management_endpoint_election_preserves_the_held_launch_in_replicated_authority");
    suite.expect(brain.applyMothershipManagementEndpointConfigure(request, failure),
                 "management_endpoint_configure_is_accepted_on_the_master");

    // A crashed former master's Neuron re-registers with no memory of the
    // /128 it left on lo. The registration sync itself must carry the
    // master's "address, no port" verdict so that Neuron removes it.
    {
      sibling.neuron.machine = &sibling;
      sibling.neuron.isFixedFile = true;
      sibling.neuron.fslot = 9;
      sibling.neuron.connected = true;
      sibling.neuron.pendingSend = true;
      sibling.neuron.ioGeneration = 3;
      sibling.neuron.wBuffer.clear();
      brain.sendNeuronSwitchboardStateSync(&sibling, false);
      uint32_t deliveries = 0;
      SwitchboardManagementEndpointDelivery reregistered = {};
      forEachMessageInBuffer(sibling.neuron.wBuffer, [&](Message *message) {
        if (NeuronTopic(message->topic) != NeuronTopic::configureManagementEndpointDelivery) return;
        deliveries += 1;
        uint8_t *args = message->args;
        String serialized = {};
        Message::extractToStringView(args, serialized);
        (void)BitseryEngine::deserializeSafe(serialized, reregistered);
      });
      suite.expect(deliveries == 1 && reregistered.address == endpoint.address && reregistered.port == 0,
                   "management_endpoint_neuron_reregistration_tells_a_non_master_to_drop_the_address");
      sibling.neuron.wBuffer.clear();
      sibling.neuron.connected = false;
      sibling.neuron.isFixedFile = false;
      sibling.neuron.fslot = -1;
    }
    MothershipManagementEndpointConfigureRequest partial = request;
    partial.config.psk = {};
    MothershipManagementEndpointConfigureRequest removal = {};
    suite.expect(!brain.applyMothershipManagementEndpointConfigure(partial, failure) &&
                     brain.applyMothershipManagementEndpointConfigure(removal, failure),
                 "management_endpoint_configure_rejects_partial_and_accepts_removal");

    SwitchboardManagementEndpointDelivery selfDelivery = {};
    SwitchboardManagementEndpointDelivery siblingDelivery = {};
    IPPrefix hosted = {};
    Machine *owner = nullptr;
    suite.expect(brain.managementEndpointDeliveryFor(&self, selfDelivery) && selfDelivery.configured() &&
                     selfDelivery.port == 8443 && selfDelivery.address == endpoint.address &&
                     brain.managementEndpointDeliveryFor(&sibling, siblingDelivery) && !siblingDelivery.configured() &&
                     siblingDelivery.address == endpoint.address && siblingDelivery.port == 0 &&
                     brain.managementEndpointHostedIngress(hosted, owner) && owner == &self && hosted.cidr == 128 &&
                     std::memcmp(hosted.network.v6, endpoint.address.data(), 16) == 0,
                 "management_endpoint_master_delivers_locally_and_steers_siblings_to_itself");

    brain.forfeitMasterStatus();
    SwitchboardManagementEndpointDelivery afterForfeit = {};
    suite.expect(!brain.weAreMaster && !brain.managementEndpointLastMaster && brain.managementEndpointLastRelayPort == 0 &&
                     !brain.managementEndpointDeliveryFor(&self, afterForfeit) &&
                     !brain.managementEndpointHostedIngress(hosted, owner),
                 "management_endpoint_master_flag_follows_forfeit");

    // Clearing the config stops the runtime.
    const uint32_t stopsBefore = brain.managementEndpointStops;
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint = {};
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStops == stopsBefore + 1, "management_endpoint_removed_config_stops_the_runtime");

    brain.machines.erase(&self);
    brain.machines.erase(&sibling);
    brain.machinesByUUID.erase(self.uuid);
    brain.machinesByUUID.erase(sibling.uuid);
  }

  // A failed start retries with bounded exponential backoff, not on every
  // heartbeat: 1s, 2s, 4s ... capped at 60s; a config change or a success
  // resets it.
  {
    TestBrain brain = {};
    NoopBrainIaaS provider = {};
    brain.iaas = &provider;
    brain.brainConfig.clusterUUID = uint128_t(0x78);
    brain.weAreMaster = false;
    brain.failManagementEndpointStart = true;
    brain.managementEndpointClockMs = 100'000;
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint = endpoint;
    brain.reconcileMothershipManagementEndpoint();
    brain.reconcileMothershipManagementEndpoint();
    brain.managementEndpointClockMs += 999;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 1, "management_endpoint_failed_start_waits_one_second");
    brain.managementEndpointClockMs += 1;
    brain.reconcileMothershipManagementEndpoint();
    brain.managementEndpointClockMs += 1'999;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 2, "management_endpoint_failed_start_backoff_doubles");
    brain.managementEndpointClockMs += 1;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 3, "management_endpoint_failed_start_retries_when_backoff_expires");

    // Drive the delay to its cap: 4s, 8s, 16s, 32s, then 60s from then on.
    for (uint32_t attempt = 0; attempt < 6; ++attempt)
    {
      brain.managementEndpointClockMs = brain.managementEndpointStartBackoff.retryAtMs;
      brain.reconcileMothershipManagementEndpoint();
    }
    const int64_t cappedDelay = brain.managementEndpointStartBackoff.retryAtMs - brain.managementEndpointClockMs;
    suite.expect(brain.managementEndpointStarts == 9 && cappedDelay == 60'000,
                 "management_endpoint_failed_start_backoff_caps_at_sixty_seconds");

    // A config change retries at once and restarts the schedule.
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.port = 9443;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 10 && brain.managementEndpointStartBackoff.failures == 1 &&
                     brain.managementEndpointStartBackoff.retryAtMs == brain.managementEndpointClockMs + 1'000,
                 "management_endpoint_config_change_resets_the_start_backoff");

    // A success clears the backoff.
    brain.failManagementEndpointStart = false;
    brain.managementEndpointClockMs += 1'000;
    brain.reconcileMothershipManagementEndpoint();
    suite.expect(brain.managementEndpointStarts == 11 && brain.managementEndpointStartBackoff.failures == 0 &&
                     brain.managementEndpointView.running,
                 "management_endpoint_successful_start_clears_the_backoff");
    brain.masterAuthorityRuntimeState.mothershipManagementEndpoint = {};
    brain.reconcileMothershipManagementEndpoint();
  }

  if (previousSocketPath != nullptr) ::setenv("PRODIGY_MOTHERSHIP_SOCKET", previousSocketPathText.c_str(), 1);
  else ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  ::unlink(socketPath.c_str());
  ::rmdir(socketDirectory);
}

static void runGhostMasterRegistrationFixtures(TestSuite& suite)
{
  // A former master must immediately withdraw its self-claim on every live
  // peer stream.  Otherwise a heartbeat-only peer can keep that claim fresh
  // after the local Brain has become a follower.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.boottimens = 10;
    brain.version = 1;

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 78;
    brain.brains.insert(peer);

    brain.forfeitMasterStatus();

    uint128_t advertisedMasterUUID = uint128_t(1);
    suite.expect(queuedRegistrationAdvertisesMaster(peer->wBuffer, advertisedMasterUUID),
                 "ghost_master_forfeit_announces_registration_to_connected_peer");
    suite.expect(advertisedMasterUUID == 0,
                 "ghost_master_forfeit_announces_no_master_to_connected_peer");

    brain.brains.erase(peer);
    delete peer;
  }

  // Electing a peer master must immediately replace the prior zero/self claim
  // on every connected stream, before heartbeat traffic can preserve stale
  // follower observations.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.noMasterYet = true;
    brain.boottimens = 10;
    brain.version = 1;

    BrainView *selected = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    selected->connected = true;
    selected->isFixedFile = true;
    selected->fslot = 79;
    brain.brains.insert(selected);

    BrainView *observer = makePeer(uint128_t(0x400), 40, IPAddress("10.0.0.14", false).v4);
    observer->connected = true;
    observer->isFixedFile = true;
    observer->fslot = 80;
    brain.brains.insert(observer);

    brain.testElectBrainToMaster(selected);

    uint128_t advertisedMasterUUID = 0;
    suite.expect(queuedRegistrationAdvertisesMaster(observer->wBuffer, advertisedMasterUUID),
                 "ghost_master_peer_election_announces_registration_to_connected_peer");
    suite.expect(advertisedMasterUUID == selected->uuid,
                 "ghost_master_peer_election_announces_selected_master_to_connected_peer");

    brain.brains.erase(selected);
    brain.brains.erase(observer);
    delete selected;
    delete observer;
  }

  // A forwarded claim cannot make an otherwise live peer master until that
  // peer has made a fresh registration claiming itself.  A stale replay of a
  // former master's UUID must leave the cluster eligible to derive a master.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 53;
    candidate->registrationFresh = false;
    brain.brains.insert(candidate);

    BrainView *forwarder = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    forwarder->connected = true;
    forwarder->isFixedFile = true;
    forwarder->fslot = 54;
    brain.brains.insert(forwarder);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(14),
        uint128_t(0x300));
    brain.testBrainHandler(forwarder, message);

    suite.expect(brain.noMasterYet, "registration_forwarded_unconfirmed_master_claim_keeps_election_open");
    suite.expect(candidate->isMasterBrain == false, "registration_forwarded_unconfirmed_master_claim_does_not_elect_candidate");

    brain.brains.erase(candidate);
    brain.brains.erase(forwarder);
    delete candidate;
    delete forwarder;
  }

  // Once a peer was selected as master, its own fresh registration must be
  // authoritative about whether it still owns that role.  Otherwise a prior
  // forwarded claim can leave every Brain following a ghost master forever.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 55;
    candidate->isMasterBrain = true;
    candidate->registrationFresh = true;
    candidate->existingMasterUUID = candidate->uuid;
    brain.brains.insert(candidate);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        candidate->uuid,
        int64_t(31),
        uint64_t(15),
        uint128_t(0));
    brain.testBrainHandler(candidate, message);

    suite.expect(brain.noMasterYet, "registration_selected_master_disclaim_reopens_election");
    suite.expect(candidate->isMasterBrain == false, "registration_selected_master_disclaim_revokes_ghost_master");

    brain.brains.erase(candidate);
    delete candidate;
  }

  // The same revocation is required when the selected peer reports another
  // master.  That forwarded target also needs its own fresh self-claim before
  // it can replace the selected peer.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 56;
    candidate->isMasterBrain = true;
    candidate->registrationFresh = true;
    candidate->existingMasterUUID = candidate->uuid;
    brain.brains.insert(candidate);

    BrainView *forwardedTarget = makePeer(uint128_t(0x400), 40, IPAddress("10.0.0.14", false).v4);
    forwardedTarget->connected = true;
    forwardedTarget->isFixedFile = true;
    forwardedTarget->fslot = 57;
    forwardedTarget->registrationFresh = false;
    brain.brains.insert(forwardedTarget);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        candidate->uuid,
        int64_t(31),
        uint64_t(16),
        forwardedTarget->uuid);
    brain.testBrainHandler(candidate, message);

    suite.expect(brain.noMasterYet, "registration_selected_master_other_claim_reopens_election");
    suite.expect(candidate->isMasterBrain == false, "registration_selected_master_other_claim_revokes_ghost_master");
    suite.expect(forwardedTarget->isMasterBrain == false, "registration_selected_master_other_claim_does_not_elect_unconfirmed_target");

    brain.brains.erase(candidate);
    brain.brains.erase(forwardedTarget);
    delete candidate;
    delete forwardedTarget;
  }
}

static void runDirectMasterClaimReconciliationFixtures(TestSuite& suite)
{
  // A configured multi-Brain cluster must not promote a follower that has
  // received topology/heartbeats but not the combined configuration snapshot.
  // This guard must run before either listener creation or master identity
  // publication to peers.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 83;
    brain.brains.insert(peer);

    suite.expect(brain.testSelfElectAsMaster("unconfigured-multi-brain") == false,
                 "unconfigured_multi_brain_self_elect_rejects_promotion");
    suite.expect(brain.weAreMaster == false && brain.noMasterYet &&
                     brain.testMothershipUnixListenerActive() == false,
                 "unconfigured_multi_brain_self_elect_does_not_publish_listener");
    suite.expect(peer->wBuffer.empty(),
                 "unconfigured_multi_brain_self_elect_does_not_publish_master_identity");

    brain.brains.erase(peer);
    delete peer;
  }

  // A direct fresh claim selects the peer before the old noMasterYet-only
  // reconciliation branch.  The newly selected master must still receive a
  // real reconcile request so it can return the combined BrainConfig and
  // master-authority transition to this follower.
  TestBrain brain = {};
  brain.iaas = new NoopBrainIaaS();
  brain.nBrains = 2;
  brain.noMasterYet = true;

  BrainView *claimedMaster = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
  claimedMaster->connected = true;
  claimedMaster->isFixedFile = true;
  claimedMaster->fslot = 81;
  brain.brains.insert(claimedMaster);

  String registrationBuffer = {};
  brain.testBrainHandler(
      claimedMaster,
      buildBrainMessage(
          registrationBuffer,
          BrainTopic::registration,
          claimedMaster->uuid,
          int64_t(31),
          uint64_t(17),
          claimedMaster->uuid));

  uint32_t reconcileRequests = 0;
  forEachMessageInBuffer(claimedMaster->wBuffer, [&](Message *message) {
    if (BrainTopic(message->topic) == BrainTopic::reconcileState)
    {
      reconcileRequests += 1;
    }
  });

  suite.expect(claimedMaster->isMasterBrain && brain.noMasterYet == false && brain.weAreMaster == false,
               "direct_master_claim_adoption_selects_claimed_peer_before_reconcile");
  suite.expect(reconcileRequests == 1,
               "direct_master_claim_adoption_queues_reconcile_for_combined_config_transition");

  brain.brains.erase(claimedMaster);
  delete claimedMaster;

  // A master selected before its first registration on this transport also
  // needs exactly one catch-up request. Repeated fresh registrations must not
  // replay it and turn heartbeat traffic into a reconciliation loop.
  TestBrain reconnectingFollower = {};
  reconnectingFollower.iaas = new NoopBrainIaaS();
  reconnectingFollower.nBrains = 2;
  reconnectingFollower.noMasterYet = false;

  BrainView *selectedMaster = makePeer(uint128_t(0x400), 40, IPAddress("10.0.0.14", false).v4);
  selectedMaster->connected = true;
  selectedMaster->isFixedFile = true;
  selectedMaster->fslot = 82;
  selectedMaster->isMasterBrain = true;
  selectedMaster->registrationFresh = false;
  selectedMaster->existingMasterUUID = selectedMaster->uuid;
  reconnectingFollower.brains.insert(selectedMaster);

  String reconnectRegistration = {};
  reconnectingFollower.testBrainHandler(
      selectedMaster,
      buildBrainMessage(
          reconnectRegistration,
          BrainTopic::registration,
          selectedMaster->uuid,
          int64_t(41),
          uint64_t(18),
          selectedMaster->uuid));

  uint32_t firstRegistrationReconciles = 0;
  forEachMessageInBuffer(selectedMaster->wBuffer, [&](Message *message) {
    if (BrainTopic(message->topic) == BrainTopic::reconcileState)
    {
      firstRegistrationReconciles += 1;
    }
  });

  reconnectRegistration.clear();
  reconnectingFollower.testBrainHandler(
      selectedMaster,
      buildBrainMessage(
          reconnectRegistration,
          BrainTopic::registration,
          selectedMaster->uuid,
          int64_t(41),
          uint64_t(18),
          selectedMaster->uuid));

  uint32_t repeatedRegistrationReconciles = 0;
  forEachMessageInBuffer(selectedMaster->wBuffer, [&](Message *message) {
    if (BrainTopic(message->topic) == BrainTopic::reconcileState)
    {
      repeatedRegistrationReconciles += 1;
    }
  });

  suite.expect(firstRegistrationReconciles == 1,
               "selected_master_first_fresh_registration_queues_single_reconcile");
  suite.expect(repeatedRegistrationReconciles == 1,
               "selected_master_repeat_fresh_registration_does_not_duplicate_reconcile");

  // A former master's forced fallback connector must not survive an ordinary
  // authenticated registration that establishes this peer as the current
  // master. Keeping it would make the follower redial against canonical
  // connector ownership and repeatedly invalidate exact authority ACK state.
  TestBrain formerMasterFollower = {};
  formerMasterFollower.iaas = new NoopBrainIaaS();
  formerMasterFollower.nBrains = 2;
  formerMasterFollower.noMasterYet = false;

  BrainView *authoritativeMaster = makePeer(uint128_t(0x401), 41, IPAddress("10.0.0.15", false).v4);
  authoritativeMaster->connected = true;
  authoritativeMaster->isFixedFile = true;
  authoritativeMaster->fslot = 83;
  authoritativeMaster->isMasterBrain = true;
  authoritativeMaster->weConnectToIt = false;
  authoritativeMaster->forceConnectorOwnershipUntilMasterAck = true;
  formerMasterFollower.brains.insert(authoritativeMaster);

  String authoritativeRegistration = {};
  formerMasterFollower.testBrainHandler(
      authoritativeMaster,
      buildBrainMessage(
          authoritativeRegistration,
          BrainTopic::registration,
          authoritativeMaster->uuid,
          int64_t(42),
          uint64_t(18),
          authoritativeMaster->uuid));

  suite.expect(authoritativeMaster->registrationFresh &&
                   formerMasterFollower.testGetExistingMasterUUID() == authoritativeMaster->uuid,
               "follower_authenticated_master_registration_establishes_current_master");
  suite.expect(!authoritativeMaster->forceConnectorOwnershipUntilMasterAck && !formerMasterFollower.peerReconnectOwned(authoritativeMaster),
               "follower_authenticated_master_registration_clears_stale_forced_connector");

  TestBrain unconfirmedMaster = {};
  unconfirmedMaster.iaas = new NoopBrainIaaS();
  unconfirmedMaster.nBrains = 2;
  unconfirmedMaster.noMasterYet = false;
  unconfirmedMaster.weAreMaster = true;
  BrainView *unconfirmedPeer = makePeer(uint128_t(0x402), 43, IPAddress("10.0.0.16", false).v4);
  unconfirmedPeer->connected = true;
  unconfirmedPeer->isFixedFile = true;
  unconfirmedPeer->fslot = 84;
  unconfirmedPeer->isMasterBrain = true;
  unconfirmedPeer->weConnectToIt = false;
  unconfirmedPeer->forceConnectorOwnershipUntilMasterAck = true;
  unconfirmedMaster.brains.insert(unconfirmedPeer);
  String unconfirmedRegistration = {};
  unconfirmedMaster.testBrainHandler(
      unconfirmedPeer,
      buildBrainMessage(
          unconfirmedRegistration,
          BrainTopic::registration,
          unconfirmedPeer->uuid,
          int64_t(44),
          uint64_t(19),
          uint128_t(0)));
  suite.expect(unconfirmedPeer->forceConnectorOwnershipUntilMasterAck,
               "master_unconfirmed_follower_registration_retains_forced_connector");

  unconfirmedMaster.brains.erase(unconfirmedPeer);
  delete unconfirmedPeer;
  formerMasterFollower.brains.erase(authoritativeMaster);
  delete authoritativeMaster;

  reconnectingFollower.brains.erase(selectedMaster);
  delete selectedMaster;

  // The common registration tail must also retain reconciliation when normal
  // UUID ordering derives a peer master. deriveMasterBrain clears claims as it
  // converges, so this path has no explicit existing-master UUID to key from.
  TestBrain derivedFollower = {};
  derivedFollower.iaas = new NoopBrainIaaS();
  derivedFollower.nBrains = 2;
  derivedFollower.boottimens = 10;

  BrainView *derivedMaster = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.15", false).v4);
  derivedMaster->connected = true;
  derivedMaster->isFixedFile = true;
  derivedMaster->fslot = 84;
  derivedFollower.brains.insert(derivedMaster);

  String derivedRegistration = {};
  derivedFollower.testBrainHandler(
      derivedMaster,
      buildBrainMessage(
          derivedRegistration,
          BrainTopic::registration,
          derivedMaster->uuid,
          int64_t(20),
          uint64_t(19),
          uint128_t(0)));

  uint32_t derivedReconcileRequests = 0;
  forEachMessageInBuffer(derivedMaster->wBuffer, [&](Message *message) {
    if (BrainTopic(message->topic) == BrainTopic::reconcileState)
    {
      derivedReconcileRequests += 1;
    }
  });

  suite.expect(derivedMaster->isMasterBrain && derivedFollower.noMasterYet == false &&
                   derivedFollower.weAreMaster == false,
               "derived_peer_master_selection_converges_before_reconcile");
  suite.expect(derivedReconcileRequests == 1,
               "derived_peer_master_selection_queues_reconcile_after_claim_clear");

  derivedFollower.brains.erase(derivedMaster);
  delete derivedMaster;

  // A retained-deployment replay is only safe after the peer has acknowledged
  // the selected master. Repeated conflicting registrations must be bounded,
  // and a follower's later fresh claim must provide the second vote that lets
  // the existing majority rule select one master.
  TestBrain conflictingMaster = {};
  conflictingMaster.iaas = new NoopBrainIaaS();
  conflictingMaster.nBrains = 3;
  conflictingMaster.boottimens = 10;
  conflictingMaster.weAreMaster = true;
  conflictingMaster.noMasterYet = false;
  conflictingMaster.overrideRetirementTopology = true;

  BrainView *claimedPeer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.16", false).v4);
  claimedPeer->connected = true;
  claimedPeer->isFixedFile = true;
  claimedPeer->fslot = 85;
  BrainView *followerPeer = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.17", false).v4);
  followerPeer->connected = true;
  followerPeer->isFixedFile = true;
  followerPeer->fslot = 86;
  conflictingMaster.brains.insert(claimedPeer);
  conflictingMaster.brains.insert(followerPeer);

  ClusterMachine claimedTopologyMachine = {};
  claimedTopologyMachine.uuid = claimedPeer->uuid;
  claimedTopologyMachine.isBrain = true;
  conflictingMaster.retirementTopology.machines.push_back(claimedTopologyMachine);
  ClusterMachine followerTopologyMachine = {};
  followerTopologyMachine.uuid = followerPeer->uuid;
  followerTopologyMachine.isBrain = true;
  conflictingMaster.retirementTopology.machines.push_back(followerTopologyMachine);

  DeploymentPlan retainedPlan = makeDeploymentPlan(61'100, 1);
  ApplicationDeployment *retainedDeployment = new ApplicationDeployment();
  retainedDeployment->plan = retainedPlan;
  conflictingMaster.deployments.insert_or_assign(retainedPlan.config.deploymentID(), retainedDeployment);

  auto countTopic = [](String& buffer, BrainTopic topic) {
    uint32_t count = 0;
    forEachMessageInBuffer(buffer, [&count, topic](Message *message) {
      if (BrainTopic(message->topic) == topic)
      {
        count += 1;
      }
    });
    return count;
  };

  String conflictingRegistration = {};
  const uint32_t initialConflictTransfers = claimedPeer->artifacts.queuedTransfers();
  const uint64_t initialConflictTransferBytes = claimedPeer->artifacts.pendingOutboundBytes();
  conflictingMaster.testBrainHandler(
      claimedPeer,
      buildBrainMessage(
          conflictingRegistration,
          BrainTopic::registration,
          claimedPeer->uuid,
          int64_t(20),
          uint64_t(20),
          claimedPeer->uuid));
  const uint32_t firstConflictAdvertisements = countTopic(claimedPeer->wBuffer, BrainTopic::registration);
  const uint32_t firstConflictTransfers = claimedPeer->artifacts.queuedTransfers();
  const uint64_t firstConflictTransferBytes = claimedPeer->artifacts.pendingOutboundBytes();

  conflictingRegistration.clear();
  conflictingMaster.testBrainHandler(
      claimedPeer,
      buildBrainMessage(
          conflictingRegistration,
          BrainTopic::registration,
          claimedPeer->uuid,
          int64_t(20),
          uint64_t(20),
          claimedPeer->uuid));
  const uint32_t repeatedConflictAdvertisements = countTopic(claimedPeer->wBuffer, BrainTopic::registration);
  const uint32_t repeatedConflictTransfers = claimedPeer->artifacts.queuedTransfers();
  const uint64_t repeatedConflictTransferBytes = claimedPeer->artifacts.pendingOutboundBytes();

  String followerRegistration = {};
  conflictingMaster.testBrainHandler(
      followerPeer,
      buildBrainMessage(
          followerRegistration,
          BrainTopic::registration,
          followerPeer->uuid,
          int64_t(30),
          uint64_t(20),
          claimedPeer->uuid));

  suite.expect(firstConflictAdvertisements == 1 && repeatedConflictAdvertisements == 1,
               "conflicting_master_registration_advertisement_is_heartbeat_bounded");
  suite.expect(initialConflictTransfers == 0 && initialConflictTransferBytes == 0 &&
                   firstConflictTransfers == 0 && repeatedConflictTransfers == 0 &&
                   firstConflictTransferBytes == 0 && repeatedConflictTransferBytes == 0 &&
                   firstConflictTransfers == initialConflictTransfers &&
                   repeatedConflictTransfers == initialConflictTransfers &&
                   firstConflictTransferBytes == initialConflictTransferBytes &&
                   repeatedConflictTransferBytes == initialConflictTransferBytes,
               "conflicting_master_registration_does_not_replay_retained_deployment");
  suite.expect(conflictingMaster.weAreMaster == false && conflictingMaster.noMasterYet == false &&
                   claimedPeer->isMasterBrain && followerPeer->isMasterBrain == false,
               "conflicting_master_follower_claim_converges_to_existing_majority_master");

  conflictingMaster.deployments.clear();
  delete retainedDeployment;
  conflictingMaster.brains.erase(claimedPeer);
  conflictingMaster.brains.erase(followerPeer);
  delete claimedPeer;
  delete followerPeer;
}

static void runMachineClaimResumeMutationFixture(TestSuite& suite)
{
  TestBrain brain = {};
  Machine machine = {};
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;

  CoroutineStack firstCoroutine = {};
  CoroutineStack secondCoroutine = {};
  CoroutineStack appendedCoroutine = {};
  MachineTicket firstTicket = {};
  MachineTicket secondTicket = {};
  MachineTicket appendedTicket = {};
  firstTicket.coro = &firstCoroutine;
  secondTicket.coro = &secondCoroutine;
  appendedTicket.coro = &appendedCoroutine;

  uint32_t firstResumes = 0;
  uint32_t secondResumes = 0;
  uint32_t appendedResumes = 0;
  bool firstResumeReallocatedClaims = false;
  suspendAndAppendMachineClaim(firstCoroutine,
                               &machine,
                               &appendedTicket,
                               &firstResumes,
                               &firstResumeReallocatedClaims);
  suspendAndCountMachineClaimResume(secondCoroutine, &secondResumes);
  suspendAndCountMachineClaimResume(appendedCoroutine, &appendedResumes);

  machine.claims.reserve(2);
  Machine::Claim firstClaim = {};
  firstClaim.ticket = &firstTicket;
  firstClaim.nFit = 1;
  machine.claims.push_back(std::move(firstClaim));
  Machine::Claim secondClaim = {};
  secondClaim.ticket = &secondTicket;
  secondClaim.nFit = 2;
  machine.claims.push_back(std::move(secondClaim));

  brain.testResumeMachineClaimsIfSchedulingReady(&machine);
  suite.expect(firstResumes == 0 && secondResumes == 0 && machine.claims.size() == 2,
               "resume_machine_claims_waits_for_current_inventory");
  machine.storageMB_available = 4096;
  seedPlacementInventory(machine, 2048, 2048);
  brain.testResumeMachineClaimsIfSchedulingReady(&machine);

  suite.expect(firstResumeReallocatedClaims,
               "resume_machine_claims_mutating_ticket_reallocates_claims");
  suite.expect(firstResumes == 1 && secondResumes == 1 && appendedResumes == 0,
               "resume_machine_claims_consumes_original_claims_once");
  suite.expect(firstTicket.machineNow == &machine && firstTicket.nNow == 1 &&
                   secondTicket.machineNow == &machine && secondTicket.nNow == 2,
               "resume_machine_claims_projects_original_claims_before_resume");
  suite.expect(machine.claims.size() == 1 && machine.claims[0].ticket == &appendedTicket,
               "resume_machine_claims_defers_claim_added_during_resume");

  brain.testResumeMachineClaimsIfSchedulingReady(&machine);

  suite.expect(appendedResumes == 1 && machine.claims.empty(),
               "resume_machine_claims_consumes_deferred_claim_on_next_pass");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "adopted-rack-topology-rebind",
        "collapsed-unstarted-successor",
        "direct-master-claim-reconciliation",
        "follower-bootstrap-heartbeat-ticker",
        "forced-non-connector-fallback",
        "fragmented-artifact-heartbeat-ring",
        "ghost-master-registration",
        "initial-connect-failure-retry",
        "machine-claim-resume-mutation",
        "machine-decommission-evacuation-receipt",
        "machine-decommission-suspended-drain",
        "management-endpoint",
        "neuron-reconnect-inventory",
        "pending-designated-master-recovery",
        "promoted-canonical-connector-recovery",
        "recovered-inventory-whiteholes",
        "recovered-queued-intermediates",
        "restored-deployment-chain",
        "restored-inventory-replay-progress",
        "should-we-connect-family-fallback",
        "stranded-follower-reconnect",
        "tls-fragmented-artifact-heartbeat-ring"}) == false) return 2;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;

  TestNeuron neuron = {};
  neuron.uuid = uint128_t(0x100);
  neuron.private4 = IPAddress("10.0.0.10", false);
  thisNeuron = &neuron;

  auto withUniqueMothershipSocket = [&](const char *fixtureName, auto&& callback) {
    ScopedRing scopedRing = {};

    char socketDirectoryTemplate[] = "/tmp/prodigy-brain-master-XXXXXX";
    char *socketDirectory = ::mkdtemp(socketDirectoryTemplate);
    suite.expect(socketDirectory != nullptr, fixtureName);
    if (socketDirectory == nullptr)
    {
      return;
    }

    String socketPath = {};
    socketPath.assign(socketDirectory);
    socketPath.append("/mothership.sock"_ctv);
    prodigyTestRequireSocketPathFits(std::string_view(reinterpret_cast<const char *>(socketPath.data()), socketPath.size()));

    const char *previousSocketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    String previousSocketPathText = {};
    if (previousSocketPath != nullptr)
    {
      previousSocketPathText.assign(previousSocketPath);
    }

    ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);
    callback();

    if (previousSocketPath != nullptr)
    {
      ::setenv("PRODIGY_MOTHERSHIP_SOCKET", previousSocketPathText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
    }

    ::unlink(socketPath.c_str());
    ::rmdir(socketDirectory);
  };

  // A backpressured progress snapshot is one coalesced durable batch. A
  // second state change while its ArtifactIO wait is pending must contribute
  // only a continuation, not another pending receipt that the one wake cannot
  // retire.
  {
    TestBrain brain = {};
    brain.updateSelfPersistenceBackpressureResponses = 1;
    uint32_t durableContinuations = 0;
    brain.persistUpdateSelfProgress([&] { ++durableContinuations; });
    brain.persistUpdateSelfProgress([&] { ++durableContinuations; });
    suite.expect(brain.updateSelfPersistenceWakeRegistrations == 1 && brain.persistCalls == 0,
                 "update_self_persistence_backpressure_coalesces_one_waiting_batch");
    brain.fireUpdateSelfPersistenceWake(true);
    suite.expect(brain.persistCalls == 1 && durableContinuations == 2,
                 "update_self_persistence_backpressure_wake_persists_one_batch_before_continuations");
  }

  // Authority loss claims the waiting batch exactly once. The old ArtifactIO
  // callback can still arrive, but its ticket cannot complete the new owner
  // or underflow the retired batch.
  {
    TestBrain brain = {};
    brain.updateSelfPersistenceBackpressureResponses = 1;
    uint32_t durableContinuations = 0;
    brain.persistUpdateSelfProgress([&] { ++durableContinuations; });
    brain.advanceMasterAuthorityEpoch();
    brain.runBrainPeerHeartbeatTick();
    suite.expect(brain.updateSelfPersistenceFailed && brain.updateSelfPersistencePending == 0 &&
                     brain.persistCalls == 0 && durableContinuations == 0,
                 "update_self_persistence_epoch_loss_fences_waiting_batch_before_command");
    brain.fireUpdateSelfPersistenceWake(true);
    suite.expect(brain.updateSelfPersistenceFailed && brain.updateSelfPersistencePending == 0 &&
                     brain.persistCalls == 0 && durableContinuations == 0 &&
                     brain.updateSelfPersistenceWakeRegistrations == 1,
                 "update_self_persistence_late_wake_cannot_complete_fenced_batch_twice");
  }

  auto runCollapsedUnstartedSuccessorFixture = [&]() {
    withUniqueMothershipSocket("spin_application_collapses_unmaterialized_middle_deployment_socket_dir_created", [&] {
      TestBrain brain = {};
      brain.iaas = new NoopBrainIaaS();

      DeploymentPlan baselinePlan = makeDeploymentPlan(61'014, 1);
      DeploymentPlan middlePlan = makeDeploymentPlan(61'014, 2);
      DeploymentPlan headPlan = makeDeploymentPlan(61'014, 3);

      ApplicationDeployment *baseline = new ApplicationDeployment();
      baseline->plan = baselinePlan;
      baseline->state = DeploymentState::running;
      ApplicationDeployment *middle = new ApplicationDeployment();
      middle->plan = middlePlan;
      middle->state = DeploymentState::none;
      ApplicationDeployment *head = new ApplicationDeployment();
      head->plan = headPlan;

      baseline->next = middle;
      middle->previous = baseline;
      brain.deployments.insert_or_assign(baselinePlan.config.deploymentID(), baseline);
      brain.deployments.insert_or_assign(middlePlan.config.deploymentID(), middle);
      brain.deploymentsByApp.insert_or_assign(middlePlan.config.applicationID, middle);

      brain.testSpinApplication(head);

      suite.expect(brain.deploymentsByApp[headPlan.config.applicationID] == head,
                   "spin_application_collapses_unmaterialized_middle_repoints_application_head");
      suite.expect(brain.deployments.contains(baselinePlan.config.deploymentID()) &&
                       brain.deployments.contains(headPlan.config.deploymentID()) &&
                       brain.deployments.contains(middlePlan.config.deploymentID()) == false,
                   "spin_application_collapses_unmaterialized_middle_replaces_indexed_predecessor");
      suite.expect(baseline->next == head && head->previous == baseline,
                   "spin_application_collapses_unmaterialized_middle_preserves_original_predecessor_link");
      suite.expect(head->state == DeploymentState::waitingToDeploy,
                   "spin_application_collapses_unmaterialized_middle_keeps_new_head_waiting");

      baseline->next = nullptr;
      head->previous = nullptr;
      brain.deployments.clear();
      brain.deploymentsByApp.clear();
      delete head;
      delete baseline;
    });
  };
  if (const char *testOnly = ::getenv("PRODIGY_TEST_ONLY");
      testOnly && std::strcmp(testOnly, "collapsed-unstarted-successor") == 0)
  {
    runCollapsedUnstartedSuccessorFixture();
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  auto runRecoveredQueuedIntermediatesFixture = [&]() {
    withUniqueMothershipSocket("recovered_queued_intermediates_socket_dir_created", [&] {
      ScopedRing scopedRing = {};
      NoopBrainIaaS provider = {};
      TestBrain brain = {};
      brain.iaas = &provider;
      brain.weAreMaster = true;
      brain.ignited = true;
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      brain.enableMachineRetirementAuthority();
      ClusterMachine localAuthority = {};
      localAuthority.uuid = thisNeuron->uuid;
      localAuthority.isBrain = true;
      brain.retirementTopology.machines.push_back(localAuthority);
      suite.expect(brain.testContainerRetirementAuthorityAcknowledged(),
                   "recovered_queued_intermediates_has_exact_local_retirement_authority");
      Mesh mesh = {};
      brain.mesh = &mesh;
      BrainBase *savedBrain = thisBrain;
      thisBrain = &brain;

      DeploymentPlan predecessorPlan = makeDeploymentPlan(61'040, 1);
      DeploymentPlan middlePlan = makeDeploymentPlan(61'040, 2);
      DeploymentPlan headPlan = makeDeploymentPlan(61'040, 3);
      ApplicationDeployment *predecessor = new ApplicationDeployment();
      ApplicationDeployment *middle = new ApplicationDeployment();
      ApplicationDeployment *head = new ApplicationDeployment();
      predecessor->plan = predecessorPlan;
      middle->plan = middlePlan;
      head->plan = headPlan;
      predecessor->state = DeploymentState::none;
      middle->state = DeploymentState::none;
      head->state = DeploymentState::waitingToDeploy;
      predecessor->next = middle;
      middle->previous = predecessor;
      middle->next = head;
      head->previous = middle;

      ContainerView crashed = {};
      crashed.uuid = uint128_t(0x6104001);
      crashed.applicationID = predecessorPlan.config.applicationID;
      crashed.deploymentID = predecessorPlan.config.deploymentID();
      crashed.state = ContainerState::crashedRestarting;
      predecessor->containers.insert(&crashed);
      brain.containers.insert_or_assign(crashed.uuid, &crashed);
      brain.deployments.insert_or_assign(predecessorPlan.config.deploymentID(), predecessor);
      brain.deployments.insert_or_assign(middlePlan.config.deploymentID(), middle);
      brain.deployments.insert_or_assign(headPlan.config.deploymentID(), head);
      brain.deploymentPlans.insert_or_assign(middlePlan.config.deploymentID(), middlePlan);
      brain.deploymentsByApp.insert_or_assign(headPlan.config.applicationID, head);

      brain.testRecoverDeploymentsAfterNeuronState();

      suite.expect(brain.persistCalls == 1,
                   "recovered_queued_intermediates_persists_chain_collapse_once");
      suite.expect(brain.deployments.contains(middlePlan.config.deploymentID()) == false &&
                       brain.deploymentPlans.contains(middlePlan.config.deploymentID()) == false &&
                       predecessor->next == head && head->previous == predecessor,
                   "recovered_queued_intermediates_removes_only_empty_middle_and_its_durable_plan");
      suite.expect(predecessor->state == DeploymentState::none &&
                       predecessor->containers.contains(&crashed) &&
                       brain.containers.find(crashed.uuid) != brain.containers.end() &&
                       brain.containers.find(crashed.uuid)->second == &crashed,
                   "recovered_queued_intermediates_preserves_crashed_owner_and_inventory");
      ProdigyPersistentMasterAuthorityPackage exportedAuthority = {};
      ProdigyPersistentMasterAuthorityPackage decodedAuthority = {};
      String exportedAuthorityBytes = {};
      brain.testCapturePersistentMasterAuthorityPackage(exportedAuthority);
      suite.expect(BitseryEngine::serialize(exportedAuthorityBytes, exportedAuthority) &&
                       BitseryEngine::deserializeSafe(exportedAuthorityBytes, decodedAuthority) &&
                       !exportedAuthority.deploymentPlans.contains(middlePlan.config.deploymentID()) &&
                       !decodedAuthority.deploymentPlans.contains(middlePlan.config.deploymentID()),
                   "recovered_queued_intermediates_persistent_authority_round_trip_omits_middle");
      brain.testRecoverDeploymentsAfterNeuronState();
      suite.expect(brain.persistCalls == 1 && predecessor->next == head && head->previous == predecessor,
                   "recovered_queued_intermediates_replay_is_idempotent");

      crashed = {};
      predecessor->containers.clear();
      brain.containers.clear();
      brain.deployments.clear();
      brain.deploymentsByApp.clear();
      delete head;
      delete predecessor;
      thisBrain = savedBrain;
    });

    withUniqueMothershipSocket("recovered_queued_intermediates_persistence_failure_socket_dir_created", [&] {
      ScopedRing scopedRing = {};
      NoopBrainIaaS provider = {};
      TestBrain brain = {};
      brain.iaas = &provider;
      brain.weAreMaster = true;
      brain.ignited = true;
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      brain.enableMachineRetirementAuthority();
      ClusterMachine localAuthority = {};
      localAuthority.uuid = thisNeuron->uuid;
      localAuthority.isBrain = true;
      brain.retirementTopology.machines.push_back(localAuthority);
      suite.expect(brain.testContainerRetirementAuthorityAcknowledged(),
                   "recovered_queued_intermediates_has_exact_local_retirement_authority");
      brain.holdRuntimeStatePersist = true;
      Mesh mesh = {};
      brain.mesh = &mesh;
      BrainBase *savedBrain = thisBrain;
      thisBrain = &brain;

      DeploymentPlan predecessorPlan = makeDeploymentPlan(61'041, 1);
      DeploymentPlan middlePlan = makeDeploymentPlan(61'041, 2);
      DeploymentPlan headPlan = makeDeploymentPlan(61'041, 3);
      ApplicationDeployment *predecessor = new ApplicationDeployment();
      ApplicationDeployment *middle = new ApplicationDeployment();
      ApplicationDeployment *head = new ApplicationDeployment();
      predecessor->plan = predecessorPlan;
      middle->plan = middlePlan;
      head->plan = headPlan;
      predecessor->state = DeploymentState::none;
      middle->state = DeploymentState::none;
      head->state = DeploymentState::waitingToDeploy;
      predecessor->next = middle;
      middle->previous = predecessor;
      middle->next = head;
      head->previous = middle;
      ContainerView crashed = {};
      crashed.uuid = uint128_t(0x6104101);
      crashed.applicationID = predecessorPlan.config.applicationID;
      crashed.deploymentID = predecessorPlan.config.deploymentID();
      crashed.state = ContainerState::crashedRestarting;
      predecessor->containers.insert(&crashed);
      brain.containers.insert_or_assign(crashed.uuid, &crashed);
      brain.deployments.insert_or_assign(predecessorPlan.config.deploymentID(), predecessor);
      brain.deployments.insert_or_assign(middlePlan.config.deploymentID(), middle);
      brain.deployments.insert_or_assign(headPlan.config.deploymentID(), head);
      brain.deploymentPlans.insert_or_assign(middlePlan.config.deploymentID(), middlePlan);
      brain.deploymentsByApp.insert_or_assign(headPlan.config.applicationID, head);

      brain.testRecoverDeploymentsAfterNeuronState();
      suite.expect(brain.deployments.contains(middlePlan.config.deploymentID()) == false &&
                       predecessor->next == head && head->previous == predecessor,
                   "recovered_queued_intermediates_holds_only_private_candidate_before_receipt");
      brain.finishRuntimeStatePersistence(false);
      suite.expect(brain.testRecoveryPersistenceRetryPending() &&
                       brain.deployments.find(middlePlan.config.deploymentID()) != brain.deployments.end() &&
                       brain.deploymentPlans.find(middlePlan.config.deploymentID()) != brain.deploymentPlans.end() &&
                       predecessor->next == middle && middle->previous == predecessor &&
                       middle->next == head && head->previous == middle &&
                       predecessor->containers.contains(&crashed),
                   "recovered_queued_intermediates_restores_chain_after_failed_persistence");

      crashed = {};
      predecessor->containers.clear();
      brain.containers.clear();
      brain.deployments.clear();
      brain.deploymentsByApp.clear();
      delete head;
      delete middle;
      delete predecessor;
      thisBrain = savedBrain;
    });

    auto expectRejectedRecoveryCollapse = [&](uint64_t applicationID, bool healthyPredecessor,
                                                bool materializedMiddle, bool routableMiddle,
                                                const char *expectation) {
      TestBrain brain = {};
      DeploymentPlan predecessorPlan = makeDeploymentPlan(applicationID, 1);
      DeploymentPlan middlePlan = makeDeploymentPlan(applicationID, 2);
      DeploymentPlan headPlan = makeDeploymentPlan(applicationID, 3);
      ApplicationDeployment *predecessor = new ApplicationDeployment();
      ApplicationDeployment *middle = new ApplicationDeployment();
      ApplicationDeployment *head = new ApplicationDeployment();
      predecessor->plan = predecessorPlan; middle->plan = middlePlan; head->plan = headPlan;
      predecessor->state = DeploymentState::none; middle->state = DeploymentState::none;
      head->state = DeploymentState::waitingToDeploy;
      predecessor->next = middle; middle->previous = predecessor; middle->next = head; head->previous = middle;
      Machine predecessorMachine = {};
      predecessorMachine.state = MachineState::healthy;
      ContainerView predecessorContainer = {};
      predecessorContainer.machine = &predecessorMachine;
      predecessorContainer.lifetime = ApplicationLifetime::base;
      predecessorContainer.state = healthyPredecessor ? ContainerState::healthy : ContainerState::crashedRestarting;
      predecessor->containers.insert(&predecessorContainer);
      predecessor->rebuildRecoveredContainerCounts();
      ContainerView middleContainer = {};
      if (materializedMiddle) middle->containers.insert(&middleContainer);
      brain.deployments.insert_or_assign(predecessorPlan.config.deploymentID(), predecessor);
      brain.deployments.insert_or_assign(middlePlan.config.deploymentID(), middle);
      brain.deployments.insert_or_assign(headPlan.config.deploymentID(), head);
      brain.deploymentPlans.insert_or_assign(middlePlan.config.deploymentID(), middlePlan);
      if (routableMiddle)
      {
        RoutableResourceLease lease = {};
        lease.owner.deploymentID = middlePlan.config.deploymentID();
        brain.routableResourceLeaseRuntimeState.push_back(std::move(lease));
      }
      const bool blocked = brain.testNormalizeRecoveredUnmaterializedQueuedMiddle(head);
      suite.expect((routableMiddle ? blocked : !blocked) && brain.persistCalls == 0 &&
                       brain.deployments.find(middlePlan.config.deploymentID())->second == middle &&
                       brain.deploymentPlans.contains(middlePlan.config.deploymentID()) &&
                       predecessor->next == middle && middle->previous == predecessor &&
                       middle->next == head && head->previous == middle,
                   expectation);
      predecessor->containers.clear(); middle->containers.clear();
      brain.deployments.clear(); brain.deploymentPlans.clear();
      delete head; delete middle; delete predecessor;
    };
    expectRejectedRecoveryCollapse(61'042, true, false, false,
                                   "recovered_queued_intermediates_keeps_healthy_predecessor");
    expectRejectedRecoveryCollapse(61'043, false, true, false,
                                   "recovered_queued_intermediates_keeps_materialized_middle");
    expectRejectedRecoveryCollapse(61'044, false, false, true,
                                   "recovered_queued_intermediates_keeps_routable_middle_lease");
  };
  if (const char *testOnly = ::getenv("PRODIGY_TEST_ONLY");
      testOnly && std::strcmp(testOnly, "recovered-queued-intermediates") == 0)
  {
    runRecoveredQueuedIntermediatesFixture();
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  auto runFollowerBootstrapHeartbeatTickerFixture = [&]() -> void {
    // getBrains() binds the production Brain port. This selected fixture must
    // enter a private network namespace before it can create that listener.
    if (::unshare(CLONE_NEWNET) != 0)
    {
      suite.expect(false, "follower_bootstrap_heartbeat_ticker_requires_private_network_namespace");
      return;
    }

    ScopedRing scopedRing = {};
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    // Noop bootstrap reports this process as a non-master. getBrains() is the
    // only bootstrap path available to followers before a master election.
    const int64_t startedAtMs = Time::msSinceBoot();
    brain.getBrains();
    suite.expect(brain.weAreMaster == false && brain.noMasterYet,
                 "follower_bootstrap_heartbeat_ticker_keeps_follower_role");
    suite.expect(brain.brainPeerHeartbeatTicker.flags == uint64_t(BrainTimeoutFlags::brainPeerHeartbeat) &&
                     brain.brainPeerHeartbeatTicker.dispatcher != nullptr,
                 "follower_bootstrap_heartbeat_ticker_installs_timeout_dispatcher");

    RingExitDeadline deadline(int64_t(brain.brainPeerHeartbeatTimeoutMs) * 2 +
                              int64_t(brain.brainPeerHeartbeatIntervalMs) * 2);
    deadline.arm();
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;

    suite.expect(deadline.fired,
                 "follower_bootstrap_heartbeat_ticker_runs_real_ring_two_timeout_windows");
    suite.expect(brain.lastBrainPeerHeartbeatTickMs >=
                     startedAtMs + int64_t(brain.brainPeerHeartbeatTimeoutMs) * 2 -
                         int64_t(brain.brainPeerHeartbeatIntervalMs),
                 "follower_bootstrap_heartbeat_ticker_rearms_after_each_real_ring_receipt");
  };

  auto runFragmentedArtifactHeartbeatRingFixture = [&]() -> void {
    // This fixture has no listener: its only transport is an AF_UNIX pair in
    // the test process, so it cannot touch a deployed Brain's :313 socket.
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.brainPeerHeartbeatIntervalMs = 2;
    brain.brainPeerHeartbeatTimeoutMs = 100;

    int fds[2] = {-1, -1};
    suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0,
                 "brain_artifact_heartbeat_ring_creates_socketpair");
    if (fds[0] < 0 || fds[1] < 0) return;
    const int flags = ::fcntl(fds[1], F_GETFL, 0);
    suite.expect(flags >= 0 && ::fcntl(fds[1], F_SETFL, flags | O_NONBLOCK) == 0,
                 "brain_artifact_heartbeat_ring_sets_paced_remote_nonblocking");
    int socketBuffer = 4096;
    (void)::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &socketBuffer, sizeof(socketBuffer));
    (void)::setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &socketBuffer, sizeof(socketBuffer));

    BrainView peer = {};
    peer.uuid = uint128_t(0xA711CE);
    peer.boottimens = 71;
    peer.registrationFresh = true;
    peer.connected = true;
    peer.currentStreamAccepted = true; // Preserve the canonical accepted owner.
    peer.artifactChunksEnabled = true;
    peer.fd = fds[0];
    RingDispatcher::installMultiplexee(&peer, &brain);
    Ring::installFDIntoFixedFileSlot(&peer);
    suite.expect(peer.isFixedFile && peer.fslot >= 0,
                 "brain_artifact_heartbeat_ring_adopts_canonical_peer_fixed_slot");
    if (!peer.isFixedFile || peer.fslot < 0)
    {
      ::close(fds[0]);
      ::close(fds[1]);
      return;
    }
    peer.noteTransportActivated();
    const uint32_t initialTransportEpoch = peer.transportEpoch;
    brain.brains.insert(&peer);

    String payload = {};
    payload.reserve(4u * 1024u * 1024u);
    for (uint32_t i = 0; i < 4u * 1024u * 1024u; ++i) payload.append(uint8_t(i));
    String artifact = {};
    Message::construct(artifact, BrainTopic::updateBundle, payload);
    String queueFailure = {};
    suite.expect(peer.queueArtifactMessage(std::move(artifact), &queueFailure) && queueFailure.empty(),
                 "brain_artifact_heartbeat_ring_queues_fragmented_artifact");

    RingInterface *previousInterfacer = Ring::interfacer;
    auto previousLifecycler = Ring::lifecycler;
    Ring::interfacer = &brain;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::queueRecv(&peer);
    Ring::queueSend(&peer);
    PacedArtifactHeartbeatPeer remote(suite, brain, peer, fds[1]);
    remote.arm();
    Ring::start();

    std::fprintf(stderr,
                 "brain_artifact_heartbeat_ring_metrics ticks=%u requests=%u responseWrites=%u ack=%llu sent=%llu artifacts=%u deadline=%d parseFailed=%d epoch=%u closeQueued=%u closeProcessed=%u\n",
                 remote.ticks, remote.heartbeatRequests, remote.heartbeatResponsesSent,
                 static_cast<unsigned long long>(peer.lastHeartbeatAckNonce),
                 static_cast<unsigned long long>(peer.lastHeartbeatSentNonce), remote.completedArtifacts,
                 int(remote.deadlineFired), int(remote.parseFailed), peer.transportEpoch,
                 peer.queuedCloseTransportEpoch, peer.processedCloseTransportEpoch);

    suite.expect(remote.deadlineFired == false && remote.parseFailed == false,
                 "brain_artifact_heartbeat_ring_completes_without_remote_framing_failure");
    suite.expect(remote.completedArtifacts == 1,
                 "brain_artifact_heartbeat_ring_delivers_fragmented_artifact_while_probing");
    suite.expect(peer.lastHeartbeatAckNonce >= 30 &&
                     peer.lastHeartbeatAckNonce == peer.lastHeartbeatSentNonce,
                 "brain_artifact_heartbeat_ring_receives_30_heartbeats_during_paced_artifact");
    suite.expect(peer.transportEpoch == initialTransportEpoch &&
                     peer.queuedCloseTransportEpoch == 0 && peer.processedCloseTransportEpoch == 0 &&
                     Ring::socketIsClosing(&peer) == false,
                 "brain_artifact_heartbeat_ring_preserves_canonical_transport_without_close");

    Ring::interfacer = previousInterfacer;
    Ring::lifecycler = previousLifecycler;
    Ring::exit = false;
    Ring::uninstallFromFixedFileSlot(&peer);
    ::close(fds[1]);
    peer.fd = -1;
    peer.isFixedFile = false;
    brain.brains.erase(&peer);
  };

  auto runTlsFragmentedArtifactHeartbeatRingFixture = [&]() -> void {
    // This is still an in-process AF_UNIX pair. TLS is the production stream
    // owner; no listener or host-network resource is created.
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.brainPeerHeartbeatIntervalMs = 2;
    // Accelerate probes for sampling; retain the production liveness deadline.
    brain.brainPeerHeartbeatTimeoutMs = prodigyBrainPeerHeartbeatTimeoutMs;
    ProdigyTransportTLSRuntime::clear();

    String rootCert = {}, rootKey = {}, clientCert = {}, clientKey = {}, serverCert = {}, serverKey = {}, failure = {};
    const uint128_t clientUUID = uint128_t(0xA711CE01);
    const uint128_t serverUUID = uint128_t(0xA711CE02);
    suite.expect(Vault::generateTransportRootCertificateEd25519(rootCert, rootKey, &failure) && failure.empty(),
                 "tls_fragmented_artifact_generates_root");
    suite.expect(Vault::generateTransportNodeCertificateEd25519(rootCert, rootKey, clientUUID, {}, clientCert, clientKey, &failure) && failure.empty(),
                 "tls_fragmented_artifact_generates_client_certificate");
    suite.expect(Vault::generateTransportNodeCertificateEd25519(rootCert, rootKey, serverUUID, {}, serverCert, serverKey, &failure) && failure.empty(),
                 "tls_fragmented_artifact_generates_server_certificate");
    if (rootCert.empty() || clientCert.empty() || serverCert.empty()) return;

    int fds[2] = {-1, -1};
    suite.expect(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0,
                 "tls_fragmented_artifact_creates_socketpair");
    if (fds[0] < 0 || fds[1] < 0) return;
    const int flags = ::fcntl(fds[1], F_GETFL, 0);
    suite.expect(flags >= 0 && ::fcntl(fds[1], F_SETFL, flags | O_NONBLOCK) == 0,
                 "tls_fragmented_artifact_sets_remote_nonblocking");
    int socketBuffer = 4096;
    (void)::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &socketBuffer, sizeof(socketBuffer));
    (void)::setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &socketBuffer, sizeof(socketBuffer));

    BrainView peer = {};
    peer.uuid = serverUUID;
    peer.boottimens = 72;
    peer.registrationFresh = true;
    // The remote has already acknowledged this fixture's master identity, so
    // the heartbeat path does not inject an unrelated registration frame into
    // the focused artifact/control parser.
    peer.existingMasterUUID = neuron.uuid;
    peer.connected = true;
    peer.currentStreamAccepted = true;
    peer.artifactChunksEnabled = true;
    peer.fd = fds[0];
    RingDispatcher::installMultiplexee(&peer, &brain);
    Ring::installFDIntoFixedFileSlot(&peer);
    suite.expect(peer.isFixedFile && peer.fslot >= 0,
                 "tls_fragmented_artifact_adopts_fixed_slot");
    if (!peer.isFixedFile || peer.fslot < 0)
    {
      ::close(fds[0]); ::close(fds[1]); return;
    }
    suite.expect(configurePacedTransportTLSRuntime(clientUUID, rootCert, rootKey, clientCert, clientKey, &failure) && failure.empty() &&
                     peer.beginTransportTLS(false),
                 "tls_fragmented_artifact_begins_client_tls");

    PacedArtifactHeartbeatPeer remote(suite, brain, peer, fds[1], true, 64, 12);
    remote.deadline.setTimeoutMs(8000);
    remote.remote.fd = fds[1];
    remote.remote.isNonBlocking = true;
    suite.expect(configurePacedTransportTLSRuntime(serverUUID, rootCert, rootKey, serverCert, serverKey, &failure) && failure.empty() &&
                     remote.remote.beginTransportTLS(true),
                 "tls_fragmented_artifact_begins_server_tls");
    peer.noteTransportActivated();
    const uint32_t initialTransportEpoch = peer.transportEpoch;
    brain.brains.insert(&peer);

    String payload = {};
    payload.reserve(4u * 1024u * 1024u);
    for (uint32_t i = 0; i < 4u * 1024u * 1024u; ++i) payload.append(uint8_t(i));
    String artifact = {};
    Message::construct(artifact, BrainTopic::updateBundle, payload);
    String queueFailure = {};
    suite.expect(peer.queueArtifactMessage(std::move(artifact), &queueFailure) && queueFailure.empty(),
                 "tls_fragmented_artifact_queues_bulk_frame");

    RingInterface *previousInterfacer = Ring::interfacer;
    auto previousLifecycler = Ring::lifecycler;
    Ring::interfacer = &brain;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::queueRecv(&peer);
    Ring::queueSend(&peer);
    remote.arm();
    Ring::start();

    std::fprintf(stderr,
                 "tls_fragmented_artifact_metrics ticks=%u artifacts=%u controls=%u controlsCiphertext=%u ack=%llu sent=%llu deadline=%d parseFailed=%d epoch=%u closeQueued=%u closeProcessed=%u\n",
                 remote.ticks, remote.completedArtifacts, remote.controlFramesReceived, remote.controlsQueuedWithCiphertext,
                 static_cast<unsigned long long>(peer.lastHeartbeatAckNonce),
                 static_cast<unsigned long long>(peer.lastHeartbeatSentNonce), int(remote.deadlineFired), int(remote.parseFailed),
                 peer.transportEpoch, peer.queuedCloseTransportEpoch, peer.processedCloseTransportEpoch);
    suite.expect(!remote.deadlineFired && !remote.parseFailed && remote.completedArtifacts == 1,
                 "tls_fragmented_artifact_delivers_bulk_without_framing_failure");
    suite.expect(remote.controlFramesReceived == 12 && remote.controlsQueuedWithCiphertext > 0,
                 "tls_fragmented_artifact_orders_controls_during_ciphertext_send");
    suite.expect(peer.lastHeartbeatAckNonce >= 64 && peer.lastHeartbeatAckNonce == peer.lastHeartbeatSentNonce,
                 "tls_fragmented_artifact_receives_64_heartbeat_acks");
    suite.expect(peer.isTLSNegotiated() && peer.tlsPeerVerified && peer.tlsPeerUUID == serverUUID,
                 "tls_fragmented_artifact_authenticates_configured_server_identity");
    suite.expect(peer.transportEpoch == initialTransportEpoch && peer.queuedCloseTransportEpoch == 0 &&
                     peer.processedCloseTransportEpoch == 0 && Ring::socketIsClosing(&peer) == false,
                 "tls_fragmented_artifact_preserves_connection_without_close");

    Ring::interfacer = previousInterfacer;
    Ring::lifecycler = previousLifecycler;
    Ring::exit = false;
    Ring::uninstallFromFixedFileSlot(&peer);
    ::close(fds[1]);
    peer.fd = -1;
    peer.isFixedFile = false;
    brain.brains.erase(&peer);
    ProdigyTransportTLSRuntime::clear();
  };

  auto runRestoredDeploymentChainFixtures = [&]() -> void {
    withUniqueMothershipSocket("self_elect_as_master_promotes_newer_pending_deployment_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    DeploymentPlan olderPlan = makeDeploymentPlan(61'001, 1);
    DeploymentPlan newerPlan = makeDeploymentPlan(61'001, 2);

    ApplicationDeployment *older = new ApplicationDeployment();
    older->plan = olderPlan;
    brain.deployments.insert_or_assign(olderPlan.config.deploymentID(), older);
    brain.deploymentsByApp.insert_or_assign(olderPlan.config.applicationID, older);
    brain.deploymentPlans.insert_or_assign(newerPlan.config.deploymentID(), newerPlan);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.deploymentPlans.empty(), "self_elect_as_master_promotes_newer_pending_deployment_clears_pending_plan_map");
    suite.expect(brain.deployments.contains(newerPlan.config.deploymentID()), "self_elect_as_master_promotes_newer_pending_deployment_materializes_newer_deployment");

    ApplicationDeployment *newer = brain.deployments[newerPlan.config.deploymentID()];
    suite.expect(newer != nullptr, "self_elect_as_master_promotes_newer_pending_deployment_stores_newer_deployment");
    if (newer != nullptr)
    {
      suite.expect(brain.deploymentsByApp[newerPlan.config.applicationID] == newer, "self_elect_as_master_promotes_newer_pending_deployment_repoints_app_index");
      suite.expect(newer->previous == older, "self_elect_as_master_promotes_newer_pending_deployment_links_previous_generation");
      suite.expect(older->next == newer, "self_elect_as_master_promotes_newer_pending_deployment_links_next_generation");
      delete newer;
    }

    delete older;
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    });

    withUniqueMothershipSocket("self_elect_as_master_keeps_newer_existing_deployment_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    DeploymentPlan existingPlan = makeDeploymentPlan(61'002, 4);
    DeploymentPlan stalePendingPlan = makeDeploymentPlan(61'002, 3);

    ApplicationDeployment *existing = new ApplicationDeployment();
    existing->plan = existingPlan;
    brain.deployments.insert_or_assign(existingPlan.config.deploymentID(), existing);
    brain.deploymentsByApp.insert_or_assign(existingPlan.config.applicationID, existing);
    brain.deploymentPlans.insert_or_assign(stalePendingPlan.config.deploymentID(), stalePendingPlan);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.deploymentPlans.empty(), "self_elect_as_master_keeps_newer_existing_deployment_clears_pending_plan_map");
    suite.expect(brain.deployments.contains(stalePendingPlan.config.deploymentID()), "self_elect_as_master_keeps_newer_existing_deployment_still_materializes_pending_entry");
    suite.expect(brain.deploymentsByApp[existingPlan.config.applicationID] == existing,
                 "self_elect_as_master_keeps_newer_existing_deployment_preserves_live_owner_as_head");

    ApplicationDeployment *stale = brain.deployments[stalePendingPlan.config.deploymentID()];
    suite.expect(stale != nullptr, "self_elect_as_master_keeps_newer_existing_deployment_stores_stale_deployment");
    if (stale != nullptr)
    {
      suite.expect(stale->previous == nullptr && stale->next == existing &&
                       existing->previous == stale && existing->next == nullptr,
                   "self_elect_as_master_keeps_newer_existing_deployment_rebuilds_complete_ordered_chain");
      delete stale;
    }

    delete existing;
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    });

  };

  auto installNeuronSocket = [&](TestBrain& brain, Machine& machine, int& peerFD) -> bool {
    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
    {
      return false;
    }

    RingDispatcher::installMultiplexee(&machine.neuron, &brain);
    machine.neuron.fd = sv[0];
    Ring::installFDIntoFixedFileSlot(&machine.neuron);
    peerFD = sv[1];
    return true;
  };

  auto cleanupNeuronSocket = [&](NeuronView& neuron, int& peerFD) -> void {
    if (neuron.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&neuron);
    }
    else if (neuron.fd >= 0)
    {
      ::close(neuron.fd);
    }

    neuron.fd = -1;
    neuron.isFixedFile = false;

    if (peerFD >= 0)
    {
      ::close(peerFD);
      peerFD = -1;
    }
  };

  auto runRestoredInventoryReplayProgressFixture = [&]() -> void {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    BrainBase *savedBrain = thisBrain;
    thisBrain = &brain;
    brain.weAreMaster = true;
    brain.ignited = true;
    brain.recoveringPersistedNeuronInventory = true;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    brain.brainConfig.datacenterFragment = 0x42;

    Machine machine = {};
    machine.uuid = uint128_t(0xA201);
    machine.fragment = 0x010203;
    machine.state = MachineState::healthy;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);

    DeploymentPlan plan = makeDeploymentPlan(0xA2, 1);
    plan.canaryCount = 0;
    plan.hasApiCredentialPolicy = true;
    plan.apiCredentialPolicy.applicationID = plan.config.applicationID;
    ApplicationDeployment deployment = {};
    deployment.plan = plan;
    deployment.state = DeploymentState::running;
    brain.deployments.insert_or_assign(plan.config.deploymentID(), &deployment);

    ContainerView container = {};
    container.uuid = uint128_t(0xA202);
    container.applicationID = plan.config.applicationID;
    container.deploymentID = plan.config.deploymentID();
    container.lifetime = ApplicationLifetime::base;
    container.state = ContainerState::scheduled;
    container.machine = &machine;
    container.fragment = 1;
    deployment.containers.insert(&container);
    machine.upsertContainerIndexEntry(container.deploymentID, &container);
    brain.containers.insert_or_assign(container.uuid, &container);

    int peerFD = -1;
    if (installNeuronSocket(brain, machine, peerFD) == false)
    {
      suite.expect(false, "restored_inventory_replay_progress_installs_control_socket");
      brain.containers.erase(container.uuid);
      machine.removeContainerIndexEntry(container.deploymentID, &container);
      deployment.containers.erase(&container);
      brain.deployments.erase(plan.config.deploymentID());
      brain.neurons.erase(&machine.neuron);
      brain.machinesByUUID.erase(machine.uuid);
      brain.machines.erase(&machine);
      thisBrain = savedBrain;
      return;
    }

    auto sendAcceptedEmptyInventory = [&]() -> void {
      String upload = {};
      const uint32_t headerOffset = Message::appendHeader(upload, NeuronTopic::stateUpload);
      struct local_container_subnet6 fragment = {};
      fragment.dpfx = brain.brainConfig.datacenterFragment;
      fragment.mpfx[0] = uint8_t((machine.fragment >> 16) & 0xFF);
      fragment.mpfx[1] = uint8_t((machine.fragment >> 8) & 0xFF);
      fragment.mpfx[2] = uint8_t(machine.fragment & 0xFF);
      Message::appendAlignedBuffer<Alignment::one>(
          upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
      Message::finish(upload, headerOffset);
      brain.testNeuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
    };
    auto countQueuedStateUploads = [&]() -> uint32_t {
      uint32_t count = 0;
      forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
        if (NeuronTopic(queued->topic) == NeuronTopic::stateUpload)
        {
          ++count;
        }
      });
      return count;
    };

    // A post-close inventory can discover that a scheduled launch never
    // became a process and queue the canonical UUID for replay. Fragment
    // refresh observes the same not-ready machine before that reply arrives;
    // both owners must share one request on this control-stream generation.
    brain.machinesAwaitingPostCloseInventory.insert(machine.uuid);
    sendAcceptedEmptyInventory();
    brain.refreshMachineFragmentAssignmentsIfPossible();
    suite.expect(countQueuedStateUploads() == 1 && machine.stateUploadRequestPending &&
                     machine.stateUploadRequestIOGeneration == machine.neuron.ioGeneration,
                 "post_close_inventory_and_fragment_refresh_coalesce_one_state_upload_request");
    sendAcceptedEmptyInventory();
    suite.expect(machine.stateUploadRequestPending == false &&
                     machine.stateUploadRequestIOGeneration == 0,
                 "accepted_post_close_replay_inventory_reopens_state_upload_request_gate");
    machine.neuron.wBuffer.clear();

    sendAcceptedEmptyInventory();
    sendAcceptedEmptyInventory();
    suite.expect(machine.runtimeReady && brain.persistedMachineInventoryUploaded.contains(machine.uuid) &&
                     brain.containerRetirementInventoryByMachine.contains(machine.uuid) &&
                     brain.containerRetirementInventoryByMachine[machine.uuid].ioGeneration == machine.neuron.ioGeneration,
                 "restored_inventory_replay_progress_accepts_empty_inventory_for_current_control_generation");

    ContainerPlan replayPlan = {};
    replayPlan.uuid = container.uuid;
    replayPlan.config = plan.config;
    String serializedReplayPlan = {};
    BitseryEngine::serialize(serializedReplayPlan, replayPlan);
    Vector<String> canonicalInventory = {};
    canonicalInventory.push_back(std::move(serializedReplayPlan));
    brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(machine.uuid, canonicalInventory);
    brain.pendingRestoredContainerInventory.insert(container.uuid);
    machine.neuron.wBuffer.clear();

    brain.testReplayRestoredContainerInventory();
    const uint32_t firstReplayFrames = countQueuedStateUploads();

    sendAcceptedEmptyInventory();
    brain.persistedMachineInventoryEnumerated = true;
    String restartedFailure = {};
    brain.testNeuronHandler(
        &machine.neuron,
        buildNeuronMessage(restartedFailure,
                           NeuronTopic::containerFailed,
                           container.uuid,
                           int64_t(1'700'000'000'001),
                           int(SIGKILL),
                           "restored replay restart"_ctv,
                           true));
    const uint32_t failureReplayFrames = countQueuedStateUploads();
    const auto replayAfterFailure =
        brain.restoredContainerInventoryReplayByMachine.find(machine.uuid);
    suite.expect(container.state == ContainerState::crashedRestarting,
                 "restored_inventory_restarted_failure_applies_failure_state");
    suite.expect(failureReplayFrames == 2,
                 "restored_inventory_restarted_failure_wakes_second_inventory_replay");
    suite.expect(replayAfterFailure != brain.restoredContainerInventoryReplayByMachine.end() &&
                     replayAfterFailure->second.attempts == 2 &&
                     replayAfterFailure->second.awaitingInventory &&
                     brain.pendingRestoredContainerInventory.contains(container.uuid) &&
                     !brain.persistedInventoryConfirmedAbsentContainers.contains(container.uuid),
                 "restored_inventory_restarted_failure_preserves_bounded_replay_budget");

    // The stack-owned fixture view cannot enter the destructive finalizer.
    // Holding its durable authority gate also proves the exhausted replay
    // hands off a candidate without requiring retirement in the same turn.
    brain.masterAuthorityRuntimeStateDurable = false;
    sendAcceptedEmptyInventory();
    suite.expect(firstReplayFrames == 1,
                 "restored_inventory_restarted_failure_starts_one_inventory_replay");
    suite.expect(countQueuedStateUploads() == 2,
                 "restored_inventory_restarted_failure_keeps_replay_budget_bounded_after_empty_inventory");
    suite.expect(!Ring::socketIsClosing(&machine.neuron) &&
                     !brain.pendingRestoredContainerInventory.contains(container.uuid) &&
                     brain.persistedInventoryConfirmedAbsentContainers.contains(container.uuid) &&
                     !brain.restoredContainerInventoryReplayByMachine.contains(machine.uuid),
                 "restored_inventory_restarted_failure_hands_exhausted_replay_to_absence_finalizer");

    cleanupNeuronSocket(machine.neuron, peerFD);
    brain.pendingRestoredContainerInventory.clear();
    brain.persistedInventoryConfirmedAbsentContainers.clear();
    brain.persistedMachineStateUploadPlansByMachine.clear();
    brain.containerRetirementInventoryByMachine.clear();
    brain.containers.erase(container.uuid);
    machine.removeContainerIndexEntry(container.deploymentID, &container);
    deployment.containers.erase(&container);
    brain.deployments.erase(plan.config.deploymentID());
    brain.neurons.erase(&machine.neuron);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
    thisBrain = savedBrain;
  };

  auto runMachineDecommissionFailedDrainSnapshotFixture = [&]() -> void {
    BrainBase *savedBrain = thisBrain;
    TestBrain brain = {};
    Mesh mesh = {};
    brain.mesh = &mesh;
    thisBrain = &brain;

    Machine machine = {};
    ApplicationDeployment first = {};
    ApplicationDeployment second = {};
    ApplicationDeployment firstSuccessor = {};
    ApplicationDeployment secondSuccessor = {};
    first.plan = makeDeploymentPlan(6092, 1);
    second.plan = makeDeploymentPlan(6093, 1);
    // Running deployments: a state-none deployment with members is one a
    // promoted master has not resumed, which evacuation deliberately skips.
    first.state = DeploymentState::running;
    second.state = DeploymentState::running;
    firstSuccessor.state = DeploymentState::deploying;
    secondSuccessor.state = DeploymentState::deploying;
    first.next = &firstSuccessor;
    second.next = &secondSuccessor;
    brain.deployments.insert_or_assign(first.plan.config.deploymentID(), &first);
    brain.deployments.insert_or_assign(second.plan.config.deploymentID(), &second);

    auto addHealthyContainer = [&](ApplicationDeployment& deployment, uint128_t uuid) {
      ContainerView *container = new ContainerView();
      container->uuid = uuid;
      container->applicationID = deployment.plan.config.applicationID;
      container->deploymentID = deployment.plan.config.deploymentID();
      container->lifetime = ApplicationLifetime::base;
      container->state = ContainerState::healthy;
      container->machine = &machine;
      deployment.containers.insert(container);
      machine.upsertContainerIndexEntry(container->deploymentID, container);
      brain.containers.insert_or_assign(container->uuid, container);
    };
    addHealthyContainer(first, uint128_t(609201));
    addHealthyContainer(second, uint128_t(609301));

    brain.testEvacuateFailedMachineContainers(&machine);
    suite.expect(machine.containersByDeploymentID.size() == 0 && first.containers.empty() &&
                     second.containers.empty() && brain.containers.empty(),
                 "machine_decommission_failed_drain_snapshots_all_deployments");

    brain.deployments.clear();
    thisBrain = savedBrain;
  };

  auto runMachineDecommissionEvacuationReceiptFixture = [&]() -> void {
    BrainBase *savedBrain = thisBrain;
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    thisBrain = &brain;
    ScopedRing scopedRing = {};

    Rack *rack = new Rack();
    rack->uuid = 6094;
    Machine *machine = new Machine();
    machine->uuid = uint128_t(609401);
    machine->state = MachineState::decommissioning;
    machine->rack = rack;
    machine->rackUUID = rack->uuid;
    machine->neuron.machine = machine;
    rack->machines.insert(machine);
    brain.racks.insert_or_assign(rack->uuid, rack);
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    brain.neurons.insert(&machine->neuron);

    brain.decommissionMachine(machine);
    auto retirement = brain.retiringMachinesByNeuron.find(&machine->neuron);
    if (retirement != brain.retiringMachinesByNeuron.end())
    {
      retirement->second.closeQueued = true;
      retirement->second.ringCloseObserved = true;
    }
    NeuronView *retiringNeuron = &machine->neuron;
    const uint32_t rackUUID = rack->uuid;

    brain.holdRuntimeStatePersist = true;
    brain.testReapRetiringMachines();
    suite.expect(brain.pendingRuntimeStatePersistence.size() == 1 &&
                     brain.retiringMachinesByNeuron.contains(retiringNeuron) && brain.racks.contains(rackUUID),
                 "machine_decommission_held_evacuation_receipt_retains_physical_machine");

    brain.weAreMaster = false;
    brain.finishRuntimeStatePersistence(false);
    suite.expect(brain.pendingRuntimeStatePersistence.empty() && brain.retiringMachinesByNeuron.contains(retiringNeuron) &&
                     brain.retiredMachineIdentities.size() == 1 &&
                     brain.retiredMachineIdentities.begin()->second.evacuationComplete == false,
                 "machine_decommission_failed_evacuation_receipt_retains_physical_machine");

    brain.weAreMaster = true;
    brain.holdRuntimeStatePersist = true;
    brain.testReapRetiringMachines();
    suite.expect(brain.pendingRuntimeStatePersistence.size() == 1 &&
                     brain.retiringMachinesByNeuron.contains(retiringNeuron),
                 "machine_decommission_successful_evacuation_receipt_waits_before_physical_reap");

    brain.holdRuntimeStatePersist = false;
    brain.finishRuntimeStatePersistence(true);
    suite.expect(brain.retiringMachinesByNeuron.empty() && brain.racks.empty(),
                 "machine_decommission_successful_evacuation_receipt_allows_physical_reap");

    thisBrain = savedBrain;
  };

  auto runMachineDecommissionSuspendedDrainFixture = [&]() -> void {
    BrainBase *savedBrain = thisBrain;
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    Mesh mesh = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    brain.mesh = &mesh;
    thisBrain = &brain;
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};

    DeploymentPlan plan = makeDeploymentPlan(6091, 1);
    plan.canaryCount = 0;
    plan.hasApiCredentialPolicy = true;
    plan.apiCredentialPolicy.applicationID = plan.config.applicationID;
    ApplicationDeployment *deployment = new ApplicationDeployment();
    deployment->plan = plan;
    deployment->state = DeploymentState::running;
    deployment->nTargetBase = 1;
    deployment->nDeployedBase = 1;
    deployment->nHealthyBase = 1;
    brain.deployments.insert_or_assign(plan.config.deploymentID(), deployment);

    Rack *retiringRack = new Rack();
    retiringRack->uuid = 99;
    Machine *retiring = new Machine();
    retiring->uuid = uint128_t(9901);
    retiring->private4 = 99;
    retiring->state = MachineState::hardwareFailure;
    retiring->lifetime = MachineLifetime::ondemand;
    retiring->rack = retiringRack;
    retiring->rackUUID = retiringRack->uuid;
    retiring->neuron.machine = retiring;
    retiring->neuron.connected = true;
    retiring->ownedLogicalCores = 4;
    retiring->memoryMB_available = 4096;
    retiring->storageMB_available = 4096;
    prodigyRecomputeMachineCPUAvailability(retiring, prodigyActiveSharedCPUOvercommitPermille());
    prodigyDebitMachineScalarResources(retiring, plan.config, 1);
    retiringRack->machines.insert(retiring);
    brain.racks.insert_or_assign(retiringRack->uuid, retiringRack);
    brain.machines.insert(retiring);
    brain.machinesByUUID.insert_or_assign(retiring->uuid, retiring);
    brain.neurons.insert(&retiring->neuron);
    int retiringPeerFD = -1;
    suite.expect(installNeuronSocket(brain, *retiring, retiringPeerFD),
                 "machine_decommission_suspended_drain_installs_retiring_transport");

    Rack *replacementRack = new Rack();
    replacementRack->uuid = 100;
    Machine *replacement = new Machine();
    replacement->uuid = uint128_t(10001);
    replacement->private4 = 100;
    replacement->state = MachineState::deploying;
    replacement->lifetime = MachineLifetime::ondemand;
    replacement->rack = replacementRack;
    replacement->rackUUID = replacementRack->uuid;
    replacement->fragment = 2;
    replacement->neuron.machine = replacement;
    replacement->neuron.connected = true;
    replacement->ownedLogicalCores = 4;
    replacement->memoryMB_available = 4096;
    replacement->storageMB_available = 4096;
    prodigyRecomputeMachineCPUAvailability(replacement, prodigyActiveSharedCPUOvercommitPermille());
    replacementRack->machines.insert(replacement);
    brain.racks.insert_or_assign(replacementRack->uuid, replacementRack);
    brain.machines.insert(replacement);
    brain.machinesByUUID.insert_or_assign(replacement->uuid, replacement);
    brain.neurons.insert(&replacement->neuron);
    int replacementPeerFD = -1;
    suite.expect(installNeuronSocket(brain, *replacement, replacementPeerFD),
                 "machine_decommission_suspended_drain_installs_replacement_transport");

    ContainerView *container = new ContainerView();
    container->uuid = uint128_t(609101);
    container->applicationID = plan.config.applicationID;
    container->deploymentID = plan.config.deploymentID();
    container->lifetime = ApplicationLifetime::base;
    container->state = ContainerState::healthy;
    container->machine = retiring;
    container->fragment = 1;
    deployment->containers.insert(container);
    deployment->countPerMachine[retiring] = 1;
    deployment->countPerRack[retiringRack] = 1;
    retiring->upsertContainerIndexEntry(container->deploymentID, container);
    brain.containers.insert_or_assign(container->uuid, container);

    brain.decommissionMachine(retiring);
    suite.expect(deployment->nSuspended > 0 && replacement->claims.size() == 1,
                 "machine_decommission_suspended_drain_waits_on_replacement_claim");

    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(deadline.fired == false && brain.retiringMachinesByNeuron.contains(&retiring->neuron) && brain.retiringMachinesByNeuron[&retiring->neuron].ringCloseObserved,
                 "machine_decommission_suspended_drain_close_keeps_machine_quarantined");
    suite.expect(brain.racks.contains(99) && deployment->nSuspended > 0,
                 "machine_decommission_suspended_drain_keeps_rack_and_frame_alive");

    replacement->state = MachineState::healthy;
    replacement->runtimeReady = true;
    seedPlacementInventory(*replacement, 2048, 2048);
    brain.resumeMachineClaimsIfSchedulingReady(replacement);
    ContainerView *replacementContainer = nullptr;
    for (ContainerView *candidate : deployment->containers)
    {
      if (candidate != nullptr && candidate->machine == replacement)
      {
        replacementContainer = candidate;
        break;
      }
    }
    suite.expect(replacementContainer != nullptr && replacementContainer->state == ContainerState::scheduled && deployment->nSuspended > 0,
                 "machine_decommission_suspended_drain_resumes_onto_replacement");
    if (replacementContainer != nullptr)
    {
      deployment->containerIsHealthy(replacementContainer);
    }
    suite.expect(deployment->nSuspended == 0 && deployment->schedulingStack.execution == nullptr,
                 "machine_decommission_suspended_drain_reaches_quiescence");

    brain.testReapRetiringMachines();
    suite.expect(brain.retiringMachinesByNeuron.empty() && brain.racks.contains(99) == false &&
                     brain.racks.contains(100) && deployment->countPerMachine.size() == 1 &&
                     deployment->countPerMachine.getIf(replacement) == 1,
                 "machine_decommission_suspended_drain_reaps_after_exact_quiescence");

    RingExitDeadline flushDeadline(20);
    flushDeadline.arm();
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    if (replacementContainer != nullptr)
    {
      deployment->destructContainer(replacementContainer);
      deployment->containerDestroyed(replacementContainer);
    }
    cleanupNeuronSocket(replacement->neuron, replacementPeerFD);
    if (retiringPeerFD >= 0)
    {
      ::close(retiringPeerFD);
    }
    brain.deployments.clear();
    brain.machines.erase(replacement);
    brain.machinesByUUID.erase(replacement->uuid);
    brain.neurons.erase(&replacement->neuron);
    replacementRack->machines.erase(replacement);
    brain.racks.erase(replacementRack->uuid);
    delete replacement;
    delete replacementRack;
    delete deployment;
    thisBrain = savedBrain;
  };

  auto runShouldWeConnectFamilyFallbackFixture = [&](TestBrain& brain) -> void {
    Vector<ClusterMachinePeerAddress> ipv6OnlyCandidates = {};
    ipv6OnlyCandidates.push_back(ClusterMachinePeerAddress {"2001:db8::1"_ctv, 0});
    brain.localBrainPeerAddresses = ipv6OnlyCandidates;
    brain.localBrainPeerAddress = {};
    BrainView familyMismatchFalse = {};
    familyMismatchFalse.peerAddress = IPAddress("10.0.0.20", false);
    // A known peer UUID takes the identity-order path. Keep it absent here so
    // this fixture covers only legacy address fallback after the family mismatch.
    familyMismatchFalse.uuid = 0;
    suite.expect(brain.testShouldWeConnectToBrain(&familyMismatchFalse), "should_we_connect_to_brain_skips_mismatched_local_candidate_family_and_falls_back_to_neuron_private4");
  };

  auto countQueuedTopics = [&](String buffer, Vector<uint16_t>& topics) -> bool {
    topics.clear();
    forEachMessageInBuffer(buffer, [&](Message *message) -> void {
      topics.push_back(message->topic);
    });
    return true;
  };

  auto findNeuronRegistrationRequiresState = [&](String buffer, bool& requiresState) -> bool {
    bool found = false;
    forEachMessageInBuffer(buffer, [&](Message *message) -> void {
      if (found || NeuronTopic(message->topic) != NeuronTopic::registration)
      {
        return;
      }

      uint8_t *args = message->args;
      if (args >= message->terminal())
      {
        return;
      }

      Message::extractArg<ArgumentNature::fixed>(args, requiresState);
      found = true;
    });
    return found;
  };

  auto runNeuronReconnectInventoryFixture = [&]() {
  for (bool recoveringInventory : {false, true})
  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.ignited = !recoveringInventory;
    brain.recoveringPersistedNeuronInventory = recoveringInventory;

    Machine machine = {};
    machine.private4 = IPAddress("10.0.0.21", false).v4;
    machine.uuid = uint128_t(0x9021);
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.neuron.machine = &machine;
    machine.neuron.hadSuccessfulConnection = true;
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_neuron_connect_handler_reconnect_installs_socket");
    if (installed)
    {
      Message::construct(machine.neuron.wBuffer, NeuronTopic::spinContainer, uint128_t(0), String("stale"_ctv));

      brain.testConnectHandler(&machine.neuron, 0);

      Vector<uint16_t> topics = {};
      bool requiresState = true;
      suite.expect(countQueuedTopics(machine.neuron.wBuffer, topics), "brain_neuron_connect_handler_reconnect_parses_messages");
      suite.expect(findNeuronRegistrationRequiresState(machine.neuron.wBuffer, requiresState), "brain_neuron_connect_handler_reconnect_finds_registration_payload");
      suite.expect(topics.size() == 1, "brain_neuron_connect_handler_reconnect_drops_stale_payload");
      suite.expect(topics[0] == uint16_t(NeuronTopic::registration), "brain_neuron_connect_handler_reconnect_requeues_registration_only");
      suite.expect(requiresState,
                   "brain_neuron_reconnect_always_requests_fresh_inventory_before_ignition");

      Ring::uninstallFromFixedFileSlot(&machine.neuron);
      ::close(peerFD);
      machine.neuron.fd = -1;
    }
  }
  };

  auto runRecoveredInventoryWhiteholeFixtures = [&]() -> void {
  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.weAreMaster = true;
    brain.recoveringPersistedNeuronInventory = true;
    brain.persistedMachineInventoryEnumerated = true;
    Machine machine = {};
    machine.uuid = uint128_t(0x7B0);
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 71;
    brain.machines.insert(&machine);
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);

    ContainerView retained = {};
    retained.uuid = uint128_t(0x7B1);
    retained.applicationID = 7;
    retained.deploymentID = (uint64_t(7) << 48) | 0x7B1;
    retained.machine = &machine;
    retained.state = ContainerState::scheduled;
    Whitehole attached = {};
    attached.hasAddress = true;
    attached.address = IPAddress("10.0.2.15", false);
    attached.sourcePort = 49'152;
    retained.whiteholes.push_back(attached);
    brain.containers.insert_or_assign(retained.uuid, &retained);

    RoutableResourceLease attachedLease = {};
    attachedLease.kind = RoutableResourceLeaseKind::whiteholeAddressPort;
    attachedLease.owner.applicationID = retained.applicationID;
    attachedLease.owner.deploymentID = retained.deploymentID;
    attachedLease.address = attached.address;
    attachedLease.sourcePort = attached.sourcePort;
    RoutableResourceLease orphanLease = attachedLease;
    orphanLease.sourcePort += 1;
    RoutableResourceLease nonWhitehole = attachedLease;
    nonWhitehole.kind = RoutableResourceLeaseKind::wormholeAddress;
    brain.routableResourceLeaseRuntimeState = {attachedLease, orphanLease, nonWhitehole};

    Machine::Claim claim = {};
    machine.claims.push_back(claim);
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "recovered_inventory_whitehole_prune_skips_active_machine_claim");
    machine.claims.clear();
    machine.state = MachineState::hardwareFailure;
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "recovered_inventory_whitehole_prune_skips_terminal_machine");
    machine.state = MachineState::healthy;
    machine.neuron.connected = false;
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "recovered_inventory_whitehole_prune_skips_unavailable_control");
    machine.neuron.connected = true;

    ApplicationDeployment allocating = {};
    CoroutineStack allocation = {};
    allocating.canaryStack = &allocation;
    brain.deployments.insert_or_assign(uint64_t(0x7B2), &allocating);
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "recovered_inventory_whitehole_prune_skips_partial_allocation");
    brain.deployments.erase(uint64_t(0x7B2));

    brain.failRuntimeStatePersist = true;
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() == false &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "recovered_inventory_whitehole_prune_restores_leases_after_persist_failure");
    brain.failRuntimeStatePersist = false;

    const uint32_t persistsBeforeRejectedAdmission = brain.persistCalls;
    brain.rejectUpdateSelfPersistenceAdmission = true;
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() == false &&
                     brain.routableResourceLeaseRuntimeState.size() == 3 &&
                     brain.persistCalls == persistsBeforeRejectedAdmission &&
                     brain.testRecoveryPersistenceRetryPending() == false,
                 "recovered_inventory_whitehole_prune_terminal_admission_stays_fenced");
    brain.rejectUpdateSelfPersistenceAdmission = false;

    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.routableResourceLeaseRuntimeState.size() == 2 &&
                     brain.routableResourceLeaseRuntimeState[0].kind == RoutableResourceLeaseKind::whiteholeAddressPort &&
                     brain.routableResourceLeaseRuntimeState[1].kind == RoutableResourceLeaseKind::wormholeAddress,
                 "recovered_inventory_whitehole_prune_keeps_canonical_and_nonwhitehole_leases");
    const uint32_t persistedAfterPrune = brain.persistCalls;
    suite.expect(brain.testPruneRecoveredInventoryOrphanWhiteholeLeases() &&
                     brain.persistCalls == persistedAfterPrune,
                 "recovered_inventory_whitehole_prune_is_idempotent_after_cleanup");

    brain.routableResourceLeaseRuntimeState.push_back(orphanLease);
    Mesh mesh = {};
    brain.mesh = &mesh;
    brain.ignited = true;
    brain.provideAuthoritativeSingleBrainTopology();
    brain.updateSelfPersistenceBackpressureResponses = 3;
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory() &&
                     brain.testRecoveryPersistenceRetryPending() &&
                     brain.persistCalls == persistedAfterPrune &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "persisted_inventory_recovery_backpressure_arms_retry_without_pruning");
    brain.testRetryDeferredRecoveryPersistence();
    brain.testRetryDeferredRecoveryPersistence();
    suite.expect(brain.testRecoveringPersistedNeuronInventory() &&
                     brain.testRecoveryPersistenceRetryPending() &&
                     brain.persistCalls == persistedAfterPrune &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "persisted_inventory_recovery_retry_stays_coalesced_during_backpressure");
    brain.testRetryDeferredRecoveryPersistence();
    suite.expect(brain.testRecoveringPersistedNeuronInventory() == false &&
                     brain.testRecoveryPersistenceRetryPending() == false &&
                     brain.persistCalls == persistedAfterPrune + 1 &&
                     brain.routableResourceLeaseRuntimeState.size() == 2,
                 "persisted_inventory_recovery_retry_finalizes_after_capacity_returns");

    // Admission may succeed before the asynchronous writer rejects the
    // snapshot. Preserve one heartbeat-owned retry after rolling the orphan
    // lease prune back; recovered inventory can otherwise remain gated with
    // no later Neuron upload to wake it.
    brain.recoveringPersistedNeuronInventory = true;
    brain.routableResourceLeaseRuntimeState.push_back(orphanLease);
    brain.holdRuntimeStatePersist = true;
    const uint32_t persistsBeforeRejectedCompletion = brain.persistCalls;
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory() &&
                     brain.pendingRuntimeStatePersistence.size() == 1 &&
                     brain.routableResourceLeaseRuntimeState.size() == 2,
                 "persisted_inventory_recovery_async_writer_rejection_waits_for_receipt");
    brain.finishRuntimeStatePersistence(false);
    suite.expect(brain.pendingRuntimeStatePersistence.empty() &&
                     brain.testRecoveringPersistedNeuronInventory() &&
                     brain.testRecoveryPersistenceRetryPending() &&
                     brain.persistCalls == persistsBeforeRejectedCompletion &&
                     brain.routableResourceLeaseRuntimeState.size() == 3,
                 "persisted_inventory_recovery_async_writer_rejection_arms_retry");
    brain.holdRuntimeStatePersist = false;
    brain.testRetryDeferredRecoveryPersistence();
    suite.expect(brain.testRecoveringPersistedNeuronInventory() == false &&
                     brain.testRecoveryPersistenceRetryPending() == false &&
                     brain.persistCalls == persistsBeforeRejectedCompletion + 1 &&
                     brain.routableResourceLeaseRuntimeState.size() == 2,
                 "persisted_inventory_recovery_async_writer_rejection_retries_without_upload");

    brain.containers.erase(retained.uuid);
    brain.machines.erase(&machine);
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.weAreMaster = true;
    brain.recoveringPersistedNeuronInventory = true;
    brain.persistedMachineInventoryEnumerated = true;
    brain.provideAuthoritativeSingleBrainTopology();

    Machine machine = {};
    machine.uuid = uint128_t(0x710);
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    brain.machines.insert(&machine);
    RoutableResourceLease inventoryBlockedOrphan = {};
    inventoryBlockedOrphan.kind = RoutableResourceLeaseKind::whiteholeAddressPort;
    inventoryBlockedOrphan.owner.deploymentID = uint64_t(0x710);
    inventoryBlockedOrphan.address = IPAddress("10.0.2.15", false);
    inventoryBlockedOrphan.sourcePort = 49'153;
    brain.routableResourceLeaseRuntimeState.push_back(inventoryBlockedOrphan);

    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory() &&
                     brain.routableResourceLeaseRuntimeState.size() == 1,
                 "persisted_inventory_recovery_waits_for_authoritative_machine_upload");

    // An empty upload is authoritative: exercise the actual message owner,
    // which must open the gate for a genuinely missing runtime.
    brain.brainConfig.datacenterFragment = 0x34;
    machine.fragment = 7;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    int inventoryPeerFD = -1;
    if (installNeuronSocket(brain, machine, inventoryPeerFD) == false)
    {
      suite.expect(false, "persisted_inventory_recovery_socket_installed");
      brain.machines.erase(&machine);
      return;
    }
    String upload = {};
    uint32_t headerOffset = Message::appendHeader(upload, NeuronTopic::stateUpload);
    struct local_container_subnet6 fragment = {};
    fragment.dpfx = brain.brainConfig.datacenterFragment;
    fragment.mpfx[2] = 7;
    Message::appendAlignedBuffer<Alignment::one>(
        upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
    Message::finish(upload, headerOffset);
    brain.testNeuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
    suite.expect(brain.persistedMachineInventoryUploaded.contains(machine.uuid),
                 "persisted_inventory_recovery_credits_actual_empty_upload");

    brain.queueNeuronStateUploadForMachine(&machine);
    suite.expect(brain.persistedMachineInventoryUploaded.contains(machine.uuid) == false &&
                     brain.testFinalizePersistedNeuronInventoryRecovery() == false,
                 "persisted_inventory_recovery_replay_invalidates_prior_upload");

    brain.testNeuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
    brain.neurons.insert(&machine.neuron);
    cleanupNeuronSocket(machine.neuron, inventoryPeerFD);
    brain.testCloseHandler(&machine.neuron);
    suite.expect(brain.persistedMachineInventoryUploaded.contains(machine.uuid) == false &&
                     brain.testFinalizePersistedNeuronInventoryRecovery() == false,
                 "persisted_inventory_recovery_close_invalidates_prior_upload");
    brain.neurons.erase(&machine.neuron);
    brain.testEraseNeuronReconnectWaiter(&machine.neuron);
    if (installNeuronSocket(brain, machine, inventoryPeerFD) == false)
    {
      suite.expect(false, "persisted_inventory_recovery_reconnected_socket_installed");
      brain.machines.erase(&machine);
      return;
    }
    machine.neuron.connected = true;

    brain.testNeuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory() &&
                     brain.routableResourceLeaseRuntimeState.size() == 1,
                 "persisted_inventory_recovery_keeps_gate_until_authority_snapshot_durable");
    brain.markMasterAuthorityRuntimeStateDurable();
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() &&
                     brain.testRecoveringPersistedNeuronInventory() == false &&
                     brain.routableResourceLeaseRuntimeState.empty(),
                 "persisted_inventory_recovery_accepts_authoritative_empty_upload_and_prunes_only_after_upload");

    cleanupNeuronSocket(machine.neuron, inventoryPeerFD);
    brain.routableResourceLeaseRuntimeState.clear();
    brain.machines.erase(&machine);
  }

  };

  auto runForcedNonConnectorFallbackFixture = [&] {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x90224), 5, IPAddress("10.0.0.25", false).v4, "10.0.0.25");
    peer->connected = false;
    peer->quarantined = false;
    peer->weConnectToIt = false;
    peer->forceConnectorOwnershipUntilMasterAck = true;
    peer->currentStreamAccepted = false;
    brain.brains.insert(peer);

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
    {
      suite.expect(false, "brain_connect_handler_forced_non_connector_fallback_creates_socketpair");
    }
    else
    {
      peer->fd = fds[0];
      Ring::installFDIntoFixedFileSlot(peer);

      brain.testConnectHandler(peer, 0);

      suite.expect(peer->connected, "brain_connect_handler_forced_non_connector_fallback_marks_connected");
      suite.expect(peer->pendingRecv, "brain_connect_handler_forced_non_connector_fallback_arms_recv");
      suite.expect(peer->pendingSend, "brain_connect_handler_forced_non_connector_fallback_arms_send");
      suite.expect(peer->wBuffer.outstandingBytes() > 0, "brain_connect_handler_forced_non_connector_fallback_queues_registration");
      suite.expect(peer->forceConnectorOwnershipUntilMasterAck, "brain_connect_handler_forced_non_connector_fallback_preserves_ownership_until_ack");

      Ring::uninstallFromFixedFileSlot(peer);
      ::close(fds[1]);
      peer->fd = -1;
    }

    brain.brains.erase(peer);
    delete peer;
  };

  auto runAdoptedRackTopologyRebindFixture = [&] {
    BrainBase *savedBrain = thisBrain;
    TestBrain brain = {};
    NoopBrainIaaS provider = {};
    brain.iaas = &provider;
    thisBrain = &brain;

    Rack *originalRack = new Rack();
    originalRack->uuid = 1;
    brain.racks.insert_or_assign(originalRack->uuid, originalRack);

    Vector<Machine *> machines = {};
    for (uint32_t index = 0; index < 3; ++index)
    {
      Machine *machine = new Machine();
      machine->uuid = uint128_t(0x7a000 + index);
      machine->rackUUID = originalRack->uuid;
      machine->rack = originalRack;
      machine->topologySource = uint8_t(ClusterMachineSource::adopted);
      machine->lifetime = MachineLifetime::owned;
      machine->state = MachineState::healthy;
      machine->neuron.machine = machine;
      originalRack->machines.insert(machine);
      brain.machines.insert(machine);
      brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
      machines.push_back(machine);
    }

    ApplicationDeployment *current = new ApplicationDeployment();
    current->plan = makeDeploymentPlan(0x7a01, 1);
    current->plan.config.type = ApplicationType::stateful;
    current->plan.isStateful = true;
    current->nShardGroups = 1;
    brain.deployments.insert_or_assign(current->plan.config.deploymentID(), current);

    MachineTicket placedTicket = {};
    placedTicket.deployment = current;
    Machine::Claim placedClaim = {};
    placedClaim.ticket = &placedTicket;
    placedClaim.nFit = 1;
    placedClaim.shardGroups.push_back(0);
    machines[2]->claims.push_back(std::move(placedClaim));
    current->countPerMachine[machines[1]] = 2;
    current->countPerMachine[machines[2]] = 1;
    current->countPerRack[originalRack] = 3;
    current->racksByShardGroup[0].insert(originalRack);

    ClusterTopology corrected = {};
    corrected.version = 9;
    for (uint32_t index = 0; index < machines.size(); ++index)
    {
      ClusterMachine record = {};
      record.source = ClusterMachineSource::adopted;
      record.backing = ClusterMachineBacking::owned;
      record.kind = MachineConfig::MachineKind::vm;
      record.lifetime = MachineLifetime::owned;
      record.uuid = machines[index]->uuid;
      record.rackUUID = index + 1;
      record.ssh.address.snprintf<"10.0.{}.{}"_ctv>(7, 10 + index);
      record.ssh.user = "root"_ctv;
      prodigyAppendUniqueClusterMachineAddress(record.addresses.privateAddresses, record.ssh.address, 24);
      corrected.machines.push_back(std::move(record));
    }

    suite.expect(brain.testRestoreMachinesFromClusterTopology(corrected),
                 "adopted_rack_topology_restore_accepts_in_place_labels");
    Rack *rackOne = machines[0]->rack;
    Rack *rackTwo = machines[1]->rack;
    Rack *rackThree = machines[2]->rack;
    suite.expect(rackOne != nullptr && rackTwo != nullptr && rackThree != nullptr &&
                     rackOne->uuid == 1 && rackTwo->uuid == 2 && rackThree->uuid == 3 &&
                     rackOne != rackTwo && rackTwo != rackThree &&
                     rackOne->machines.contains(machines[0]) && rackTwo->machines.contains(machines[1]) &&
                     rackThree->machines.contains(machines[2]),
                 "adopted_rack_topology_restore_rebinds_runtime_rack_identity");
    suite.expect(current->countPerRack.contains(originalRack) == false &&
                     current->countPerRack.getIf(rackTwo) == 2 && current->countPerRack.getIf(rackThree) == 1 &&
                     current->racksByShardGroup[0].contains(originalRack) == false &&
                     current->racksByShardGroup[0].contains(rackThree),
                 "adopted_rack_topology_restore_rekeys_current_placements");

    ApplicationDeployment singleShard = {};
    singleShard.nShardGroups = 1;
    uint32_t singleShardFit = 0;
    for (Machine *machine : machines)
    {
      if (singleShard.canPlaceReplicaForShardGroupOnRack(0, machine->rack))
      {
        singleShard.racksByShardGroup[0].insert(machine->rack);
        ++singleShardFit;
      }
    }
    suite.expect(singleShardFit == 3, "adopted_rack_topology_restore_single_shard_fits_three_racks");

    ApplicationDeployment threeShards = {};
    threeShards.nShardGroups = 3;
    uint32_t threeShardFit = 0;
    for (uint32_t shardGroup = 0; shardGroup < 3; ++shardGroup)
    {
      for (Machine *machine : machines)
      {
        if (threeShards.canPlaceReplicaForShardGroupOnRack(shardGroup, machine->rack))
        {
          threeShards.racksByShardGroup[shardGroup].insert(machine->rack);
          ++threeShardFit;
        }
      }
    }
    suite.expect(threeShardFit == 9, "adopted_rack_topology_restore_three_shards_fit_nine_replicas");

    suite.expect(brain.testRestoreMachinesFromClusterTopology(corrected) &&
                     machines[0]->rack == rackOne && machines[1]->rack == rackTwo && machines[2]->rack == rackThree &&
                     current->countPerRack.getIf(rackTwo) == 2 && current->countPerRack.getIf(rackThree) == 1,
                 "adopted_rack_topology_restore_is_idempotent");

    const uint32_t originalRackUUID = originalRack->uuid;
    current->countPerRack[originalRack] = 0;
    current->racksByShardGroup[0].insert(originalRack);
    corrected.machines[0].rackUUID = 4;
    suite.expect(brain.testRestoreMachinesFromClusterTopology(corrected) &&
                     brain.racks.contains(originalRackUUID) == false && machines[0]->rack != nullptr &&
                     machines[0]->rack->uuid == 4 && current->countPerRack.contains(originalRack) == false &&
                     current->racksByShardGroup[0].contains(originalRack) == false,
                 "adopted_rack_topology_restore_reaps_last_old_rack_and_zero_indexes");
    Rack *rackFour = machines[0]->rack;

    brain.deployments.clear();
    delete current;
    for (Machine *machine : machines)
    {
      brain.machines.erase(machine);
      brain.machinesByUUID.erase(machine->uuid);
      machine->rack->machines.erase(machine);
      delete machine;
    }
    for (Rack *rack : {rackTwo, rackThree, rackFour})
    {
      brain.racks.erase(rack->uuid);
      delete rack;
    }
    thisBrain = savedBrain;
  };

  if (const char *testOnly = ::getenv("PRODIGY_TEST_ONLY"); testOnly != nullptr)
  {
    if (std::strcmp(testOnly, "forced-non-connector-fallback") == 0)
    {
      runForcedNonConnectorFallbackFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "adopted-rack-topology-rebind") == 0)
    {
      runAdoptedRackTopologyRebindFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "machine-claim-resume-mutation") == 0)
    {
      runMachineClaimResumeMutationFixture(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "restored-inventory-replay-progress") == 0)
    {
      runRestoredInventoryReplayProgressFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "recovered-inventory-whiteholes") == 0)
    {
      runRecoveredInventoryWhiteholeFixtures();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "neuron-reconnect-inventory") == 0)
    {
      runNeuronReconnectInventoryFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "stranded-follower-reconnect") == 0)
    {
      runStrandedFollowerReconnectFixture(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "initial-connect-failure-retry") == 0)
    {
      runInitialConnectFailureRetryFixture(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "promoted-canonical-connector-recovery") == 0)
    {
      runPromotedCanonicalConnectorRecoveryFixture(suite, neuron);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "restored-deployment-chain") == 0)
    {
      runRestoredDeploymentChainFixtures();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "machine-decommission-suspended-drain") == 0)
    {
      runMachineDecommissionSuspendedDrainFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "machine-decommission-evacuation-receipt") == 0)
    {
      runMachineDecommissionEvacuationReceiptFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "should-we-connect-family-fallback") == 0)
    {
      TestBrain familyFallbackBrain = {};
      runShouldWeConnectFamilyFallbackFixture(familyFallbackBrain);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "pending-designated-master-recovery") == 0)
    {
      runPendingDesignatedMasterRecoveryFixtures(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "management-endpoint") == 0)
    {
      runManagementEndpointLifecycleFixtures(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "ghost-master-registration") == 0)
    {
      runGhostMasterRegistrationFixtures(suite);
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "direct-master-claim-reconciliation") == 0)
    {
      withUniqueMothershipSocket(
          "direct_master_claim_reconciliation_socket_dir_created",
          [&] { runDirectMasterClaimReconciliationFixtures(suite); });
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "follower-bootstrap-heartbeat-ticker") == 0)
    {
      runFollowerBootstrapHeartbeatTickerFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "fragmented-artifact-heartbeat-ring") == 0)
    {
      runFragmentedArtifactHeartbeatRingFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (std::strcmp(testOnly, "tls-fragmented-artifact-heartbeat-ring") == 0)
    {
      runTlsFragmentedArtifactHeartbeatRingFixture();
      return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
  }

  runStrandedFollowerReconnectFixture(suite);
  runAdoptedRackTopologyRebindFixture();
  runInitialConnectFailureRetryFixture(suite);
  runPromotedCanonicalConnectorRecoveryFixture(suite, neuron);
  runGhostMasterRegistrationFixtures(suite);
  runManagementEndpointLifecycleFixtures(suite);
  runMachineClaimResumeMutationFixture(suite);
  runRestoredInventoryReplayProgressFixture();
  withUniqueMothershipSocket("direct_master_claim_reconciliation_socket_dir_created", [&] {
    runDirectMasterClaimReconciliationFixtures(suite);
  });

  suite.expect(prodigyBrainPeerHeartbeatTimeoutMs <= 5000u, "timing_knobs_bound_production_master_stale_detection");
  suite.expect(prodigyBrainDevPeerHeartbeatTimeoutMs <= 5000u, "timing_knobs_bound_dev_master_stale_detection");
  suite.expect(prodigyBrainPeerHeartbeatTimeoutMs >= prodigyBrainPeerHeartbeatIntervalMs * 3u, "timing_knobs_production_allows_multiple_missed_heartbeats");
  suite.expect(prodigyBrainDevPeerHeartbeatTimeoutMs >= prodigyBrainDevPeerHeartbeatIntervalMs * 3u, "timing_knobs_dev_allows_multiple_missed_heartbeats");

  {
    ScopedSigchldAction restore = {};

    struct sigaction custom = {};
    sigemptyset(&custom.sa_mask);
    custom.sa_sigaction = testSigchldHandler;
    custom.sa_flags = SA_SIGINFO;
    sigaction(SIGCHLD, &custom, nullptr);

    suite.expect(prodigyEnsureSigchldDefaultWaitable(), "sigchld_policy_repairs_custom_handler");
    suite.expect(testSigchldIsDefaultWaitable(), "sigchld_policy_custom_handler_becomes_default_waitable");
  }

  {
    ScopedSigchldAction restore = {};

    struct sigaction noChildWait = {};
    sigemptyset(&noChildWait.sa_mask);
    noChildWait.sa_handler = SIG_DFL;
    noChildWait.sa_flags = SA_NOCLDWAIT;
    sigaction(SIGCHLD, &noChildWait, nullptr);

    suite.expect(prodigyEnsureSigchldDefaultWaitable(), "sigchld_policy_repairs_no_child_wait");
    suite.expect(testSigchldIsDefaultWaitable(), "sigchld_policy_no_child_wait_becomes_default_waitable");
  }

  // The listener-liveness probe runs on the Brain's Ring when it rearms the
  // Mothership socket. A live listener whose backlog is full must be reported
  // live at once instead of holding the Ring in connect().
  {
    char directory[] = "/tmp/prodigy-listener-probe-XXXXXX";
    suite.expect(mkdtemp(directory) != nullptr, "listener_probe_fixture_directory_created");
    String socketPath = {};
    socketPath.assign(directory);
    socketPath.append("/mothership.sock"_ctv);
    const int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath.c_str());
    suite.expect(listener >= 0 && bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
                     listen(listener, 0) == 0,
                 "listener_probe_fixture_listening");
    Vector<int> fillers = {};
    for (int attempt = 0; attempt < 64; ++attempt)
    {
      const int filler = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      if (filler < 0) break;
      if (connect(filler, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
      {
        close(filler);
        break;
      }
      fillers.push_back(filler);
    }

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const pid_t prober = fork();
    if (prober == 0)
    {
      // A blocking probe would park here; the parent bounds the wait.
      _exit(brain.mothershipUnixSocketPathHasLiveListener(socketPath) ? 0 : 1);
    }
    int status = 0;
    pid_t waited = 0;
    for (int tick = 0; tick < 300 && waited == 0; ++tick)
    {
      waited = waitpid(prober, &status, WNOHANG);
      if (waited == 0) usleep(10'000);
    }
    if (waited == 0 && prober > 1)
    {
      (void)prodigyTestKill(prober, SIGKILL);
      (void)waitpid(prober, &status, 0);
    }
    suite.expect(waited == prober && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                 "listener_probe_reports_a_full_backlog_live_without_blocking");
    for (int filler : fillers) close(filler);
    close(listener);
    unlink(socketPath.c_str());
    rmdir(directory);
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.testInitializeBrainPeerIfNeeded(nullptr);
    suite.expect(true, "initialize_brain_peer_accepts_null_pointer");

    BrainView missingIdentity = {};
    brain.testInitializeBrainPeerIfNeeded(&missingIdentity);
    suite.expect(missingIdentity.connectTimeoutMs == 0, "initialize_brain_peer_missing_identity_leaves_timeout_unchanged");
    suite.expect(brain.testHasBrainWaiter(&missingIdentity) == false, "initialize_brain_peer_missing_identity_does_not_arm_waiter");

    suite.expect(Ring::getRingFD() <= 0, "initialize_brain_peer_ring_inactive_precondition");
    BrainView ringInactive = {};
    ringInactive.private4 = IPAddress("10.0.0.20", false).v4;
    brain.testInitializeBrainPeerIfNeeded(&ringInactive);
    suite.expect(ringInactive.connectTimeoutMs == 0, "initialize_brain_peer_ring_inactive_leaves_timeout_unchanged");
    suite.expect(brain.testHasBrainWaiter(&ringInactive) == false, "initialize_brain_peer_ring_inactive_does_not_arm_waiter");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView connectedPeer = {};
    connectedPeer.private4 = IPAddress("10.0.0.21", false).v4;
    connectedPeer.connected = true;
    brain.testInitializeBrainPeerIfNeeded(&connectedPeer);
    suite.expect(connectedPeer.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_brain_peer_connected_configures_timeout_before_skip");
    suite.expect(connectedPeer.nDefaultAttemptsBudget == BrainBase::controlPlaneConnectAttemptsBudget(BrainBase::controlPlaneDevModeEnabled()), "initialize_brain_peer_connected_configures_attempt_budget_before_skip");
    suite.expect(brain.testHasBrainWaiter(&connectedPeer) == false, "initialize_brain_peer_connected_does_not_arm_waiter");

    BrainView waiterPeer = {};
    waiterPeer.private4 = IPAddress("10.0.0.22", false).v4;
    brain.testInsertBrainWaiter(&waiterPeer);
    brain.testInitializeBrainPeerIfNeeded(&waiterPeer);
    suite.expect(brain.testHasBrainWaiter(&waiterPeer), "initialize_brain_peer_waiter_active_preserves_waiter");
    suite.expect(waiterPeer.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_brain_peer_waiter_active_configures_timeout_before_skip");
    brain.testEraseBrainWaiter(&waiterPeer);

    BrainView fixedFilePeer = {};
    fixedFilePeer.private4 = IPAddress("10.0.0.23", false).v4;
    fixedFilePeer.isFixedFile = true;
    fixedFilePeer.fslot = 7;
    fixedFilePeer.pendingRecv = true;
    brain.testInitializeBrainPeerIfNeeded(&fixedFilePeer);
    suite.expect(fixedFilePeer.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_brain_peer_fixedfile_present_configures_timeout_before_skip");
    suite.expect(fixedFilePeer.fslot == 7, "initialize_brain_peer_fixedfile_present_preserves_slot");

    BrainView fdPeer = {};
    fdPeer.private4 = IPAddress("10.0.0.24", false).v4;
    fdPeer.fd = 11;
    fdPeer.connected = true;
    brain.testInitializeBrainPeerIfNeeded(&fdPeer);
    suite.expect(fdPeer.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_brain_peer_fd_present_configures_timeout_before_skip");
    suite.expect(fdPeer.fd == 11, "initialize_brain_peer_fd_present_preserves_fd");

    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 24});

    BrainView connectPeer = {};
    connectPeer.private4 = IPAddress("10.0.0.20", false).v4;
    connectPeer.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.20"_ctv, 24});
    brain.testInitializeBrainPeerIfNeeded(&connectPeer);
    suite.expect(connectPeer.weConnectToIt, "initialize_brain_peer_connect_path_marks_connector_ownership");
    suite.expect(connectPeer.daddrLen > 0, "initialize_brain_peer_connect_path_configures_destination");
    suite.expect(connectPeer.fd == -1, "initialize_brain_peer_connect_path_closes_failed_process_fd");
    suite.expect(brain.testHasBrainReconnectWaiter(&connectPeer), "initialize_brain_peer_connect_path_arms_reconnect_on_install_failure");
    suite.expect(brain.testHasBrainWaiter(&connectPeer) == false, "initialize_brain_peer_connect_path_does_not_arm_missing_waiter_on_install_failure");
    brain.testEraseBrainReconnectWaiter(&connectPeer);

    BrainView waitPeer = {};
    waitPeer.private4 = IPAddress("10.0.0.5", false).v4;
    brain.testInitializeBrainPeerIfNeeded(&waitPeer);
    suite.expect(waitPeer.weConnectToIt == false, "initialize_brain_peer_wait_path_marks_non_connector");
    suite.expect(brain.testHasBrainWaiter(&waitPeer), "initialize_brain_peer_wait_path_arms_waiter");
    brain.testEraseBrainWaiter(&waitPeer);

    BrainView allInitConnected = {};
    allInitConnected.private4 = IPAddress("10.0.0.31", false).v4;
    allInitConnected.connected = true;
    BrainView allInitFixed = {};
    allInitFixed.private4 = IPAddress("10.0.0.32", false).v4;
    allInitFixed.isFixedFile = true;
    allInitFixed.fslot = 9;
    brain.brains.insert(&allInitConnected);
    brain.brains.insert(&allInitFixed);
    brain.testInitializeAllBrainPeersIfNeeded();
    suite.expect(allInitConnected.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_all_brain_peers_configures_connected_peer");
    suite.expect(allInitFixed.connectTimeoutMs == BrainBase::controlPlaneConnectTimeoutMs(BrainBase::controlPlaneDevModeEnabled()), "initialize_all_brain_peers_configures_fixedfile_peer");
    brain.brains.erase(&allInitConnected);
    brain.brains.erase(&allInitFixed);

    int noDaddrSockets[2] = {-1, -1};
    suite.expect(::socketpair(AF_UNIX, SOCK_STREAM, 0, noDaddrSockets) == 0, "install_brain_peer_socket_no_daddr_socketpair");
    if (noDaddrSockets[0] >= 0 && noDaddrSockets[1] >= 0)
    {
      BrainView noDaddrPeer = {};
      noDaddrPeer.fd = noDaddrSockets[0];
      suite.expect(brain.testInstallBrainPeerSocket(&noDaddrPeer) == false, "install_brain_peer_socket_rejects_missing_destination");
      ::close(noDaddrSockets[0]);
      ::close(noDaddrSockets[1]);
    }

    int bindFailSockets[2] = {-1, -1};
    suite.expect(::socketpair(AF_UNIX, SOCK_STREAM, 0, bindFailSockets) == 0, "install_brain_peer_socket_bind_fail_socketpair");
    if (bindFailSockets[0] >= 0 && bindFailSockets[1] >= 0)
    {
      BrainView bindFailPeer = {};
      bindFailPeer.fd = bindFailSockets[0];
      bindFailPeer.setSaddr(IPAddress("203.0.113.10", false));
      bindFailPeer.setDaddr(IPAddress("10.0.0.20", false), uint16_t(ReservedPorts::brain));
      suite.expect(brain.testInstallBrainPeerSocket(&bindFailPeer) == false, "install_brain_peer_socket_rejects_source_bind_failure");
      suite.expect(bindFailPeer.fd == -1, "install_brain_peer_socket_closes_fd_on_source_bind_failure");
      ::close(bindFailSockets[1]);
    }

    Vector<ClusterMachinePeerAddress> invalidLocalCandidates = {};
    invalidLocalCandidates.push_back(ClusterMachinePeerAddress {"not-an-ip"_ctv, 0});

    brain.localBrainPeerAddresses = invalidLocalCandidates;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    BrainView fallbackAddressOrder = {};
    fallbackAddressOrder.peerAddress = IPAddress("10.0.0.20", false);
    suite.expect(brain.testShouldWeConnectToBrain(&fallbackAddressOrder), "should_we_connect_to_brain_falls_back_to_local_and_peer_address_order");

    brain.localBrainPeerAddresses = invalidLocalCandidates;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    BrainView fallbackPrivate4Order = {};
    fallbackPrivate4Order.private4 = IPAddress("10.0.0.20", false).v4;
    suite.expect(brain.testShouldWeConnectToBrain(&fallbackPrivate4Order), "should_we_connect_to_brain_falls_back_to_peer_private4_when_peer_address_missing");

    brain.localBrainPeerAddresses = invalidLocalCandidates;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    BrainView fallbackUuidOrder = {};
    fallbackUuidOrder.peerAddress = IPAddress("10.0.0.10", false);
    fallbackUuidOrder.uuid = uint128_t(0x200);
    suite.expect(brain.testShouldWeConnectToBrain(&fallbackUuidOrder), "should_we_connect_to_brain_falls_back_to_uuid_when_addresses_tie");

    brain.localBrainPeerAddresses = invalidLocalCandidates;
    brain.localBrainPeerAddress = {};
    BrainView fallbackFalse = {};
    fallbackFalse.uuid = neuron.uuid;
    suite.expect(brain.testShouldWeConnectToBrain(&fallbackFalse) == false, "should_we_connect_to_brain_returns_false_when_no_address_or_uuid_tiebreaker_applies");

    runShouldWeConnectFamilyFallbackFixture(brain);

    Vector<ClusterMachinePeerAddress> tiedPreferredCandidates = {};
    tiedPreferredCandidates.push_back(ClusterMachinePeerAddress {"10.0.0.20"_ctv, 24});
    tiedPreferredCandidates.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 24});
    brain.localBrainPeerAddresses = tiedPreferredCandidates;
    brain.localBrainPeerAddress = {};
    BrainView sameFamilyLowerFallback = {};
    sameFamilyLowerFallback.peerAddress = IPAddress("10.0.0.20", false);
    suite.expect(brain.testShouldWeConnectToBrain(&sameFamilyLowerFallback), "should_we_connect_to_brain_uses_later_same_family_candidate_when_preferred_source_ties");

    tiedPreferredCandidates[1].address = "10.0.0.30"_ctv;
    brain.localBrainPeerAddresses = tiedPreferredCandidates;
    BrainView sameFamilyHigherFallback = {};
    sameFamilyHigherFallback.peerAddress = IPAddress("10.0.0.20", false);
    suite.expect(brain.testShouldWeConnectToBrain(&sameFamilyHigherFallback) == false, "should_we_connect_to_brain_returns_false_for_later_same_family_candidate_greater_than_peer");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.weAreMaster = false;
    brain.noMasterYet = false;

    BrainView nonMasterPeer = {};
    nonMasterPeer.uuid = uint128_t(0x311);
    nonMasterPeer.isMasterBrain = false;
    BrainView masterPeer = {};
    masterPeer.uuid = uint128_t(0x322);
    masterPeer.isMasterBrain = true;
    brain.brains.insert(&nonMasterPeer);
    brain.brains.insert(&masterPeer);

    suite.expect(brain.testGetExistingMasterUUID() == masterPeer.uuid, "get_existing_master_uuid_uses_master_peer_when_not_self_master");

    masterPeer.isMasterBrain = false;
    masterPeer.existingMasterUUID = masterPeer.uuid;
    suite.expect(brain.testGetExistingMasterUUID() == masterPeer.uuid, "get_existing_master_uuid_uses_existing_master_claim_when_master_bit_missing");

    masterPeer.existingMasterUUID = 0;
    suite.expect(brain.testGetExistingMasterUUID() == 0, "get_existing_master_uuid_returns_zero_without_marked_master_peer");

    brain.noMasterYet = true;
    masterPeer.isMasterBrain = true;
    suite.expect(brain.testGetExistingMasterUUID() == 0, "get_existing_master_uuid_respects_no_master_yet_flag");

    brain.brains.erase(&nonMasterPeer);
    brain.brains.erase(&masterPeer);
  }

  auto installBrainPeerSocket = [&](TestBrain& brain, BrainView& peer, int& peerFD) -> bool {
    int sv[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
    {
      return false;
    }

    RingDispatcher::installMultiplexee(&peer, &brain);
    peer.fd = sv[0];
    Ring::installFDIntoFixedFileSlot(&peer);
    peerFD = sv[1];
    return true;
  };

  auto cleanupBrainPeerSocket = [&](BrainView& peer, int& peerFD) -> void {
    if (peer.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&peer);
    }
    else if (peer.fd >= 0)
    {
      ::close(peer.fd);
    }

    peer.fd = -1;
    peer.isFixedFile = false;

    if (peerFD >= 0)
    {
      ::close(peerFD);
      peerFD = -1;
    }
  };

  enum class MachineRetirementTransport : uint8_t {
    fixedFile,
    directFD,
    alreadyClosing,
    descriptorlessOlderGeneration
  };

  auto testMachineRetirement = [&](MachineRetirementTransport transport, const char *transportName, uint32_t rackUUID) -> void {
    auto expect = [&](bool condition, const char *property) -> void {
      char name[192] = {};
      std::snprintf(name, sizeof(name), "machine_decommission_%s_%s", transportName, property);
      suite.expect(condition, name);
    };

    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};
    NeuronView *retiredNeuron = nullptr;
    int peerFD = -1;
    Rack *rack = new Rack();
    rack->uuid = rackUUID;
    Machine *machine = new Machine();
    machine->uuid = uint128_t(rackUUID);
    machine->private4 = rackUUID;
    machine->state = MachineState::decommissioning;
    machine->rackUUID = rackUUID;
    machine->rack = rack;
    machine->neuron.machine = machine;
    machine->neuron.connected = true;
    machine->neuron.reconnectAfterClose = true;

    bool installed = false;
    if (transport == MachineRetirementTransport::directFD)
    {
      int sv[2] = {-1, -1};
      installed = (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
      if (installed)
      {
        machine->neuron.fd = sv[0];
        peerFD = sv[1];
        RingDispatcher::installMultiplexee(&machine->neuron, &brain);
      }
    }
    else
    {
      installed = installNeuronSocket(brain, *machine, peerFD);
    }
    expect(installed, "installs_fixture");
    if (installed == false)
    {
      delete machine;
      delete rack;
      return;
    }

    rack->machines.insert(machine);
    brain.racks.insert_or_assign(rackUUID, rack);
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    brain.neurons.insert(&machine->neuron);
    brain.operatingSystemUpdateOrder.push_back(machine);

    if (transport == MachineRetirementTransport::alreadyClosing)
    {
      Ring::queueClose(&machine->neuron);
    }
    else if (transport == MachineRetirementTransport::descriptorlessOlderGeneration)
    {
      Ring::queuePoll(&machine->neuron, POLLIN);
      brain.testAbandonNeuronSocketGeneration(&machine->neuron);
      expect(machine->neuron.isFixedFile == false && machine->neuron.fd < 0,
             "starts_descriptorless_with_older_operation");
    }

    const uint64_t generationBeforeDecommission = machine->neuron.ioGeneration;
    brain.decommissionMachine(machine);
    retiredNeuron = &machine->neuron;

    expect(brain.retiringMachinesByNeuron.contains(retiredNeuron), "retains_machine_until_close_callback");
    expect(brain.machines.contains(machine) == false, "removes_live_machine_index");
    expect(brain.machinesByUUID.contains(machine->uuid) == false, "removes_uuid_index");
    expect(brain.neurons.contains(retiredNeuron) == false, "removes_live_neuron_index");
    expect(brain.operatingSystemUpdateOrder.empty(), "removes_os_update_index");
    expect(rack->machines.empty(), "removes_live_rack_membership");
    expect(brain.racks.contains(rackUUID), "retains_empty_rack_with_machine");
    expect(retiredNeuron->machine == nullptr && retiredNeuron->connected == false,
           "severs_machine_backlink_and_connection");
    expect(retiredNeuron->reconnectAfterClose == false && retiredNeuron->connectAttemptPending() == false,
           "disarms_reconnect");
    expect(Ring::socketIsClosing(retiredNeuron), "queues_identity_close_retirement");
    expect((transport == MachineRetirementTransport::alreadyClosing)
               ? retiredNeuron->ioGeneration == generationBeforeDecommission
               : retiredNeuron->ioGeneration != generationBeforeDecommission,
           "queues_close_exactly_when_needed");

    const uint64_t retirementGeneration = retiredNeuron->ioGeneration;
    brain.decommissionMachine(machine);
    expect(brain.retiringMachinesByNeuron.size() == 1 && retiredNeuron->ioGeneration == retirementGeneration,
           "logical_removal_is_idempotent");

    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    brain.exitRingAfterMachineRetirement = false;
    expect(deadline.fired == false, "retires_before_deadline");
    expect(brain.machineRetirementCloseCallbacks == 1, "dispatches_one_close_callback");
    expect(brain.retiringMachinesByNeuron.empty(), "close_callback_deletes_machine_once");
    expect(brain.racks.empty(), "close_callback_deletes_empty_rack");
    if (brain.retiringMachinesByNeuron.empty() == false)
    {
      Ring::shutdownForExec();
      scopedRing.created = false;
      brain.testCloseHandler(retiredNeuron);
    }

    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
  };

  testMachineRetirement(MachineRetirementTransport::fixedFile, "fixed_file", 91);
  testMachineRetirement(MachineRetirementTransport::directFD, "direct_fd", 92);
  testMachineRetirement(MachineRetirementTransport::alreadyClosing, "already_closing", 93);
  testMachineRetirement(MachineRetirementTransport::descriptorlessOlderGeneration,
                        "descriptorless_older_generation", 94);

  {
    TestBrain brain = {};
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5101), nullptr, "10.0.0.51", 100);
    suite.expect(installRetirementCarrier(brain, 1, identity),
                 "machine_retirement_identity_reuse_installs_carrier");

    Machine reincarnation = {};
    reincarnation.privateAddress = "10.0.0.51"_ctv;
    reincarnation.sshAddress = "10.0.0.51"_ctv;
    reincarnation.creationTimeMs = 200;
    suite.expect(brain.retiredMachineIdentityID(reincarnation) == 0,
                 "machine_retirement_identity_reuse_rejects_address_only_reincarnation");
  }

  {
    TestBrain source = {};
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5201), nullptr, "10.0.0.52", 100);
    suite.expect(installRetirementCarrier(source, 1, identity),
                 "machine_retirement_follower_restore_installs_carrier");
    source.masterAuthorityRuntimeState.generation = 5;

    TrackingBrainIaaS provider = {};
    TestBrain follower = {};
    follower.iaas = &provider;
    follower.machineRetirementFenceFailuresRemaining = 4;
    Machine *alias = new Machine();
    alias->uuid = identity.uuid;
    alias->creationTimeMs = identity.creationTimeMs;
    alias->privateAddress = "10.0.0.52"_ctv;
    alias->sshAddress = "10.0.0.52"_ctv;
    alias->neuron.machine = alias;
    follower.machines.insert(alias);
    follower.machinesByUUID.insert_or_assign(alias->uuid, alias);
    follower.neurons.insert(&alias->neuron);

    const bool applied = follower.applyReplicatedMasterAuthorityRuntimeState(
        source.masterAuthorityRuntimeState, false);
    suite.expect(applied && follower.weAreMaster == false,
                 "machine_retirement_follower_restore_applies_before_election");
    suite.expect(follower.machines.empty() && follower.machinesByUUID.empty() &&
                     follower.neurons.empty(),
                 "machine_retirement_follower_restore_quarantines_live_indexes");
    suite.expect(follower.retiringMachinesByNeuron.contains(&alias->neuron) &&
                     provider.providerFenceActive,
                 "machine_retirement_follower_restore_retains_alias_and_provider_fence");

    follower.retiringMachinesByNeuron.clear();
    follower.retiredMachineIdentities.clear();
    RingDispatcher::eraseMultiplexee(&alias->neuron);
    delete alias;
  }

  {
    TestBrain source = {};
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5231), nullptr, "10.0.2.31", 100);
    suite.expect(installRetirementCarrier(source, 1, identity, 1, true),
                 "machine_retirement_follower_clear_installs_completed_carrier");
    source.masterAuthorityRuntimeState.generation = 5;

    TrackingBrainIaaS provider = {};
    TestBrain follower = {};
    follower.iaas = &provider;
    follower.machineRetirementFenceFailuresRemaining = 10;
    Machine *alias = new Machine();
    alias->uuid = identity.uuid;
    alias->creationTimeMs = identity.creationTimeMs;
    alias->privateAddress = "10.0.2.31"_ctv;
    alias->sshAddress = "10.0.2.31"_ctv;
    alias->neuron.machine = alias;
    follower.machines.insert(alias);
    follower.machinesByUUID.insert_or_assign(alias->uuid, alias);
    follower.neurons.insert(&alias->neuron);
    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(
                     source.masterAuthorityRuntimeState, true),
                 "machine_retirement_follower_clear_restores_completed_carrier");

    ProdigyMasterAuthorityRuntimeState cleared = source.masterAuthorityRuntimeState;
    cleared.taskExecutions.erase(TestBrain::machineRetirementJournalExecutionID);
    cleared.generation += 1;
    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(cleared, true),
                 "machine_retirement_follower_clear_applies_authoritative_empty_state");
    suite.expect(follower.retiredMachineIdentities.size() == 1 &&
                     follower.retiredMachineIdentities.begin()->second.authoritySettled &&
                     follower.retiringMachinesByNeuron.contains(&alias->neuron),
                 "machine_retirement_follower_clear_preserves_local_tombstone_until_ring_cleanup");

    const ClusterMachine unrelatedIdentity = makeRetirementIdentity(
        uint128_t(0x5232), nullptr, "10.0.2.32", 200);
    TestBrain collidingSource = {};
    suite.expect(installRetirementCarrier(collidingSource, 1, unrelatedIdentity, 2, true),
                 "machine_retirement_follower_clear_installs_reused_id_carrier");
    collidingSource.masterAuthorityRuntimeState.generation = cleared.generation + 1;
    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(
                     collidingSource.masterAuthorityRuntimeState, true),
                 "machine_retirement_follower_clear_applies_reused_id_carrier");
    const uint64_t remappedIdentityID =
        follower.retiringMachinesByNeuron[&alias->neuron].identityID;
    suite.expect(remappedIdentityID != 1 &&
                     follower.retiredMachineIdentities.contains(1) &&
                     follower.retiredMachineIdentities.contains(remappedIdentityID) &&
                     follower.retiredMachineIdentities[remappedIdentityID].authoritySettled,
                 "machine_retirement_follower_clear_remaps_unrelated_reused_id");

    TestBrain rejoinedSource = {};
    suite.expect(installRetirementCarrier(rejoinedSource, 1, unrelatedIdentity, 2, true) &&
                     installRetirementCarrier(rejoinedSource, 2, identity, 2, true),
                 "machine_retirement_follower_clear_installs_same_identity_new_id_carrier");
    rejoinedSource.masterAuthorityRuntimeState.generation =
        collidingSource.masterAuthorityRuntimeState.generation + 1;
    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(
                     rejoinedSource.masterAuthorityRuntimeState, true),
                 "machine_retirement_follower_clear_applies_same_identity_new_id_carrier");
    suite.expect(follower.retiringMachinesByNeuron[&alias->neuron].identityID == 2 &&
                     follower.retiredMachineIdentities.size() == 2 &&
                     follower.retiredMachineIdentities.contains(1) &&
                     follower.retiredMachineIdentities.contains(2) &&
                     follower.retiredMachineIdentities[2].authoritySettled == false,
                 "machine_retirement_follower_clear_coalesces_same_identity_onto_authoritative_id");

    ProdigyMasterAuthorityRuntimeState rejoinedCleared =
        rejoinedSource.masterAuthorityRuntimeState;
    rejoinedCleared.taskExecutions.erase(TestBrain::machineRetirementJournalExecutionID);
    rejoinedCleared.generation += 1;
    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(rejoinedCleared, true) &&
                     follower.retiredMachineIdentities.size() == 1 &&
                     follower.retiredMachineIdentities.contains(2) &&
                     follower.retiredMachineIdentities[2].authoritySettled,
                 "machine_retirement_follower_clear_releases_rejoined_authority_to_local_cleanup");

    follower.retiringMachinesByNeuron[&alias->neuron].closeQueued = true;
    follower.retiringMachinesByNeuron[&alias->neuron].ringCloseObserved = true;
    follower.testReapRetiringMachines();
    suite.expect(follower.retiringMachinesByNeuron.empty() &&
                     follower.retiredMachineIdentities.empty() &&
                     provider.providerFenceActive == false,
                 "machine_retirement_follower_clear_reaps_local_alias_then_releases_tombstone");
  }

  {
    ClusterMachine retiredSelf = makeRetirementIdentity(
        thisNeuron->uuid, nullptr, "10.0.0.10", 100);
    retiredSelf.isBrain = true;
    ClusterMachine survivor = makeRetirementIdentity(
        uint128_t(0x5242), nullptr, "10.0.2.42", 200);
    survivor.isBrain = true;

    TestBrain source = {};
    suite.expect(installRetirementCarrier(source, 1, retiredSelf, 7, true),
                 "machine_retirement_retired_self_restart_installs_carrier");
    source.masterAuthorityRuntimeState.generation = 8;

    TrackingBrainIaaS provider = {};
    TestBrain retiredRestart = {};
    retiredRestart.iaas = &provider;
    retiredRestart.overrideRetirementTopology = true;
    retiredRestart.retirementTopology.version = 7;
    retiredRestart.retirementTopology.machines = {survivor};
    suite.expect(retiredRestart.applyReplicatedMasterAuthorityRuntimeState(
                     source.masterAuthorityRuntimeState, true),
                 "machine_retirement_retired_self_restart_restores_carrier");

    retiredRestart.weAreMaster = true;
    retiredRestart.noMasterYet = false;
    suite.expect(retiredRestart.applyReplicatedMachineRetirementTopology(
                     retiredRestart.masterAuthorityRuntimeState) &&
                     retiredRestart.weAreMaster == false && retiredRestart.noMasterYet,
                 "machine_retirement_retired_self_restart_forfeits_removed_master");
    suite.expect(retiredRestart.testSelfElectAsMaster("retired-self") == false &&
                     retiredRestart.weAreMaster == false,
                 "machine_retirement_retired_self_restart_rejects_self_election_with_carrier");
    retiredRestart.testDeriveMasterBrain();
    suite.expect(retiredRestart.weAreMaster == false,
                 "machine_retirement_retired_self_restart_rejects_failover_with_carrier");

    TestBrain clearedRestart = {};
    clearedRestart.iaas = &provider;
    clearedRestart.nBrains = 1;
    clearedRestart.overrideRetirementTopology = true;
    clearedRestart.retirementTopology = retiredRestart.retirementTopology;
    suite.expect(clearedRestart.testSelfElectAsMaster("retired-self-cleared") == false &&
                     clearedRestart.weAreMaster == false,
                 "machine_retirement_retired_self_restart_rejects_self_election_after_carrier_clear");
    clearedRestart.testDeriveMasterBrain();
    suite.expect(clearedRestart.weAreMaster == false,
                 "machine_retirement_retired_self_restart_rejects_failover_after_carrier_clear");

    ClusterMachine previousIncarnation = makeRetirementIdentity(
        uint128_t(0x5243), nullptr, "10.0.0.10", 50);
    previousIncarnation.isBrain = true;
    TestBrain previousSource = {};
    suite.expect(installRetirementCarrier(previousSource, 1, previousIncarnation),
                 "machine_retirement_retired_self_restart_installs_reused_address_carrier");
    previousSource.masterAuthorityRuntimeState.generation = 9;

    ClusterMachine replacement = makeRetirementIdentity(
        thisNeuron->uuid, nullptr, "10.0.0.10", 300);
    replacement.isBrain = true;
    TestBrain replacementRestart = {};
    replacementRestart.iaas = &provider;
    replacementRestart.overrideRetirementTopology = true;
    replacementRestart.retirementTopology.version = 8;
    replacementRestart.retirementTopology.machines = {replacement};
    suite.expect(replacementRestart.applyReplicatedMasterAuthorityRuntimeState(
                     previousSource.masterAuthorityRuntimeState, true) &&
                     replacementRestart.testLocalBrainEligibleForMasterElection(),
                 "machine_retirement_retired_self_restart_allows_new_uuid_on_reused_address");
  }

  withUniqueMothershipSocket("machine_retirement_follower_promotion_socket", [&] {
    TestBrain source = {};
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5251), nullptr, "10.0.2.51", 100);
    suite.expect(installRetirementCarrier(source, 1, identity),
                 "machine_retirement_follower_promotion_installs_carrier");
    source.masterAuthorityRuntimeState.generation = 5;

    TrackingBrainIaaS provider = {};
    TestBrain follower = {};
    follower.iaas = &provider;
    follower.nBrains = 3;
    follower.boottimens = 525;
    follower.version = 5;
    follower.brainConfig.clusterUUID = uint128_t(0x5251);
    follower.overrideRetirementTopology = true;
    follower.retirementTopology.version = 1;
    follower.retirementTopology.machines.push_back(identity);
    follower.machineRetirementFenceFailuresRemaining = 20;
    follower.overrideArmMachineNeuronControl = true;
    follower.overrideSelfElectionManagedSchemaReconcile = true;

    Machine *alias = new Machine();
    alias->uuid = identity.uuid;
    alias->creationTimeMs = identity.creationTimeMs;
    alias->privateAddress = "10.0.2.51"_ctv;
    alias->sshAddress = "10.0.2.51"_ctv;
    alias->neuron.machine = alias;
    alias->neuron.reconnectAfterClose = true;
    follower.machines.insert(alias);
    follower.machinesByUUID.insert_or_assign(alias->uuid, alias);
    follower.neurons.insert(&alias->neuron);

    suite.expect(follower.applyReplicatedMasterAuthorityRuntimeState(
                     source.masterAuthorityRuntimeState, true),
                 "machine_retirement_follower_promotion_restores_durable_carrier");
    suite.expect(follower.retiringMachinesByNeuron.contains(&alias->neuron) &&
                     follower.retirementTopology.machines.size() == 1,
                 "machine_retirement_follower_promotion_quarantines_available_alias");
    suite.expect(follower.testSelfElectAsMaster("machine-retirement-test"),
                 "machine_retirement_follower_promotion_promotes_with_carrier");
    suite.expect(follower.retiringMachinesByNeuron.contains(&alias->neuron) &&
                     follower.retirementTopology.machines.size() == 1 &&
                     follower.retirementTopologyPersistCalls == 0 &&
                     provider.destroyCalls == 0,
                 "machine_retirement_follower_promotion_blocks_destructive_phase_before_ack");
    suite.expect(follower.machines.contains(alias) == false &&
                     follower.neurons.contains(&alias->neuron) == false &&
                     alias->neuron.reconnectAfterClose == false &&
                     alias->neuron.connectAttemptPending() == false &&
                     follower.armMachineNeuronControlCalls == 0,
                 "machine_retirement_follower_promotion_never_rearms_retired_alias_control");

    follower.retiringMachinesByNeuron.clear();
    follower.retiredMachineIdentities.clear();
    RingDispatcher::eraseMultiplexee(&alias->neuron);
    delete alias;
  });

  {
    TestBrain source = {};
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5301), nullptr, "10.0.0.53", 100);
    suite.expect(installRetirementCarrier(source, 1, identity, 4),
                 "machine_retirement_topology_ack_installs_carrier");
    source.masterAuthorityRuntimeState.generation = 9;

    TrackingBrainIaaS provider = {};
    TestBrain follower = {};
    follower.iaas = &provider;
    follower.boottimens = 530;
    follower.overrideRetirementTopology = true;
    follower.retirementTopology.version = 3;
    follower.retirementTopology.machines.push_back(identity);
    follower.failRetirementTopologyPersist = true;

    ScopedRing scopedRing = {};
    BrainView *master = makePeer(uint128_t(0x5302), 53);
    master->version = 5;
    master->isMasterBrain = true;
    master->connected = true;
    follower.brains.insert(master);
    int peerFD = -1;
    suite.expect(installBrainPeerSocket(follower, *master, peerFD),
                 "machine_retirement_topology_ack_installs_peer_transport");

    ProdigyMasterAuthorityStateTransition transition = {};
    transition.runtimeState = source.masterAuthorityRuntimeState;
    transition.brainConfig = follower.brainConfig;
    String serializedTransition = {};
    BitseryEngine::serialize(serializedTransition, transition);
    String messageBuffer = {};
    Message *message = buildBrainMessage(
        messageBuffer,
        BrainTopic::replicateMasterAuthorityState,
        serializedTransition);

    follower.testBrainHandler(master, message);
    suite.expect(master->wBuffer.outstandingBytes() == 0 &&
                     follower.retirementTopology.machines.size() == 1,
                 "machine_retirement_topology_ack_withholds_ack_when_persist_fails");

    follower.failRetirementTopologyPersist = false;
    follower.testBrainHandler(master, message);
    Vector<uint16_t> topics = {};
    countQueuedTopics(master->wBuffer, topics);
    String transitionDigest = {};
    suite.expect(follower.replicatedRuntimeStateCoversPendingElasticAddressOperations(
                     transition.runtimeState),
                 "machine_retirement_topology_ack_retains_exact_durable_runtime_state");
    suite.expect(prodigyComputeSHA256Hex(serializedTransition, transitionDigest) &&
                     transitionDigest.size() == 64 && follower.peerSocketActive(master),
                 "machine_retirement_topology_ack_retains_valid_peer_and_digest");
    suite.expect(std::find(topics.begin(), topics.end(),
                           uint16_t(BrainTopic::replicateMasterAuthorityState)) != topics.end(),
                 "machine_retirement_topology_ack_retries_equal_generation_and_acks");
    suite.expect(follower.retirementTopology.machines.empty() &&
                     follower.retirementTopology.version == 4,
                 "machine_retirement_topology_ack_persists_removal_before_ack");

    Ring::shutdownForExec();
    scopedRing.created = false;
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
    follower.brains.erase(master);
    delete master;
  }

  {
    TrackingBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.nBrains = 3;
    BrainView *oldPeer = makePeer(uint128_t(0x5401), 54);
    BrainView *currentPeer = makePeer(uint128_t(0x5402), 55);
    oldPeer->version = 4;
    currentPeer->version = 5;
    brain.brains.insert(oldPeer);
    brain.brains.insert(currentPeer);

    Machine machine = {};
    machine.uuid = uint128_t(0x5403);
    machine.creationTimeMs = 100;
    Vector<Machine *> aliases {&machine};
    uint64_t identityID = 0;
    suite.expect(brain.journalMachineRetirement(aliases, false, identityID) == false &&
                     brain.retiredMachineIdentities.empty(),
                 "machine_retirement_rolling_upgrade_v4_blocks_initial_admission");

    oldPeer->version = 5;
    brain.failRuntimeStatePersist = true;
    bool failedAdmissionReceipt = false;
    suite.expect(brain.journalMachineRetirement(
                     aliases, false, identityID,
                     [&](bool durable) { failedAdmissionReceipt = durable == false; }) &&
                     failedAdmissionReceipt && brain.retiredMachineIdentities.empty() &&
                     provider.providerFenceActive == false && provider.providerFenceTransitions.empty(),
                 "machine_retirement_provider_fence_rolls_back_failed_admission");

    brain.failRuntimeStatePersist = false;
    suite.expect(brain.journalMachineRetirement(aliases, false, identityID) &&
                     identityID != 0 && provider.providerFenceActive,
                 "machine_retirement_rolling_upgrade_all_v5_admits_carrier");
    oldPeer->version = 4;
    suite.expect(brain.peerEligibleForClusterQuorum(oldPeer) == false,
                 "machine_retirement_rolling_upgrade_excludes_v4_peer_with_carrier");

    brain.retiredMachineIdentities[identityID].topologyVersion = 1;
    bool retirementDurable = false;
    brain.commitMachineRetirementJournalAsync([&](bool durable) { retirementDurable = durable; });
    suite.expect(retirementDurable,
                 "machine_retirement_rolling_upgrade_existing_carrier_advances_with_peer_unavailable");
    makePeerDurablyActive(
        brain,
        currentPeer,
        brain.masterAuthorityRuntimeState.generation,
        54);
    suite.expect(brain.machineRetirementJournalHasDurableQuorum(),
                 "machine_retirement_rolling_upgrade_v5_two_of_three_reaches_durable_quorum");

    currentPeer->connected = false;
    currentPeer->isFixedFile = false;
    currentPeer->fslot = -1;
    brain.brains.clear();
    delete oldPeer;
    delete currentPeer;
  }

  {
    TrackingBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    Machine uuidOnly = {};
    Machine cloudOnly = {};
    Machine bridge = {};
    uuidOnly.uuid = uint128_t(0x5451);
    uuidOnly.creationTimeMs = 100;
    cloudOnly.cloudID = "cloud-machine-5451"_ctv;
    cloudOnly.creationTimeMs = 100;
    bridge.uuid = uuidOnly.uuid;
    bridge.cloudID = cloudOnly.cloudID;
    bridge.creationTimeMs = 100;
    uint64_t uuidID = 0;
    uint64_t cloudID = 0;
    uint64_t bridgeID = 0;
    suite.expect(brain.journalMachineRetirement({&uuidOnly}, false, uuidID) &&
                     brain.journalMachineRetirement({&cloudOnly}, false, cloudID) &&
                     uuidID != cloudID,
                 "machine_retirement_journal_bridge_starts_disjoint_partial_identities");
    suite.expect(brain.journalMachineRetirement({&bridge}, false, bridgeID) &&
                     brain.retiredMachineIdentities.size() == 1 &&
                     bridgeID == std::min(uuidID, cloudID) &&
                     brain.retiredMachineIdentities.begin()->second.machine.uuid == uuidOnly.uuid &&
                     brain.retiredMachineIdentities.begin()->second.machine.cloud.cloudID.equals(cloudOnly.cloudID),
                 "machine_retirement_journal_bridge_coalesces_transitive_partial_identities");
  }

  {
    TrackingBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    Machine machine = {};
    machine.uuid = uint128_t(0x5461);
    machine.cloudID = "cloud-machine-5461"_ctv;
    machine.creationTimeMs = 100;
    uint64_t identityID = 0;
    suite.expect(brain.journalMachineRetirement({&machine}, false, identityID),
                 "machine_retirement_destroy_escalation_installs_nonrequired_identity");
    brain.retiredMachineIdentities[identityID].topologyVersion = 1;
    brain.retiredMachineIdentities[identityID].destroySucceeded = true;
    uint64_t escalatedID = 0;
    suite.expect(brain.journalMachineRetirement({&machine}, true, escalatedID) &&
                     escalatedID == identityID &&
                     brain.retiredMachineIdentities[identityID].destroyRequired &&
                     brain.retiredMachineIdentities[identityID].destroySucceeded == false,
                 "machine_retirement_destroy_escalation_resets_prior_success");
  }

  {
    TrackingBrainIaaS sourceProvider = {};
    TestBrain source = {};
    source.iaas = &sourceProvider;
    source.weAreMaster = true;
    source.nBrains = 1;
    Machine machine = {};
    machine.uuid = uint128_t(0x5501);
    machine.cloudID = "cloud-machine-55"_ctv;
    machine.creationTimeMs = 100;
    Vector<Machine *> aliases {&machine};
    uint64_t identityID = 0;
    suite.expect(source.journalMachineRetirement(aliases, true, identityID),
                 "machine_retirement_crash_before_evacuation_persists_initial_journal");

    ProdigyPersistentMasterAuthorityPackage package = {};
    package.runtimeState = source.masterAuthorityRuntimeState;
    TrackingBrainIaaS restoredProvider = {};
    TestBrain restored = {};
    restored.iaas = &restoredProvider;
    restored.enableMachineRetirementAuthority();
    suite.expect(restored.applyPersistentMasterAuthorityPackage(package),
                 "machine_retirement_crash_before_evacuation_restores_journal");
    suite.expect(restored.retiredMachineIdentities.size() == 1 &&
                     restored.retiredMachineIdentities.begin()->second.evacuationComplete == false &&
                     restored.retiredMachineIdentities.begin()->second.evacuationObserved == false,
                 "machine_retirement_crash_before_evacuation_remains_pending_without_alias");
    suite.expect(restoredProvider.destroyCalls == 0 &&
                     TestBrain::machineRetirementJournalPresent(restored.masterAuthorityRuntimeState),
                 "machine_retirement_crash_before_evacuation_blocks_provider_destroy_and_clear");
  }

  {
    TrackingBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    const ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5601), "cloud-machine-56", "10.0.0.56", 100);
    suite.expect(installRetirementCarrier(brain, 1, identity, 1, true, true),
                 "machine_retirement_provider_completion_installs_carrier");
    brain.masterAuthorityRuntimeState.generation = 3;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 3;
    auto& retirement = brain.retiredMachineIdentities[1];
    retirement.destroyQueued = true;
    retirement.destroyAuthorityEpoch = brain.masterAuthorityEpoch;

    brain.completeRetiredMachineDestroy(
        identity.uuid, "wrong-cloud"_ctv, String {});
    suite.expect(retirement.destroyQueued && retirement.destroySucceeded == false,
                 "machine_retirement_provider_completion_rejects_nonexact_identity");
    brain.completeRetiredMachineDestroy(
        identity.uuid, String {}, String {});
    brain.completeRetiredMachineDestroy(
        uint128_t(0), identity.cloud.cloudID, String {});
    suite.expect(retirement.destroyQueued && retirement.destroySucceeded == false,
                 "machine_retirement_provider_completion_rejects_missing_identity_fields");
    brain.completeRetiredMachineDestroy(
        identity.uuid, identity.cloud.cloudID, String {});
    suite.expect(retirement.destroyQueued == false && retirement.destroySucceeded,
                 "machine_retirement_provider_completion_accepts_exact_identity_once");
  }

  {
    TrackingBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.nBrains = 3;
    ClusterMachine identity = makeRetirementIdentity(
        uint128_t(0x5701), nullptr, "10.0.0.57", 100);
    identity.isBrain = true;
    suite.expect(installRetirementCarrier(brain, 1, identity, 7, true),
                 "machine_retirement_final_clear_installs_topology_carrier");
    brain.masterAuthorityRuntimeState.generation = 20;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 20;
    suite.expect(brain.configureMachineRetirementProviderFence(
                     brain.masterAuthorityRuntimeState) && provider.providerFenceActive,
                 "machine_retirement_final_clear_activates_provider_fence");
    auto& retirement = brain.retiredMachineIdentities[1];
    retirement.topologyAbsent = true;
    retirement.topologyObservationEpoch = brain.masterAuthorityEpoch;

    ScopedRing scopedRing = {};
    BrainView *retiredPeer = makePeer(identity.uuid, 57);
    BrainView *survivor = makePeer(uint128_t(0x5702), 58);
    retiredPeer->version = 5;
    retiredPeer->creationTimeMs = identity.creationTimeMs;
    survivor->version = 5;
    brain.brains.insert(retiredPeer);
    brain.brains.insert(survivor);

    ClusterMachine local = makeRetirementIdentity(thisNeuron->uuid, nullptr, "10.0.0.10", 0);
    ClusterMachine survivingPeer = makeRetirementIdentity(survivor->uuid, nullptr, "10.0.0.58", 0);
    local.isBrain = true;
    survivingPeer.isBrain = true;
    brain.overrideRetirementTopology = true;
    brain.retirementTopology.version = 6;
    brain.retirementTopology.machines = {local, identity, survivingPeer};
    suite.expect(brain.applyReplicatedMachineRetirementTopology(
                     brain.masterAuthorityRuntimeState) &&
                     brain.nBrains == 2 && retiredPeer->quarantined &&
                     brain.retirementTopology.machines.size() == 2,
                 "machine_retirement_final_clear_derives_three_to_two_membership_from_topology");

    int survivorFD = -1;
    suite.expect(installBrainPeerSocket(brain, *survivor, survivorFD),
                 "machine_retirement_final_clear_installs_survivor_transport");

    brain.settleRetiredMachineIdentities();
    suite.expect(brain.retiredMachineIdentities.size() == 1 &&
                     TestBrain::machineRetirementJournalPresent(brain.masterAuthorityRuntimeState),
                 "machine_retirement_final_clear_disconnected_surviving_member_blocks_clear");

    makePeerDurablyActive(brain, survivor, 20, survivor->fslot);
    brain.settleRetiredMachineIdentities();
    suite.expect(brain.retiredMachineIdentities.empty() &&
                     TestBrain::machineRetirementJournalPresent(brain.masterAuthorityRuntimeState) == false &&
                     provider.providerFenceActive == false,
                 "machine_retirement_final_clear_excludes_retired_brain_after_survivor_ack");

    Ring::shutdownForExec();
    scopedRing.created = false;
    if (survivorFD >= 0)
    {
      ::close(survivorFD);
    }
    brain.brains.clear();
    delete retiredPeer;
    delete survivor;
  }

  {
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;

    constexpr uint32_t fragment = 0x5151u;
    Machine machine = {};
    machine.uuid = uint128_t(0x5151);
    machine.fragment = fragment;
    machine.state = MachineState::decommissioning;
    machine.neuron.machine = &machine;
    brain.machines.insert(&machine);
    brain.usedMachineFragments.insert(fragment);

    ContainerView pending = {};
    pending.uuid = uint128_t(0x515101);
    pending.runtimeReady = false;
    pending.wormholeRuntimeFailureSuppressedReady = true;
    pending.wormholeRuntimePendingMachines.insert(fragment);
    pending.wormholeRuntimeFailure.assign("pending retired machine"_ctv);
    ContainerView failed = {};
    failed.uuid = uint128_t(0x515102);
    failed.runtimeReady = false;
    failed.wormholeRuntimeFailureSuppressedReady = true;
    failed.wormholeRuntimeFailedMachines.insert(fragment);
    failed.wormholeRuntimeFailure.assign("failed retired machine"_ctv);
    brain.containers.insert_or_assign(pending.uuid, &pending);
    brain.containers.insert_or_assign(failed.uuid, &failed);

    brain.quarantineMachineAlias(&machine);
    suite.expect(machine.fragment == 0 && brain.usedMachineFragments.contains(fragment),
                 "machine_retirement_wormhole_cleanup_retains_fragment_reservation_after_cleanup");
    suite.expect(pending.wormholeRuntimePendingMachines.empty() &&
                     failed.wormholeRuntimeFailedMachines.empty() &&
                     pending.runtimeReady && failed.runtimeReady &&
                     pending.wormholeRuntimeFailure.empty() && failed.wormholeRuntimeFailure.empty(),
                 "machine_retirement_wormhole_cleanup_removes_retired_fragment_from_ack_gate");

    RingDispatcher::eraseMultiplexee(&machine.neuron);
    brain.containers.clear();
  }

  {
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};
    Rack *rack = new Rack();
    rack->uuid = 95;
    Machine *machine = new Machine();
    machine->uuid = uint128_t(95);
    machine->state = MachineState::decommissioning;
    machine->rack = rack;
    machine->rackUUID = rack->uuid;
    machine->neuron.machine = machine;
    rack->machines.insert(machine);
    brain.racks.insert_or_assign(rack->uuid, rack);
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    brain.neurons.insert(&machine->neuron);
    brain.machineRetirementFenceFailuresRemaining = 2;

    brain.decommissionMachine(machine);
    suite.expect(brain.machines.contains(machine) == false && brain.retiringMachinesByNeuron.contains(&machine->neuron),
                 "machine_decommission_fence_failure_quarantines_logically");
    // Every attempt so far hit an injected failure. How many attempts the
    // decommission makes depends on how many retirement receipts it sees
    // before it returns; the retries below are what this case proves.
    suite.expect(Ring::socketIsClosing(&machine->neuron) == false && brain.machineRetirementFenceCreateCalls >= 1 &&
                     brain.machineRetirementFenceCreateCalls <= 2,
                 "machine_decommission_fence_failure_defers_physical_close");

    ApplicationDeployment unrelatedDeployment = {};
    unrelatedDeployment.plan = makeDeploymentPlan(6089, 1);
    unrelatedDeployment.nSuspended = 1;
    brain.deployments.insert_or_assign(unrelatedDeployment.plan.config.deploymentID(), &unrelatedDeployment);

    for (uint32_t attempt = 0; attempt < 3 && Ring::socketIsClosing(&machine->neuron) == false; ++attempt)
    {
      brain.testReapRetiringMachines();
    }
    // Two injected failures, then the fence that closes it.
    suite.expect(Ring::socketIsClosing(&machine->neuron) && brain.machineRetirementFenceCreateCalls == 3,
                 "machine_decommission_fence_failure_retries_close");

    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(deadline.fired == false && brain.retiringMachinesByNeuron.empty() && brain.racks.empty(),
                 "machine_decommission_fence_retry_ignores_later_unrelated_suspension");
    brain.deployments.clear();
  }

  {
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};
    Rack *rack = new Rack();
    rack->uuid = 96;
    brain.racks.insert_or_assign(rack->uuid, rack);

    auto addMachine = [&](uint128_t uuid) -> Machine * {
      Machine *machine = new Machine();
      machine->uuid = uuid;
      machine->state = MachineState::decommissioning;
      machine->rack = rack;
      machine->rackUUID = rack->uuid;
      machine->neuron.machine = machine;
      rack->machines.insert(machine);
      brain.machines.insert(machine);
      brain.machinesByUUID.insert_or_assign(uuid, machine);
      brain.neurons.insert(&machine->neuron);
      return machine;
    };

    Machine *first = addMachine(uint128_t(961));
    Machine *second = addMachine(uint128_t(962));
    brain.decommissionMachine(first);
    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(deadline.fired == false && brain.retiringMachinesByNeuron.empty() && brain.racks.contains(rack->uuid) && rack->machines.contains(second),
                 "machine_decommission_shared_rack_survives_first_retirement");

    brain.decommissionMachine(second);
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(brain.retiringMachinesByNeuron.empty() && brain.racks.empty(),
                 "machine_decommission_shared_rack_reaped_after_last_machine");
  }

  {
    BrainBase *savedBrain = thisBrain;
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    thisBrain = &brain;
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};

    DeploymentPlan plan = makeDeploymentPlan(6090, 1);
    plan.config.type = ApplicationType::stateful;
    plan.config.minGPUs = 1;
    plan.config.gpuMemoryGB = 8;
    plan.isStateful = true;
    plan.canaryCount = 0;
    ApplicationDeployment *deployment = new ApplicationDeployment();
    deployment->plan = plan;
    deployment->nShardGroups = 1;
    brain.deployments.insert_or_assign(plan.config.deploymentID(), deployment);

    Rack *retiringRack = new Rack();
    retiringRack->uuid = 97;
    Machine *retiring = new Machine();
    retiring->uuid = uint128_t(9701);
    retiring->state = MachineState::decommissioning;
    retiring->lifetime = MachineLifetime::ondemand;
    retiring->rack = retiringRack;
    retiring->rackUUID = retiringRack->uuid;
    retiring->neuron.machine = retiring;
    retiring->ownedLogicalCores = 8;
    retiring->isolatedLogicalCoresCommitted = 1;
    retiring->memoryMB_available = 4096 - int32_t(plan.config.totalMemoryMB());
    retiring->storageMB_available = 4096 - int32_t(plan.config.totalStorageMB());
    MachineGpuHardwareProfile retiringGPU = {};
    retiringGPU.vendor = "nvidia"_ctv;
    retiringGPU.model = "A10"_ctv;
    retiringGPU.busAddress = "0000:17:00.0"_ctv;
    retiringGPU.memoryMB = 16 * 1024u;
    retiring->hardware.gpus.push_back(retiringGPU);
    retiring->resetAvailableGPUMemoryMBsFromHardware();
    retiring->availableGPUMemoryMBs.clear();
    retiring->availableGPUHardwareIndexes.clear();
    prodigyRecomputeMachineCPUAvailability(retiring, prodigyActiveSharedCPUOvercommitPermille());
    retiringRack->machines.insert(retiring);
    brain.racks.insert_or_assign(retiringRack->uuid, retiringRack);
    brain.machines.insert(retiring);
    brain.machinesByUUID.insert_or_assign(retiring->uuid, retiring);
    brain.neurons.insert(&retiring->neuron);

    Rack *replacementRack = new Rack();
    replacementRack->uuid = 98;
    Machine *replacement = new Machine();
    replacement->uuid = uint128_t(9801);
    replacement->state = MachineState::deploying;
    replacement->lifetime = MachineLifetime::ondemand;
    replacement->rack = replacementRack;
    replacement->rackUUID = replacementRack->uuid;
    replacement->ownedLogicalCores = 8;
    replacement->memoryMB_available = 4096;
    replacement->storageMB_available = 4096;
    MachineGpuHardwareProfile replacementGPU = {};
    replacementGPU.vendor = "nvidia"_ctv;
    replacementGPU.model = "A16"_ctv;
    replacementGPU.busAddress = "0000:65:00.0"_ctv;
    replacementGPU.memoryMB = 16 * 1024u;
    replacement->hardware.gpus.push_back(replacementGPU);
    replacement->resetAvailableGPUMemoryMBsFromHardware();
    prodigyRecomputeMachineCPUAvailability(replacement, prodigyActiveSharedCPUOvercommitPermille());
    replacementRack->machines.insert(replacement);
    brain.racks.insert_or_assign(replacementRack->uuid, replacementRack);
    brain.machines.insert(replacement);
    brain.machinesByUUID.insert_or_assign(replacement->uuid, replacement);

    CoroutineStack ticketCoroutine;
    MachineTicket *ticket = new MachineTicket();
    ticket->coro = &ticketCoroutine;
    ticket->deployment = deployment;
    ticket->lifetime = ApplicationLifetime::base;
    ticket->nMore = 1;
    Machine::Claim claim = {};
    claim.ticket = ticket;
    claim.nFit = 1;
    claim.shardGroups.push_back(7);
    claim.placementTopologyEpochs.push_back(0);
    claim.reservedIsolatedLogicalCoresTotal = 1;
    claim.reservedMemoryMBTotal = plan.config.totalMemoryMB();
    claim.reservedStorageMBTotal = plan.config.totalStorageMB();
    claim.reservedGPUMemoryMBs.push_back(retiringGPU.memoryMB);
    claim.reservedGPUDevices.push_back(prodigyAssignedGPUDeviceFromHardware(retiringGPU));
    retiring->claims.push_back(std::move(claim));
    deployment->countPerMachine[retiring] = 1;
    deployment->countPerRack[retiringRack] = 1;
    deployment->racksByShardGroup[7].insert(retiringRack);

    brain.decommissionMachine(retiring);
    suite.expect(retiring->claims.empty() && retiring->isolatedLogicalCoresCommitted == 0 && retiring->nLogicalCores_available == 8 && retiring->memoryMB_available == 4096 && retiring->storageMB_available == 4096 && retiring->availableGPUMemoryMBs.size() == 1 && retiring->availableGPUHardwareIndexes.size() == 1 && retiring->availableGPUHardwareIndexes[0] == 0,
                 "machine_decommission_claim_restores_exact_retiring_resources");
    suite.expect(deployment->countPerMachine.contains(retiring) == false && deployment->countPerRack.contains(retiringRack) == false && deployment->racksByShardGroup[7].contains(retiringRack) == false,
                 "machine_decommission_claim_removes_retiring_placement");
    suite.expect(replacement->claims.size() == 1 && replacement->claims[0].ticket == ticket && replacement->claims[0].nFit == 1 && replacement->claims[0].shardGroups.size() == 1 && replacement->claims[0].shardGroups[0] == 7 && replacement->claims[0].reservedGPUDevices.size() == 1 && replacement->claims[0].reservedGPUDevices[0].busAddress == replacementGPU.busAddress && replacement->availableGPUHardwareIndexes.empty() && ticket->shardGroups.empty(),
                 "machine_decommission_claim_reassigns_exact_ticket_and_shard");
    suite.expect(deployment->countPerMachine.getIf(replacement) == 1 && deployment->countPerRack.getIf(replacementRack) == 1 && deployment->racksByShardGroup[7].contains(replacementRack),
                 "machine_decommission_claim_rebuilds_replacement_placement");

    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(deadline.fired == false && brain.retiringMachinesByNeuron.empty() && brain.racks.contains(97) == false,
                 "machine_decommission_claim_reaps_only_retiring_machine");

    replacement->claims.clear();
    deployment->countPerMachine.clear();
    deployment->countPerRack.clear();
    deployment->racksByShardGroup.clear();
    brain.deployments.clear();
    brain.machines.erase(replacement);
    brain.machinesByUUID.erase(replacement->uuid);
    replacementRack->machines.erase(replacement);
    brain.racks.erase(replacementRack->uuid);
    delete ticket;
    delete replacement;
    delete replacementRack;
    delete deployment;
    thisBrain = savedBrain;
  }

  runMachineDecommissionFailedDrainSnapshotFixture();
  runMachineDecommissionEvacuationReceiptFixture();
  runMachineDecommissionSuspendedDrainFixture();

  {
    SuspendedGetMachinesBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.enableMachineRetirementAuthority();
    brain.overrideArmMachineNeuronControl = true;
    RingExitDeadline deadline(2000);
    ScopedRing scopedRing = {};

    Rack *rack = new Rack();
    rack->uuid = 101;
    Machine *machine = new Machine();
    machine->uuid = uint128_t(10101);
    machine->private4 = 101;
    machine->cloudID = "retiring-inventory-machine"_ctv;
    machine->state = MachineState::decommissioning;
    machine->rack = rack;
    machine->rackUUID = rack->uuid;
    machine->neuron.machine = machine;
    machine->neuron.connected = true;
    rack->machines.insert(machine);
    brain.racks.insert_or_assign(rack->uuid, rack);
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    brain.neurons.insert(&machine->neuron);
    int peerFD = -1;
    suite.expect(installNeuronSocket(brain, *machine, peerFD),
                 "machine_decommission_inventory_resume_installs_transport");

    Machine *providerSnapshot = new Machine();
    providerSnapshot->uuid = machine->uuid;
    providerSnapshot->private4 = machine->private4;
    providerSnapshot->cloudID = machine->cloudID;
    providerSnapshot->rackUUID = rack->uuid;
    providerSnapshot->neuron.machine = providerSnapshot;
    provider.machineToPublish = providerSnapshot;

    brain.getMachines(&brain.brainInventoryCoroutine);
    suite.expect(brain.brainInventoryCoroutine.hasSuspendedCoroutines(),
                 "machine_decommission_inventory_resume_suspends_with_machine_snapshot");
    brain.decommissionMachine(machine);
    deadline.arm();
    brain.exitRingAfterMachineRetirement = true;
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    suite.expect(deadline.fired == false && brain.retiringMachinesByNeuron.contains(&machine->neuron),
                 "machine_decommission_inventory_resume_blocks_reap_during_inventory");

    ClusterTopology staleTopology = {};
    ClusterMachine staleMachine = {};
    staleMachine.source = ClusterMachineSource::adopted;
    staleMachine.backing = ClusterMachineBacking::owned;
    staleMachine.kind = MachineConfig::MachineKind::vm;
    staleMachine.lifetime = MachineLifetime::owned;
    staleMachine.uuid = machine->uuid;
    staleMachine.rackUUID = rack->uuid;
    staleMachine.ssh.address = "10.0.0.101"_ctv;
    staleMachine.ssh.user = "root"_ctv;
    prodigyAppendUniqueClusterMachineAddress(staleMachine.addresses.privateAddresses, "10.0.0.101"_ctv, 24);
    staleTopology.machines.push_back(staleMachine);
    suite.expect(brain.testRestoreMachinesFromClusterTopology(staleTopology) == false && brain.armMachineNeuronControlCalls == 0 && brain.machines.empty() && brain.machinesByUUID.empty(),
                 "machine_decommission_inventory_resume_rejects_topology_before_registration");

    brain.brainInventoryCoroutine.co_consume();
    suite.expect(provider.resumedAfterSuspend && brain.brainInventoryCoroutine.hasSuspendedCoroutines() == false,
                 "machine_decommission_inventory_resume_completes_inventory_frame");
    suite.expect(brain.machines.empty() && brain.machinesByUUID.contains(uint128_t(10101)) == false,
                 "machine_decommission_inventory_resume_rejects_terminal_identity_snapshot");

    brain.testReapRetiringMachines();
    suite.expect(brain.retiringMachinesByNeuron.empty() && brain.racks.empty(),
                 "machine_decommission_inventory_resume_reaps_after_inventory_quiescence");
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 24});

    BrainView stalePeer = {};
    stalePeer.private4 = IPAddress("10.0.0.20", false).v4;
    stalePeer.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.20"_ctv, 24});

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, stalePeer, peerFD);
    suite.expect(installed, "initialize_brain_peer_stale_fixedfile_fixture_installs_socket");
    if (installed)
    {
      stalePeer.connected = false;
      stalePeer.pendingSend = false;
      stalePeer.pendingRecv = false;
      stalePeer.quarantined = true;

      brain.testInitializeBrainPeerIfNeeded(&stalePeer);

      suite.expect(stalePeer.weConnectToIt, "initialize_brain_peer_stale_fixedfile_retries_connector_path");
      suite.expect(stalePeer.daddrLen > 0, "initialize_brain_peer_stale_fixedfile_configures_destination");
      suite.expect(brain.testHasBrainReconnectWaiter(&stalePeer), "initialize_brain_peer_stale_fixedfile_arms_reconnect_on_install_failure");
      brain.testEraseBrainReconnectWaiter(&stalePeer);
    }

    cleanupBrainPeerSocket(stalePeer, peerFD);
  }

  auto createUnixListener = [&](const String& path, int& listenerFD) -> bool {
    String ownedPath = path;

    listenerFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenerFD < 0)
    {
      return false;
    }

    struct sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", ownedPath.c_str());
    socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));

    if (::bind(listenerFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) != 0)
    {
      ::close(listenerFD);
      listenerFD = -1;
      return false;
    }

    if (::listen(listenerFD, SOMAXCONN) != 0)
    {
      ::close(listenerFD);
      listenerFD = -1;
      return false;
    }

    return true;
  };

  auto createLoopbackBrainListener = [&](int& listenerFD) -> bool {
    listenerFD = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenerFD < 0)
    {
      return false;
    }

    int reuse = 1;
    (void)::setsockopt(listenerFD, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(uint16_t(ReservedPorts::brain));
    address.sin_addr.s_addr = IPAddress("127.0.0.1", false).v4;
    if (::bind(listenerFD, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 ||
        ::listen(listenerFD, SOMAXCONN) != 0)
    {
      ::close(listenerFD);
      listenerFD = -1;
      return false;
    }

    return true;
  };

  auto reportBrainPeerReconnectState = [](const char *fixture, BrainView& peer) {
    const int savedErrno = errno;
    std::fprintf(stderr,
                 "DIAG: %s fixed=%d fslot=%d fd=%d daddrLen=%u saddrLen=%u pendingConnect=%d closing=%d errno=%d(%s)\n",
                 fixture, int(peer.isFixedFile), peer.fslot, peer.fd,
                 unsigned(peer.daddrLen), unsigned(peer.saddrLen), int(peer.connectAttemptPending()),
                 int(Ring::socketIsClosing(&peer)), savedErrno, strerror(savedErrno));
    std::fflush(stderr);
  };

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Machine machine = {};
    machine.private4 = IPAddress("10.0.0.20", false).v4;
    machine.uuid = uint128_t(0x9020);
    machine.neuron.machine = &machine;
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_neuron_connect_handler_first_connect_installs_socket");
    if (installed)
    {
      machine.neuron.pendingConnect = true;
      Message::construct(machine.neuron.wBuffer, NeuronTopic::spinContainer, uint128_t(0), String("queued"_ctv));
      uint32_t queuedBytesBefore = machine.neuron.wBuffer.outstandingBytes();

      brain.testConnectHandler(&machine.neuron, 0);

      Vector<uint16_t> topics = {};
      suite.expect(countQueuedTopics(machine.neuron.wBuffer, topics), "brain_neuron_connect_handler_first_connect_parses_messages");
      suite.expect(machine.neuron.connected, "brain_neuron_connect_handler_first_connect_marks_connected");
      suite.expect(machine.neuron.hadSuccessfulConnection, "brain_neuron_connect_handler_first_connect_marks_successful_connection");
      suite.expect(machine.neuron.pendingConnect == false, "brain_neuron_connect_handler_first_connect_clears_pending_connect");
      suite.expect(machine.neuron.wBuffer.outstandingBytes() > queuedBytesBefore, "brain_neuron_connect_handler_first_connect_preserves_queued_bytes");
      suite.expect(topics.size() == 2, "brain_neuron_connect_handler_first_connect_keeps_original_and_registration_messages");
      suite.expect(topics[0] == uint16_t(NeuronTopic::spinContainer), "brain_neuron_connect_handler_first_connect_keeps_original_message_first");
      suite.expect(topics[1] == uint16_t(NeuronTopic::registration), "brain_neuron_connect_handler_first_connect_appends_registration");

      Ring::uninstallFromFixedFileSlot(&machine.neuron);
      ::close(peerFD);
      machine.neuron.fd = -1;
    }
  }

  // Each admission answer builds a full persistent snapshot (B10, up to
  // about 9.5 ms at the 4096-container cap). A retry pass over deferred peer
  // reconciliations stays at one such answer because every peer that does
  // not represent the current master is dropped before admission is asked.
  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    BrainView peers[5] = {};
    for (uint32_t index = 0; index < 5; ++index)
    {
      BrainView& peer = peers[index];
      peer.uuid = uint128_t(0xB1000 + index);
      peer.boottimens = 100 + index;
      peer.connected = true;
      peer.isFixedFile = true;
      peer.fslot = int(40 + index);
      peer.isMasterBrain = (index == 2);
      brain.brains.insert(&peer);
      Brain::DeferredPeerArtifactReconciliation deferred = {};
      deferred.peerUUID = peer.uuid;
      deferred.peerBootTime = peer.boottimens;
      deferred.peerGeneration = peer.ioGeneration;
      deferred.peerSlot = peer.fslot;
      deferred.requestPending = true;
      brain.deferredPeerArtifactReconciliations.insert_or_assign(peer.uuid, std::move(deferred));
    }
    brain.retryDeferredPeerArtifactReconciliations();
    suite.expect(brain.updateSelfPersistenceAdmissionCalls == 1 && brain.deferredPeerArtifactReconciliations.size() == 1 &&
                     brain.deferredPeerArtifactReconciliations.contains(peers[2].uuid),
                 "deferred_peer_reconciliation_pass_asks_admission_once_for_the_master_only");
    for (BrainView& peer : peers)
    {
      peer.fslot = -1;
      brain.brains.erase(&peer);
    }
    brain.deferredPeerArtifactReconciliations.clear();
  }

  // A bootstrap stop is limited to the Prodigy the machine's Neuron
  // registered from; a stop without a known instance is sent only while this
  // Brain is still master in the deciding epoch and has no live Neuron on it.
  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.ignited = true;
    brain.masterAuthorityEpoch = 7;

    Machine machine = {};
    machine.uuid = uint128_t(0x902177);
    machine.private4 = IPAddress("10.128.15.217", false).v4;
    machine.state = MachineState::deploying;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);
    ClusterMachine target = {};
    target.uuid = machine.uuid;

    int peerFD = -1;
    if (installNeuronSocket(brain, machine, peerFD))
    {
      String buffer = {};
      Message *message = buildNeuronMessage(buffer, NeuronTopic::registration, int64_t(1'700'000'000'005),
          "linux-6.10.1"_ctv, "arch"_ctv, "rolling"_ctv, false, "0123456789abcdef"_ctv,
          uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0), uint64_t(ProdigyBinaryVersion),
          "4f1c2a9e8d7b6c5a4f1c2a9e8d7b6c5a"_ctv);
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
                   "neuron_registration_with_process_instance_valid_for_brain");
      brain.testNeuronHandler(&machine.neuron, message);
      suite.expect(machine.prodigyInstance.equals("4f1c2a9e8d7b6c5a4f1c2a9e8d7b6c5a"_ctv),
                   "brain_records_the_registered_prodigy_instance");
      bool known = false;
      const String stop = Brain::remoteBootstrapStopCommand("unit:22"_ctv, brain.registeredProdigyInstance(target), known);
      suite.expect(known && std::strstr(String(stop).c_str(), "'4f1c2a9e8d7b6c5a4f1c2a9e8d7b6c5a'") != nullptr &&
                       std::strstr(String(stop).c_str(), "InvocationID") != nullptr,
                   "bootstrap_stop_is_conditional_on_the_registered_instance");
      suite.expect(brain.remoteBootstrapStopStillWanted(target, 7) == false,
                   "bootstrap_stop_gate_says_no_while_the_neuron_stream_is_live");
      Ring::uninstallFromFixedFileSlot(&machine.neuron);
      ::close(peerFD);
      machine.neuron.fd = -1;
    }
    else
    {
      suite.expect(false, "bootstrap_stop_gate_fixture_installs_neuron_socket");
    }
    machine.neuron.connected = false;
    suite.expect(brain.remoteBootstrapStopStillWanted(target, 7), "bootstrap_stop_gate_says_yes_without_a_live_neuron_in_the_same_epoch");
    suite.expect(brain.remoteBootstrapStopStillWanted(target, 6) == false, "bootstrap_stop_gate_says_no_after_the_master_epoch_changed");
    brain.weAreMaster = false;
    suite.expect(brain.remoteBootstrapStopStillWanted(target, 7) == false, "bootstrap_stop_gate_says_no_once_not_master");
    bool known = true;
    const String blind = Brain::remoteBootstrapStopCommand("unit-unknown:22"_ctv, String(), known);
    suite.expect(known == false && blind.equals("systemctl stop prodigy"_ctv), "bootstrap_stop_without_an_instance_is_left_to_the_gate");
    // Registration started the Brain's artifact I/O, whose raw wake poll
    // stays tracked until its cancel completes. Reap it before ScopedRing
    // shuts the ring down, as the exec path does.
    suite.expect(quiesceBrainArtifactIOForTest(brain), "bootstrap_stop_gate_quiesces_artifact_io");
    brain.neurons.erase(&machine.neuron);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.ignited = true;
    brain.brainConfig.datacenterFragment = 0x55;

    Machine machine = {};
    machine.uuid = uint128_t(0x902155);
    machine.private4 = IPAddress("10.128.15.216", false).v4;
    machine.fragment = 0x123456;
    machine.state = MachineState::deploying;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_neuron_registration_installs_active_neuron_socket");
    if (installed)
    {
      String buffer = {};
      Message *message = buildNeuronMessage(
          buffer,
          NeuronTopic::registration,
          int64_t(1'700'000'000'004),
          "linux-6.10.1"_ctv,
          "arch"_ctv,
          "rolling"_ctv,
          false);
      brain.testNeuronHandler(&machine.neuron, message);

      uint32_t stateUploadFrames = 0;
      uint32_t resetFrames = 0;
      uint32_t runtimeFrames = 0;
      forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
        if (NeuronTopic(queued->topic) == NeuronTopic::stateUpload)
        {
          stateUploadFrames += 1;
        }
        else if (NeuronTopic(queued->topic) == NeuronTopic::configureRuntimeEnvironment)
        {
          runtimeFrames += 1;
        }
        else if (NeuronTopic(queued->topic) == NeuronTopic::resetSwitchboardState && queued->isEcho())
        {
          resetFrames += 1;
        }
      });

      suite.expect(stateUploadFrames == 1, "brain_neuron_registration_replays_state_once_when_neuron_has_no_state");
      suite.expect(resetFrames == 1, "brain_neuron_registration_queues_single_switchboard_reset_when_neuron_has_no_state");
      suite.expect(runtimeFrames == 1, "brain_neuron_registration_queues_single_runtime_environment_sync_when_neuron_has_no_state");

      Ring::uninstallFromFixedFileSlot(&machine.neuron);
      ::close(peerFD);
      machine.neuron.fd = -1;
    }
    else
    {
      suite.expect(false, "brain_neuron_registration_skips_active_neuron_socket_expectations");
    }
    suite.expect(quiesceBrainArtifactIOForTest(brain), "brain_neuron_registration_quiesces_artifact_io");

    brain.neurons.erase(&machine.neuron);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.overrideArmMachineNeuronControl = true;

    ClusterTopology topology = {};
    topology.version = 1;

    ClusterMachine machine = {};
    machine.source = ClusterMachineSource::adopted;
    machine.backing = ClusterMachineBacking::owned;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.lifetime = MachineLifetime::owned;
    machine.uuid = uint128_t(0x90216);
    machine.creationTimeMs = Time::now<TimeResolution::ms>();
    machine.ssh.address = "10.0.0.216"_ctv;
    machine.ssh.user = "root"_ctv;
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, "10.0.0.216"_ctv, 24);
    topology.machines.push_back(machine);

    suite.expect(brain.testRestoreMachinesFromClusterTopology(topology),
                 "restore_cluster_topology_machine_neuron_registered_before_finish_config_restore_succeeds");
    suite.expect(brain.armMachineNeuronControlCalls == 1,
                 "restore_cluster_topology_machine_neuron_registered_before_finish_config_arms_control_once");
    suite.expect(brain.observedNeuronRegisteredBeforeArm,
                 "restore_cluster_topology_machine_neuron_registered_before_finish_config_inserts_neuron_first");
    suite.expect(brain.testFindMachineByUUID(uint128_t(0x90216)) != nullptr,
                 "restore_cluster_topology_machine_neuron_registered_before_finish_config_indexes_machine_by_uuid");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.overrideArmMachineNeuronControl = true;

    uint32_t private4 = IPAddress("10.0.0.217", false).v4;
    BrainView *peer = makePeer(uint128_t(0x90217), int64_t(1'234'567'890'000), private4, "10.0.0.217");
    peer->kernel = "linux-6.11.0-test"_ctv;
    peer->osID = "portablelinux"_ctv;
    peer->osVersionID = "1"_ctv;
    brain.brains.insert(peer);

    ClusterTopology topology = {};
    topology.version = 1;

    ClusterMachine machine = {};
    machine.source = ClusterMachineSource::adopted;
    machine.backing = ClusterMachineBacking::owned;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.isBrain = true;
    machine.lifetime = MachineLifetime::owned;
    machine.uuid = peer->uuid;
    machine.creationTimeMs = Time::now<TimeResolution::ms>();
    machine.ssh.address = "10.0.0.217"_ctv;
    machine.ssh.user = "root"_ctv;
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, "10.0.0.217"_ctv, 24);
    topology.machines.push_back(machine);

    suite.expect(brain.testRestoreMachinesFromClusterTopology(topology),
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_succeeds");
    suite.expect(peer->machine != nullptr,
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_links_machine");
    suite.expect(peer->machine != nullptr && peer->machine->brain == peer,
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_links_peer");
    suite.expect(peer->machine != nullptr && peer->machine->kernel == "linux-6.11.0-test"_ctv,
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_replays_kernel");
    suite.expect(peer->machine != nullptr && peer->machine->osID == "portablelinux"_ctv,
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_replays_os_id");
    suite.expect(peer->machine != nullptr && peer->machine->osVersionID == "1"_ctv,
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_replays_os_version_id");
    suite.expect(peer->machine != nullptr && peer->machine->lastUpdatedOSMs == int64_t(1'234'567),
                 "restore_cluster_topology_brain_peer_registration_before_machine_restore_replays_boot_time_ms");

    brain.brains.erase(peer);
    delete peer;
  }

  runForcedNonConnectorFallbackFixture();

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainPeerHeartbeatIntervalMs = 1000;
    brain.brainPeerHeartbeatTimeoutMs = 1;

    BrainView *peer = makePeer(uint128_t(0x0623), 233, IPAddress("10.0.0.18", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_local_lag_peer_installs_socket");
    if (installed)
    {
      int64_t staleMs = Time::msSinceBoot() - 20;
      brain.lastBrainPeerHeartbeatTickMs = staleMs;
      peer->noteTransportActivated();
      peer->lastHeartbeatAckMs = staleMs;
      peer->lastReceiveMs = staleMs;
      peer->lastHeartbeatSendMs = staleMs;
      peer->lastHeartbeatSentNonce = 2;
      peer->lastHeartbeatAckNonce = 1;
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      suite.expect(peer->confirmedMissingTransportEpoch == 0, "brain_peer_heartbeat_tick_local_lag_keeps_confirmed_missing_clear");
      suite.expect(peer->queuedCloseTransportEpoch == 0, "brain_peer_heartbeat_tick_local_lag_does_not_queue_close");
      suite.expect(Ring::socketIsClosing(peer) == false, "brain_peer_heartbeat_tick_local_lag_keeps_peer_open");
      suite.expect(peer->lastHeartbeatSendMs > staleMs, "brain_peer_heartbeat_tick_local_lag_refreshes_outstanding_deadline");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.overrideNeuronControlInstallFromBrain = true;
    brain.forcedNeuronControlInstallFromBrain = false;

    Machine machine = {};
    machine.uuid = uint128_t(0x90215);
    machine.private4 = IPAddress("10.0.0.215", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_finish_machine_config_preserves_active_neuron_control_installs_fixture");
    if (installed)
    {
      brain.finishMachineConfig(&machine);

      suite.expect(brain.neuronControlInstallFromBrainCalls == 0, "brain_finish_machine_config_preserves_active_neuron_control_skips_reinstall");
      suite.expect(machine.neuron.connected, "brain_finish_machine_config_preserves_active_neuron_control_keeps_connected");
      suite.expect(machine.neuron.isFixedFile, "brain_finish_machine_config_preserves_active_neuron_control_keeps_fixed_file");
      suite.expect(machine.neuron.fslot >= 0, "brain_finish_machine_config_preserves_active_neuron_control_keeps_fixed_slot");

      Ring::uninstallFromFixedFileSlot(&machine.neuron);
      ::close(peerFD);
      machine.neuron.fd = -1;
    }
  }

  runNeuronReconnectInventoryFixture();

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x9022), 1, IPAddress("10.0.0.22", false).v4, "10.0.0.22");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = true;
    brain.brains.insert(peer);

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
    {
      suite.expect(false, "brain_connect_handler_accepted_stream_stale_connect_creates_socketpair");
    }
    else
    {
      peer->fd = fds[0];
      Ring::installFDIntoFixedFileSlot(peer);

      brain.testConnectHandler(peer, 0);

      suite.expect(peer->currentStreamAccepted, "brain_connect_handler_accepted_stream_stale_connect_keeps_accepted_flag");
      suite.expect(peer->connected, "brain_connect_handler_accepted_stream_stale_connect_keeps_connected_state");
      suite.expect(peer->pendingSend == false, "brain_connect_handler_accepted_stream_stale_connect_does_not_arm_send");
      suite.expect(peer->pendingRecv == false, "brain_connect_handler_accepted_stream_stale_connect_does_not_arm_recv");
      suite.expect(peer->wBuffer.outstandingBytes() == 0, "brain_connect_handler_accepted_stream_stale_connect_does_not_queue_registration");

      Ring::uninstallFromFixedFileSlot(peer);
      ::close(fds[1]);
      peer->fd = -1;
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;

    BrainView *peer = makePeer(uint128_t(0x21f3), 193, IPAddress("10.0.0.21", false).v4, "10.0.0.21");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->registrationFresh = true;
    peer->isMasterBrain = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->transportEpoch = 2;
    peer->queuedCloseTransportEpoch = 1;
    peer->fd = -1;
    peer->fslot = -1;
    peer->isFixedFile = false;
    brain.brains.insert(peer);

    brain.testCloseHandler(peer);

    suite.expect(peer->connected == false, "brain_close_handler_inactive_advanced_transport_marks_peer_disconnected");
    suite.expect(peer->queuedCloseTransportEpoch == 0, "brain_close_handler_inactive_advanced_transport_clears_stale_epoch");
    suite.expect(brain.testHasBrainWaiter(peer), "brain_close_handler_inactive_advanced_transport_arms_master_missing_waiter");
    suite.expect(brain.testHasBrainReconnectWaiter(peer), "brain_close_handler_inactive_advanced_transport_arms_reconnect_waiter");

    brain.testEraseBrainWaiter(peer);
    brain.testEraseBrainReconnectWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;

    BrainView *peer = makePeer(uint128_t(0x21f), 0, IPAddress("10.0.0.19", false).v4, "10.0.0.19");
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->nConnectionAttempts = 0;
    peer->nAttemptsBudget = 9;
    peer->attemptDeadlineMs = 12'345;
    peer->fd = -1;
    peer->isFixedFile = false;
    peer->connected = false;
    peer->registrationFresh = false;
    peer->existingMasterUUID = peer->uuid;
    brain.brains.insert(peer);

    brain.testCloseHandler(peer);

    TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
    suite.expect(waiter != nullptr, "brain_close_handler_connector_inert_master_claim_arms_waiter");
    suite.expect(peer->fd == -1, "brain_close_handler_connector_inert_master_claim_keeps_fd_unarmed");
    suite.expect(peer->isFixedFile == false, "brain_close_handler_connector_inert_master_claim_keeps_fixed_slot_unarmed");
    suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_inert_master_claim_preserves_reconnect_policy");
    suite.expect(peer->nConnectionAttempts == 0, "brain_close_handler_connector_inert_master_claim_preserves_attempt_counter");
    suite.expect(peer->nAttemptsBudget == 9, "brain_close_handler_connector_inert_master_claim_preserves_attempt_budget");
    suite.expect(peer->attemptDeadlineMs == 12'345, "brain_close_handler_connector_inert_master_claim_preserves_attempt_deadline");

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = uint128_t(0x1);
    brain.localBrainPeerAddress = IPAddress("127.0.0.1", false);
    brain.localBrainPeerAddressText = "127.0.0.1"_ctv;
    brain.localBrainPeerAddresses.push_back(
        ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});
    int listenerFD = -1;
    suite.expect(createLoopbackBrainListener(listenerFD),
                 "brain_close_handler_dead_connector_retry_binds_loopback_brain_listener");

    BrainView *peer = makePeer(uint128_t(0x21e1), 0, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->nConnectionAttempts = 2;
    peer->nAttemptsBudget = 9;
    peer->attemptDeadlineMs = 12'345;
    peer->fd = -1;
    peer->fslot = -1;
    peer->isFixedFile = false;
    brain.brains.insert(peer);

    brain.testInsertBrainWaiter(peer);
    TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
    suite.expect(waiter != nullptr, "brain_close_handler_dead_connector_retry_fixture_arms_waiter");

    peer->noteTransportActivated();
    peer->noteCloseQueuedForCurrentTransport();
    brain.testCloseHandler(peer);

    suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_close_handler_dead_connector_retry_erases_waiter");
    suite.expect(waiter != nullptr && waiter->flags == uint64_t(BrainTimeoutFlags::canceled), "brain_close_handler_dead_connector_retry_marks_waiter_canceled");
    TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
    suite.expect(reconnectWaiter != nullptr, "brain_close_handler_dead_connector_retry_arms_reconnect_waiter");
    suite.expect(peer->isFixedFile == false, "brain_close_handler_dead_connector_retry_defers_fixed_slot_reinstall");
    suite.expect(peer->fslot < 0, "brain_close_handler_dead_connector_retry_defers_slot_arm");
    suite.expect(peer->connectAttemptPending() == false, "brain_close_handler_dead_connector_retry_defers_connect_attempt");

    if (reconnectWaiter != nullptr)
    {
      brain.testDispatchTimeout(reconnectWaiter);
    }

    suite.expect(brain.testHasBrainReconnectWaiter(peer) == false, "brain_close_handler_dead_connector_retry_clears_reconnect_waiter");
    const bool reinstalledFixedSlot = peer->isFixedFile;
    const bool slotArmed = peer->fslot >= 0;
    const bool connectSubmitted = peer->connectAttemptPending();
    if (!reinstalledFixedSlot || !slotArmed || !connectSubmitted)
    {
      reportBrainPeerReconnectState("brain_close_handler_dead_connector_retry", *peer);
    }
    suite.expect(reinstalledFixedSlot, "brain_close_handler_dead_connector_retry_reinstalls_fixed_slot");
    suite.expect(slotArmed, "brain_close_handler_dead_connector_retry_keeps_slot_armed");
    suite.expect(connectSubmitted, "brain_close_handler_dead_connector_retry_submits_connect_attempt");
    suite.expect(peer->reconnectAfterClose, "brain_close_handler_dead_connector_retry_keeps_reconnect_policy_armed");
    suite.expect(peer->nConnectionAttempts == 0, "brain_close_handler_dead_connector_retry_resets_attempt_counter");
    suite.expect(peer->nAttemptsBudget == 0, "brain_close_handler_dead_connector_retry_clears_attempt_budget");
    suite.expect(peer->attemptDeadlineMs == 0, "brain_close_handler_dead_connector_retry_clears_attempt_deadline");

    if (peer->isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(peer);
    }

    brain.brains.erase(peer);
    delete peer;
    if (listenerFD >= 0)
    {
      ::close(listenerFD);
    }
    neuron.uuid = savedNeuronUUID;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x21f2), 192, IPAddress("10.0.0.20", false).v4, "10.0.0.20");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->registrationFresh = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_stale_connector_close_after_reconnect_installs_fixture");
    if (installed)
    {
      peer->noteTransportActivated();
      peer->noteCloseQueuedForCurrentTransport();
      brain.testCloseHandler(peer);

      ::close(peerFD);
      peerFD = -1;
      bool replacementInstalled = installBrainPeerSocket(brain, *peer, peerFD);
      suite.expect(replacementInstalled, "brain_close_handler_stale_connector_close_after_reconnect_installs_replacement_fixture");
      if (replacementInstalled)
      {
        brain.testConnectHandler(peer, 0);
        peer->registrationFresh = true;

        const int replacementFslot = peer->fslot;
        const uint32_t replacementEpoch = peer->transportEpoch;

        brain.testCloseHandler(peer);

        suite.expect(peer->connected, "brain_close_handler_stale_connector_close_after_reconnect_keeps_replacement_connected");
        suite.expect(peer->currentStreamAccepted == false, "brain_close_handler_stale_connector_close_after_reconnect_keeps_connector_ownership");
        suite.expect(peer->registrationFresh, "brain_close_handler_stale_connector_close_after_reconnect_keeps_registration_fresh");
        suite.expect(peer->fslot == replacementFslot, "brain_close_handler_stale_connector_close_after_reconnect_preserves_replacement_slot");
        suite.expect(peer->transportEpoch == replacementEpoch, "brain_close_handler_stale_connector_close_after_reconnect_preserves_transport_epoch");
      }

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x22121), 213, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = true;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_accept_handler_known_peer_replacement_waits_for_retirement_installs_fixture");

    RingDispatcher::installMultiplexee(&brain.brainSocket, &brain);
    int listenerPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, listenerPair) == 0,
        "brain_accept_handler_known_peer_replacement_waits_for_retirement_creates_listener_pair");
    if (listenerPair[0] >= 0)
    {
      brain.brainSocket.fd = listenerPair[0];
      Ring::installFDIntoFixedFileSlot(&brain.brainSocket);
    }

    int acceptedFD = -1;
    int acceptedSlot = -1;
    int acceptedPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, acceptedPair) == 0,
        "brain_accept_handler_known_peer_replacement_waits_for_retirement_creates_accepted_pair");
    if (acceptedPair[0] >= 0)
    {
      acceptedFD = acceptedPair[0];
      if (peerFD >= 0)
      {
        ::close(peerFD);
      }
      peerFD = acceptedPair[1];
    }

    if (installed && acceptedFD >= 0)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      const uint8_t closeGeneration = peer->ioGeneration;

      struct sockaddr_in *acceptedAddress = reinterpret_cast<struct sockaddr_in *>(&brain.brain_saddr);
      memset(&brain.brain_saddr, 0, sizeof(brain.brain_saddr));
      acceptedAddress->sin_family = AF_INET;
      acceptedAddress->sin_port = htons(uint16_t(ReservedPorts::brain));
      acceptedAddress->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      brain.brain_saddrlen = sizeof(struct sockaddr_in);

      acceptedSlot = Ring::adoptProcessFDIntoFixedFileSlot(acceptedFD, false);
      suite.expect(acceptedSlot >= 0, "brain_accept_handler_known_peer_replacement_waits_for_retirement_adopts_fixed_slot");
      if (acceptedSlot >= 0)
      {
        brain.testAcceptHandler(&brain.brainSocket, acceptedSlot);

        suite.expect(peer->ioGeneration == closeGeneration, "brain_accept_handler_known_peer_replacement_waits_for_retirement_keeps_closing_generation");
        suite.expect(peer->connected == false, "brain_accept_handler_known_peer_replacement_waits_for_retirement_keeps_peer_disconnected");
        suite.expect(peer->fslot < 0, "brain_accept_handler_known_peer_replacement_waits_for_retirement_does_not_reuse_identity");
        suite.expect(brain.pendingAcceptedBrainSlots.contains(peer) && brain.pendingAcceptedBrainSlots[peer] == acceptedSlot, "brain_accept_handler_known_peer_replacement_waits_for_retirement_stages_accepted_slot");
      }
    }

    if (acceptedFD >= 0)
    {
      ::close(acceptedFD);
    }
    if (brain.brainSocket.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&brain.brainSocket);
    }
    if (brain.brainSocket.fd >= 0)
    {
      ::close(brain.brainSocket.fd);
      brain.brainSocket.fd = -1;
    }
    if (listenerPair[1] >= 0)
    {
      ::close(listenerPair[1]);
    }

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x22124), 216, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->connected = false;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = true;
    peer->registrationFresh = true;
    peer->tlsPeerVerified = true;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_arm_outbound_peer_reconnect_force_live_raw_accepted_installs_fixture");
    if (installed)
    {
      brain.testArmOutboundPeerReconnect(peer, true);

      suite.expect(Ring::socketIsClosing(peer), "brain_arm_outbound_peer_reconnect_force_live_raw_accepted_queues_tracked_close");
      suite.expect(peer->connectAttemptPending() == false, "brain_arm_outbound_peer_reconnect_force_live_raw_accepted_defers_redial_until_close_completion");
      suite.expect(peer->forceConnectorOwnershipUntilMasterAck, "brain_arm_outbound_peer_reconnect_force_live_raw_accepted_sets_force_connector_flag");

      brain.testCloseHandler(peer);
      if (TimeoutPacket *waiter = brain.testGetBrainWaiter(peer); waiter != nullptr)
      {
        waiter->flags = uint64_t(BrainTimeoutFlags::canceled);
        brain.testDispatchTimeout(waiter);
      }
    }

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x22123), 215, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = true;
    peer->registrationFresh = true;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_arm_outbound_peer_reconnect_force_live_accepted_installs_fixture");
    if (installed)
    {
      brain.testArmOutboundPeerReconnect(peer, true);

      suite.expect(Ring::socketIsClosing(peer), "brain_arm_outbound_peer_reconnect_force_live_accepted_queues_tracked_close");
      suite.expect(peer->connectAttemptPending() == false, "brain_arm_outbound_peer_reconnect_force_live_accepted_defers_redial_until_close_completion");

      brain.testCloseHandler(peer);
      suite.expect(peer->forceConnectorOwnershipUntilMasterAck, "brain_arm_outbound_peer_reconnect_force_live_accepted_sets_force_connector_flag");
      if (TimeoutPacket *waiter = brain.testGetBrainWaiter(peer); waiter != nullptr)
      {
        waiter->flags = uint64_t(BrainTimeoutFlags::canceled);
        brain.testDispatchTimeout(waiter);
      }
    }

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x22122), 214, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = true;
    peer->registrationFresh = true;
    peer->noteTransportActivated();
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_stale_accepted_close_after_reaccept_installs_fixture");

    RingDispatcher::installMultiplexee(&brain.brainSocket, &brain);
    int listenerPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, listenerPair) == 0,
        "brain_close_handler_stale_accepted_close_after_reaccept_creates_listener_pair");
    if (listenerPair[0] >= 0)
    {
      brain.brainSocket.fd = listenerPair[0];
      Ring::installFDIntoFixedFileSlot(&brain.brainSocket);
    }

    int acceptedFD = -1;
    int acceptedSlot = -1;
    int acceptedPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, acceptedPair) == 0,
        "brain_close_handler_stale_accepted_close_after_reaccept_creates_accepted_pair");
    if (acceptedPair[0] >= 0)
    {
      acceptedFD = acceptedPair[0];
      if (peerFD >= 0)
      {
        ::close(peerFD);
      }
      peerFD = acceptedPair[1];
    }

    if (installed && acceptedFD >= 0)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);
      suite.expect(brain.testHasBrainWaiter(peer), "brain_close_handler_stale_accepted_close_after_reaccept_arms_waiter_for_original_close");

      struct sockaddr_in *acceptedAddress = reinterpret_cast<struct sockaddr_in *>(&brain.brain_saddr);
      memset(&brain.brain_saddr, 0, sizeof(brain.brain_saddr));
      acceptedAddress->sin_family = AF_INET;
      acceptedAddress->sin_port = htons(uint16_t(ReservedPorts::brain));
      acceptedAddress->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      brain.brain_saddrlen = sizeof(struct sockaddr_in);

      acceptedSlot = Ring::adoptProcessFDIntoFixedFileSlot(acceptedFD, false);
      suite.expect(acceptedSlot >= 0, "brain_close_handler_stale_accepted_close_after_reaccept_adopts_fixed_slot");
      if (acceptedSlot >= 0)
      {
        // A coordinator collecting bundle echoes issued this peer its bundle
        // on the stream the accepted replacement retires; another peer's issue
        // rides its own stream.
        const uint128_t peerKey = brain.testUpdateSelfPeerTrackingKey(peer);
        const uint128_t otherPeerKey = uint128_t(0x22999);
        brain.updateSelfState = TestBrain::UpdateSelfState::waitingForBundleEchos;
        brain.updateSelfBundleIssuedPeerKeys.insert(peerKey);
        brain.updateSelfBundleIssuedPeerKeys.insert(otherPeerKey);
        brain.updateSelfRelinquishIssuedPeerKeys.insert(peerKey);

        brain.testAcceptHandler(&brain.brainSocket, acceptedSlot);
        const uint32_t closingEpoch = peer->transportEpoch;
        suite.expect(brain.pendingAcceptedBrainSlots.contains(peer) && peer->fslot < 0, "brain_close_handler_stale_accepted_close_after_reaccept_stages_replacement_until_close");

        brain.testCloseHandler(peer);
        suite.expect(peerKey != 0 && brain.updateSelfBundleIssuedPeerKeys.contains(peerKey) == false,
                     "brain_close_handler_staged_accepted_replacement_reissues_bundle_the_retired_stream_carried");
        suite.expect(brain.updateSelfRelinquishIssuedPeerKeys.contains(peerKey) == false,
                     "brain_close_handler_staged_accepted_replacement_reissues_relinquish_the_retired_stream_carried");
        suite.expect(brain.updateSelfBundleIssuedPeerKeys.contains(otherPeerKey),
                     "brain_close_handler_staged_accepted_replacement_keeps_other_peers_bundle_issued");
        brain.updateSelfState = TestBrain::UpdateSelfState::idle;
        brain.updateSelfBundleIssuedPeerKeys.clear();

        const int replacementFslot = peer->fslot;
        suite.expect(peer->connected, "brain_close_handler_stale_accepted_close_after_reaccept_keeps_replacement_connected");
        suite.expect(peer->currentStreamAccepted, "brain_close_handler_stale_accepted_close_after_reaccept_keeps_replacement_accepted");
        suite.expect(peer->registrationFresh == false, "brain_close_handler_stale_accepted_close_after_reaccept_requires_fresh_registration");
        suite.expect(replacementFslot == acceptedSlot, "brain_close_handler_stale_accepted_close_after_reaccept_activates_staged_slot");
        suite.expect(peer->transportEpoch != closingEpoch, "brain_close_handler_stale_accepted_close_after_reaccept_advances_transport_epoch");
        suite.expect(peer->confirmedMissingTransportEpoch == 0, "brain_close_handler_stale_accepted_close_after_reaccept_clears_confirmed_missing_epoch_on_reaccept");
        suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_close_handler_stale_accepted_close_after_reaccept_does_not_rearm_waiter");
        suite.expect(brain.pendingAcceptedBrainSlots.contains(peer) == false, "brain_close_handler_stale_accepted_close_after_reaccept_consumes_staged_slot");
      }
    }

    if (acceptedFD >= 0)
    {
      ::close(acceptedFD);
    }
    if (brain.brainSocket.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&brain.brainSocket);
    }
    if (brain.brainSocket.fd >= 0)
    {
      ::close(brain.brainSocket.fd);
      brain.brainSocket.fd = -1;
    }
    if (listenerPair[1] >= 0)
    {
      ::close(listenerPair[1]);
    }

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x22124), 216, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    masterPeer->weConnectToIt = false;
    masterPeer->currentStreamAccepted = true;
    masterPeer->registrationFresh = true;
    masterPeer->isFixedFile = true;
    masterPeer->fslot = 49;
    masterPeer->isMasterBrain = true;
    masterPeer->noteTransportActivated();
    masterPeer->confirmedMissingTransportEpoch = masterPeer->transportEpoch;
    brain.brains.insert(masterPeer);

    BrainView *followerPeer = makePeer(uint128_t(0x22125), 217, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    followerPeer->connected = true;
    followerPeer->isFixedFile = true;
    followerPeer->fslot = 50;
    brain.brains.insert(followerPeer);

    brain.testCloseHandler(masterPeer);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(followerPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    TimeoutPacket *waiter = brain.testGetBrainWaiter(masterPeer);
    suite.expect(masterPeer->quarantined == false, "brain_close_handler_liveness_confirmed_accepted_master_defers_quarantine");
    suite.expect(brain.isMasterMissing == false, "brain_close_handler_liveness_confirmed_accepted_master_defers_master_missing");
    suite.expect(masterPeer->confirmedMissingTransportEpoch == 0, "brain_close_handler_liveness_confirmed_accepted_master_clears_confirmed_missing_epoch");
    suite.expect(waiter != nullptr, "brain_close_handler_liveness_confirmed_accepted_master_arms_waiter");
    suite.expect(waiter != nullptr && waiter->timeoutMs() == int64_t(masterPeer->nDefaultAttemptsBudget * masterPeer->connectTimeoutMs + prodigyBrainPeerInboundMissingSlackMs), "brain_close_handler_liveness_confirmed_accepted_master_waiter_uses_failover_window");
    suite.expect(sawMasterMissingFrame == false, "brain_close_handler_liveness_confirmed_accepted_master_defers_master_missing_gossip");

    brain.testEraseBrainWaiter(masterPeer);
    brain.brains.erase(masterPeer);
    brain.brains.erase(followerPeer);
    delete masterPeer;
    delete followerPeer;
  }

  withUniqueMothershipSocket("brain_missing_master_prior_peer_vote_derives_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x2221);
    brain.hasCompletedInitialMasterElection = true;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x222), 20, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    masterPeer->isMasterBrain = true;
    masterPeer->registrationFresh = true;
    brain.brains.insert(masterPeer);

    BrainView *followerPeer = makePeer(uint128_t(0x332), 21, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    followerPeer->connected = true;
    followerPeer->isMasterMissing = true;
    followerPeer->registrationFresh = true;
    brain.brains.insert(followerPeer);

    int masterPeerFD = -1;
    int followerPeerFD = -1;
    const bool masterInstalled = installBrainPeerSocket(brain, *masterPeer, masterPeerFD);
    const bool followerInstalled = installBrainPeerSocket(brain, *followerPeer, followerPeerFD);
    suite.expect(masterInstalled, "brain_missing_master_prior_peer_vote_installs_master_socket");
    suite.expect(followerInstalled, "brain_missing_master_prior_peer_vote_installs_follower_socket");

    if (masterInstalled && followerInstalled)
    {
      brain.testBrainMissing(masterPeer);
    }

    suite.expect(masterPeer->quarantined, "brain_missing_master_prior_peer_vote_quarantines_missing_master");
    suite.expect(brain.weAreMaster, "brain_missing_master_prior_peer_vote_derives_self_master");
    suite.expect(brain.noMasterYet == false, "brain_missing_master_prior_peer_vote_clears_no_master");

    cleanupBrainPeerSocket(*masterPeer, masterPeerFD);
    cleanupBrainPeerSocket(*followerPeer, followerPeerFD);
    brain.brains.erase(masterPeer);
    brain.brains.erase(followerPeer);
    delete masterPeer;
    delete followerPeer;
  });

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.12", false);
    brain.localBrainPeerAddressText = "10.0.0.12"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x22126), 218, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    masterPeer->weConnectToIt = true;
    masterPeer->registrationFresh = true;
    masterPeer->isMasterBrain = true;
    masterPeer->noteTransportActivated();
    masterPeer->confirmedMissingTransportEpoch = masterPeer->transportEpoch;
    brain.brains.insert(masterPeer);

    BrainView *followerPeer = makePeer(uint128_t(0x22127), 219, IPAddress("10.0.0.13", false).v4, "10.0.0.13");
    followerPeer->connected = true;
    followerPeer->isFixedFile = true;
    followerPeer->fslot = 52;
    brain.brains.insert(followerPeer);

    brain.testCloseHandler(masterPeer);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(followerPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    TimeoutPacket *waiter = brain.testGetBrainWaiter(masterPeer);
    TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(masterPeer);
    suite.expect(masterPeer->quarantined == false, "brain_close_handler_liveness_confirmed_connector_master_defers_quarantine");
    suite.expect(brain.isMasterMissing == false, "brain_close_handler_liveness_confirmed_connector_master_defers_master_missing");
    suite.expect(masterPeer->confirmedMissingTransportEpoch == 0, "brain_close_handler_liveness_confirmed_connector_master_clears_confirmed_missing_epoch");
    suite.expect(waiter != nullptr, "brain_close_handler_liveness_confirmed_connector_master_arms_waiter");
    suite.expect(reconnectWaiter != nullptr, "brain_close_handler_liveness_confirmed_connector_master_arms_reconnect_waiter");
    suite.expect(waiter != nullptr && waiter->timeoutMs() == int64_t(masterPeer->nDefaultAttemptsBudget * masterPeer->connectTimeoutMs + prodigyBrainPeerInboundMissingSlackMs), "brain_close_handler_liveness_confirmed_connector_master_waiter_uses_failover_window");
    suite.expect(sawMasterMissingFrame == false, "brain_close_handler_liveness_confirmed_connector_master_defers_master_missing_gossip");

    brain.testEraseBrainWaiter(masterPeer);
    brain.testEraseBrainReconnectWaiter(masterPeer);
    brain.brains.erase(masterPeer);
    brain.brains.erase(followerPeer);
    delete masterPeer;
    delete followerPeer;
  }

  runPendingDesignatedMasterRecoveryFixtures(suite);

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x90221), 2, IPAddress("10.0.0.23", false).v4, "10.0.0.23");
    peer->connected = false;
    peer->quarantined = false;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = false;
    brain.brains.insert(peer);

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
    {
      suite.expect(false, "brain_connect_handler_non_connector_stable_stale_connect_creates_socketpair");
    }
    else
    {
      peer->fd = fds[0];
      Ring::installFDIntoFixedFileSlot(peer);

      brain.testConnectHandler(peer, 0);

      suite.expect(peer->connected == false, "brain_connect_handler_non_connector_stable_stale_connect_keeps_disconnected");
      suite.expect(peer->currentStreamAccepted == false, "brain_connect_handler_non_connector_stable_stale_connect_keeps_accept_flag_clear");
      suite.expect(peer->pendingSend == false, "brain_connect_handler_non_connector_stable_stale_connect_does_not_arm_send");
      suite.expect(peer->pendingRecv == false, "brain_connect_handler_non_connector_stable_stale_connect_does_not_arm_recv");
      suite.expect(peer->wBuffer.outstandingBytes() == 0, "brain_connect_handler_non_connector_stable_stale_connect_does_not_queue_registration");

      Ring::uninstallFromFixedFileSlot(peer);
      ::close(fds[1]);
      peer->fd = -1;
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x90222), 3, IPAddress("10.0.0.24", false).v4, "10.0.0.24");
    peer->connected = false;
    peer->quarantined = true;
    peer->weConnectToIt = false;
    peer->currentStreamAccepted = false;
    brain.brains.insert(peer);

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
    {
      suite.expect(false, "brain_connect_handler_non_connector_quarantined_fallback_connect_creates_socketpair");
    }
    else
    {
      peer->fd = fds[0];
      Ring::installFDIntoFixedFileSlot(peer);

      brain.testConnectHandler(peer, 0);

      suite.expect(peer->connected, "brain_connect_handler_non_connector_quarantined_fallback_connect_marks_connected");
      suite.expect(peer->pendingRecv, "brain_connect_handler_non_connector_quarantined_fallback_connect_arms_recv");
      suite.expect(peer->pendingSend, "brain_connect_handler_non_connector_quarantined_fallback_connect_arms_send");
      suite.expect(peer->wBuffer.outstandingBytes() > 0, "brain_connect_handler_non_connector_quarantined_fallback_connect_queues_registration");

      Ring::uninstallFromFixedFileSlot(peer);
      ::close(fds[1]);
      peer->fd = -1;
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x90223), 4, IPAddress("10.0.0.24", false).v4, "10.0.0.24");
    peer->connected = false;
    peer->quarantined = true;
    peer->weConnectToIt = true;
    peer->currentStreamAccepted = false;
    brain.brains.insert(peer);
    brain.testInsertBrainWaiter(peer);

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
    {
      suite.expect(false, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_creates_socketpair");
    }
    else
    {
      peer->fd = fds[0];
      Ring::installFDIntoFixedFileSlot(peer);

      brain.testConnectHandler(peer, 0);

      suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_arms_no_waiter");
      suite.expect(peer->connected, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_marks_connected");
      suite.expect(peer->quarantined == false, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_clears_quarantine");
      suite.expect(peer->pendingRecv, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_arms_recv");
      suite.expect(peer->pendingSend, "brain_connect_handler_outbound_reconnect_cancels_stale_waiter_arms_send");

      Ring::uninstallFromFixedFileSlot(peer);
      ::close(fds[1]);
      peer->fd = -1;
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    BrainView *peer = makePeer(uint128_t(0x305), 26, IPAddress("10.0.0.17", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 44;
    brain.brains.insert(peer);

    // Model the narrow reentrant interval after an admitted preflight but
    // before its receipt: only a fresh capacity result may retain a retry.
    brain.holdRuntimeStatePersist = true;
    brain.testElectBrainToMaster(peer);
    brain.updateSelfPersistenceBackpressureResponses = 1;
    brain.finishRuntimeStatePersistence(false);
    suite.expect(!brain.noMasterYet && peer->isMasterBrain &&
                     brain.peerMasterIdentityPublicationPending &&
                     brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_rejected_receipt_rearms_only_for_fresh_backpressure");

    brain.holdRuntimeStatePersist = false;
    brain.runBrainPeerHeartbeatTick();
    suite.expect(!brain.noMasterYet && peer->isMasterBrain && brain.persistCalls == 1 &&
                     !brain.peerMasterIdentityPublicationPending &&
                     !brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_rejected_receipt_heartbeat_retries_durable_adoption");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    BrainView *peer = makePeer(uint128_t(0x304), 25, IPAddress("10.0.0.16", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 43;
    brain.brains.insert(peer);
    brain.updateSelfPersistenceBackpressureResponses = 1;

    brain.testElectBrainToMaster(peer);
    peer->ioGeneration += 1;
    brain.runBrainPeerHeartbeatTick();
    suite.expect(brain.noMasterYet && !peer->isMasterBrain && brain.persistCalls == 0 &&
                     !brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_backpressure_discards_recycled_peer_generation");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    BrainView *peer = makePeer(uint128_t(0x306), 27, IPAddress("10.0.0.18", false).v4);
    brain.brains.insert(peer);
    brain.updateSelfPersistenceBackpressureResponses = 1;

    brain.testElectBrainToMaster(peer);
    brain.advanceMasterAuthorityEpoch();
    suite.expect(brain.noMasterYet && !peer->isMasterBrain && brain.persistCalls == 0 &&
                     !brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_backpressure_clears_on_authority_epoch_change");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    BrainView *peer = makePeer(uint128_t(0x307), 28, IPAddress("10.0.0.19", false).v4);
    brain.brains.insert(peer);
    brain.failRuntimeStatePersist = true;

    brain.testElectBrainToMaster(peer);
    suite.expect(!brain.noMasterYet && peer->isMasterBrain && brain.persistCalls == 1 &&
                     brain.peerMasterIdentityPublicationPending &&
                     !brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_commit_failure_keeps_publication_and_retry_fenced");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    BrainView *peer = makePeer(uint128_t(0x303), 24, IPAddress("10.0.0.15", false).v4);
    brain.brains.insert(peer);
    brain.rejectUpdateSelfPersistenceAdmission = true;

    brain.testElectBrainToMaster(peer);
    suite.expect(brain.noMasterYet && !peer->isMasterBrain && brain.persistCalls == 0 &&
                     !brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_permanent_persistence_rejection_stays_fenced");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    suite.expect(brain.shouldWeConnectToBrain(nullptr) == false, "connector_order_rejects_null_peer");

    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView peer = {};
    peer.uuid = uint128_t(0x070);
    peer.boottimens = 1;
    peer.peerAddress = IPAddress("10.0.0.20", false);

    suite.expect(brain.shouldWeConnectToBrain(&peer), "connector_order_renders_peer_address_without_text");
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x050), 1, 0, "10.0.0.20");
    brain.brains.insert(peer);

    suite.expect(brain.shouldWeConnectToBrain(peer), "connector_order_prefers_transport_address_before_uuid");

    brain.brains.erase(peer);
    delete peer;
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    IPAddress savedPrivate4 = neuron.private4;
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.private4 = IPAddress("10.0.0.10", false);
    neuron.uuid = 0;

    BrainView *peer = makePeer(uint128_t(0x080), 1, IPAddress("10.0.0.20", false).v4);
    brain.brains.insert(peer);

    suite.expect(brain.shouldWeConnectToBrain(peer), "connector_order_falls_back_to_private4_when_transport_addresses_missing");

    brain.brains.erase(peer);
    delete peer;
    neuron.private4 = savedPrivate4;
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    brain.localBrainPeerAddress = IPAddress("10.0.0.29", false);
    brain.localBrainPeerAddressText = "10.0.0.29"_ctv;

    ClusterMachinePeerAddress localIPv4 = {};
    localIPv4.address = "10.0.0.29"_ctv;
    brain.localBrainPeerAddresses.push_back(localIPv4);

    ClusterMachinePeerAddress localIPv6 = {};
    localIPv6.address = "fd00:10::29"_ctv;
    localIPv6.cidr = 64;
    brain.localBrainPeerAddresses.push_back(localIPv6);

    BrainView *peer = makePeer(uint128_t(0x250), 1, 0, "fd00:10::10");
    ClusterMachinePeerAddress peerIPv6 = {};
    peerIPv6.address = "fd00:10::10"_ctv;
    peerIPv6.cidr = 64;
    peer->peerAddresses.push_back(peerIPv6);
    brain.brains.insert(peer);

    suite.expect(brain.shouldWeConnectToBrain(peer) == false, "connector_order_uses_same_family_candidate_before_ipv4_fallback");

    brain.brains.erase(peer);
    delete peer;
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("fd00:10::50", true);
    brain.localBrainPeerAddressText = "fd00:10::50"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::50"_ctv, 64});

    BrainView *peer = makePeer(uint128_t(0x040), 1, 0, "fd00:10::50");
    brain.brains.insert(peer);

    suite.expect(brain.shouldWeConnectToBrain(peer) == false, "connector_order_falls_back_to_uuid_when_addresses_tie");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    brain.localBrainPeerAddress = IPAddress("fd00:10::29", true);
    brain.localBrainPeerAddressText = "fd00:10::29"_ctv;

    ClusterMachinePeerAddress localPrivate6 = {};
    localPrivate6.address = "fd00:10::29"_ctv;
    localPrivate6.cidr = 64;
    brain.localBrainPeerAddresses.push_back(localPrivate6);

    ClusterMachinePeerAddress localPublic6 = {};
    localPublic6.address = "2602:fac0:0:12ab:34cd::29"_ctv;
    localPublic6.cidr = 64;
    brain.localBrainPeerAddresses.push_back(localPublic6);

    BrainView *peer = makePeer(uint128_t(0x260), 1, 0, "2602:fac0:0:12ab:34cd::10");
    ClusterMachinePeerAddress peerPublic6 = {};
    peerPublic6.address = "2602:fac0:0:12ab:34cd::10"_ctv;
    peerPublic6.cidr = 64;
    peer->peerAddresses.push_back(peerPublic6);
    brain.brains.insert(peer);

    suite.expect(brain.shouldWeConnectToBrain(peer) == false, "connector_order_uses_matching_public6_candidate_before_private6");

    brain.configureBrainPeerConnectAddress(peer);
    IPAddress selectedSource = {};
    String selectedSourceText = {};
    suite.expect(
        prodigySockaddrToIPAddress(peer->saddr<struct sockaddr>(), selectedSource, &selectedSourceText),
        "connector_address_binds_source_candidate");
    suite.expect(selectedSourceText == "2602:fac0:0:12ab:34cd::29"_ctv, "connector_address_binds_matching_public6_source");
    suite.expect(
        prodigySockaddrToIPAddress(peer->daddr<struct sockaddr>(), selectedSource, &selectedSourceText),
        "connector_address_sets_destination_candidate");
    suite.expect(selectedSourceText == "2602:fac0:0:12ab:34cd::10"_ctv, "connector_address_sets_selected_public6_destination");

    brain.brains.erase(peer);
    delete peer;
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("2602:fac0:0:12ab:34cd::29", true);
    brain.localBrainPeerAddressText = "2602:fac0:0:12ab:34cd::29"_ctv;

    ClusterMachinePeerAddress localPublic6 = {};
    localPublic6.address = "2602:fac0:0:12ab:34cd::29"_ctv;
    localPublic6.cidr = 64;
    brain.localBrainPeerAddresses.push_back(localPublic6);

    brain.configureBrainPeerConnectAddress(nullptr);
    suite.expect(true, "configure_brain_peer_connect_address_accepts_null_pointer");

    BrainView advancePeer = {};
    ClusterMachinePeerAddress advanceCandidate0 = {};
    advanceCandidate0.address = "2602:fac0:0:12ab:34cd::10"_ctv;
    advanceCandidate0.cidr = 64;
    ClusterMachinePeerAddress advanceCandidate1 = {};
    advanceCandidate1.address = "2602:fac0:0:12ab:34cd::11"_ctv;
    advanceCandidate1.cidr = 64;
    advancePeer.peerAddresses.push_back(advanceCandidate0);
    advancePeer.peerAddresses.push_back(advanceCandidate1);
    advancePeer.peerAddressIndex = 0;
    brain.configureBrainPeerConnectAddress(&advancePeer, true);
    suite.expect(advancePeer.peerAddressIndex == 1, "configure_brain_peer_connect_address_advances_candidate_index");
    IPAddress configuredAddress = {};
    String configuredAddressText = {};
    suite.expect(
        prodigySockaddrToIPAddress(advancePeer.daddr<struct sockaddr>(), configuredAddress, &configuredAddressText),
        "configure_brain_peer_connect_address_sets_advanced_destination");
    suite.expect(configuredAddressText == "2602:fac0:0:12ab:34cd::11"_ctv, "configure_brain_peer_connect_address_uses_advanced_candidate_destination");

    BrainView wrappedIndexPeer = {};
    wrappedIndexPeer.peerAddresses.push_back(advanceCandidate0);
    wrappedIndexPeer.peerAddresses.push_back(advanceCandidate1);
    wrappedIndexPeer.peerAddressIndex = 7;
    brain.configureBrainPeerConnectAddress(&wrappedIndexPeer);
    suite.expect(wrappedIndexPeer.peerAddressIndex == 0, "configure_brain_peer_connect_address_wraps_out_of_range_candidate_index");
    configuredAddress = {};
    configuredAddressText.clear();
    suite.expect(
        prodigySockaddrToIPAddress(wrappedIndexPeer.daddr<struct sockaddr>(), configuredAddress, &configuredAddressText),
        "configure_brain_peer_connect_address_sets_wrapped_destination");
    suite.expect(configuredAddressText == "2602:fac0:0:12ab:34cd::10"_ctv, "configure_brain_peer_connect_address_uses_wrapped_candidate_destination");

    BrainView fixedFilePeer = {};
    fixedFilePeer.peerAddress = IPAddress("10.0.0.30", false);
    fixedFilePeer.peerAddressText = "10.0.0.30"_ctv;
    fixedFilePeer.isFixedFile = true;
    fixedFilePeer.fslot = 5;
    brain.configureBrainPeerConnectAddress(&fixedFilePeer);
    suite.expect(fixedFilePeer.daddrLen == 0, "configure_brain_peer_connect_address_leaves_fixedfile_peer_untouched");

    BrainView fdPeerConfigured = {};
    fdPeerConfigured.peerAddress = IPAddress("10.0.0.31", false);
    fdPeerConfigured.peerAddressText = "10.0.0.31"_ctv;
    fdPeerConfigured.fd = 7;
    brain.configureBrainPeerConnectAddress(&fdPeerConfigured);
    suite.expect(fdPeerConfigured.daddrLen == 0, "configure_brain_peer_connect_address_leaves_active_fd_peer_untouched");

    BrainView mismatchedSourcePeer = {};
    ClusterMachinePeerAddress ipv4Candidate = {};
    ipv4Candidate.address = "10.0.0.20"_ctv;
    ipv4Candidate.cidr = 24;
    mismatchedSourcePeer.peerAddresses.push_back(ipv4Candidate);
    brain.configureBrainPeerConnectAddress(&mismatchedSourcePeer);
    suite.expect(mismatchedSourcePeer.saddrLen == 0, "configure_brain_peer_connect_address_skips_source_bind_when_candidate_family_mismatches");
    suite.expect(mismatchedSourcePeer.daddrLen > 0, "configure_brain_peer_connect_address_still_sets_destination_when_source_bind_skips");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("fd00:1::10", true);
    brain.localBrainPeerAddressText = "fd00:1::10"_ctv;

    ClusterMachine explicitSelf = {};
    explicitSelf.uuid = neuron.uuid;
    prodigyAppendUniqueClusterMachineAddress(explicitSelf.addresses.privateAddresses, "fd00:1::10"_ctv);
    suite.expect(brain.clusterMachineMatchesThisBrain(explicitSelf), "self_match_accepts_explicit_peer_address");

    ClusterMachine stalePeerAddressOnly = {};
    ClusterMachinePeerAddress staleExplicitPeer = {};
    staleExplicitPeer.address = "fd00:1::20"_ctv;
    staleExplicitPeer.cidr = 64;
    Vector<ClusterMachinePeerAddress> staleCandidates = {};
    staleCandidates.push_back(staleExplicitPeer);
    prodigyAssignClusterMachineAddressesFromPeerCandidates(stalePeerAddressOnly.addresses, staleCandidates);
    suite.expect(brain.clusterMachineMatchesThisBrain(stalePeerAddressOnly) == false, "self_match_rejects_different_explicit_peer_address");

    ClusterMachine privateAddressOnly = {};
    prodigyAppendUniqueClusterMachineAddress(privateAddressOnly.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
    suite.expect(brain.clusterMachineMatchesThisBrain(privateAddressOnly), "self_match_accepts_private_address_without_peer_candidate");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    BrainView *peerA = makePeer(uint128_t(0x400), 5);
    BrainView *peerB = makePeer(uint128_t(0x050), 50);
    brain.brains.insert(peerA);
    brain.brains.insert(peerB);

    suite.expect(brain.deriveRegisteredMasterUUID() == uint128_t(0x050), "derive_master_uuid_uses_lowest_uuid_not_boottime");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;

    BrainView *peerA = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 17;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0), 0, 0);
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet, "derive_master_brain_waits_for_full_initial_registration");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_gate_return_skips_persist");
    suite.expect(peerA->isMasterBrain == false, "derive_master_brain_gate_return_does_not_mark_peer_master");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peer = {};
    peer.weConnectToIt = false;
    peer.currentStreamAccepted = false;

    suite.expect(brain.testShouldReplaceActivePeerWithAcceptedStream(&peer, false), "brain_accept_prefers_canonical_inbound_over_fallback_outbound");

    peer.currentStreamAccepted = true;
    suite.expect(brain.testShouldReplaceActivePeerWithAcceptedStream(&peer, false) == false, "brain_accept_keeps_existing_canonical_inbound_stream");

    peer.weConnectToIt = true;
    peer.currentStreamAccepted = false;
    suite.expect(brain.testShouldReplaceActivePeerWithAcceptedStream(&peer, false) == false, "brain_accept_does_not_replace_connector_owned_outbound_stream");

    peer.weConnectToIt = false;
    peer.currentStreamAccepted = true;
    suite.expect(brain.testShouldReplaceActivePeerWithAcceptedStream(&peer, true), "brain_accept_replaces_expected_update_reconnect_even_when_inbound_active");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;

    BrainView *peerA = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 18;
    peerA->existingMasterUUID = uint128_t(0x050);
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 19;
    peerB->existingMasterUUID = uint128_t(0x050);
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet == false, "derive_master_brain_adopts_consistent_existing_master");
    suite.expect(peerA->isMasterBrain, "derive_master_brain_marks_consistent_existing_master_peer");
    suite.expect(peerB->isMasterBrain == false, "derive_master_brain_does_not_mark_other_peer_master");
    suite.expect(peerA->existingMasterUUID == 0 && peerB->existingMasterUUID == 0, "derive_master_brain_clears_existing_master_votes_after_adoption");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_persists_after_existing_master_adoption");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;

    BrainView *peerA = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 18;
    peerA->existingMasterUUID = uint128_t(0x900);
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 19;
    peerB->existingMasterUUID = uint128_t(0x900);
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet == false, "derive_master_brain_unknown_existing_master_claim_falls_back");
    suite.expect(peerA->isMasterBrain, "derive_master_brain_unknown_existing_master_claim_elects_lowest_registered_peer");
    suite.expect(peerA->existingMasterUUID == 0 && peerB->existingMasterUUID == 0, "derive_master_brain_unknown_existing_master_claim_clears_votes");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_unknown_existing_master_claim_persists");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  withUniqueMothershipSocket("derive_master_brain_stale_existing_master_claim_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x5050);

    BrainView *staleCandidate = makePeer(uint128_t(0x050), 0, IPAddress("10.0.0.13", false).v4);
    staleCandidate->connected = false;
    staleCandidate->isFixedFile = true;
    staleCandidate->fslot = 20;
    staleCandidate->existingMasterUUID = staleCandidate->uuid;
    brain.brains.insert(staleCandidate);

    BrainView *peerA = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 21;
    peerA->existingMasterUUID = staleCandidate->uuid;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 22;
    peerB->existingMasterUUID = staleCandidate->uuid;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(brain.weAreMaster, "derive_master_brain_stale_existing_master_claim_elects_self");
    suite.expect(staleCandidate->isMasterBrain == false, "derive_master_brain_stale_existing_master_claim_skips_stale_candidate");
    suite.expect(brain.noMasterYet == false, "derive_master_brain_stale_existing_master_claim_clears_no_master_flag");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_stale_existing_master_claim_persists");

    brain.brains.erase(staleCandidate);
    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete staleCandidate;
    delete peerA;
    delete peerB;
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;

    BrainView *peerA = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 23;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 24;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(peerA->isMasterBrain, "derive_master_brain_falls_back_to_lowest_registered_peer_uuid");
    suite.expect(brain.noMasterYet == false, "derive_master_brain_fallback_clears_no_master_flag");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_fallback_persists");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;

    neuron.private4 = IPAddress("10.0.0.11", false);

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.10", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 22;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain(false);

    suite.expect(brain.noMasterYet, "derive_master_brain_failover_waits_for_lower_address_peer");
    suite.expect(peer->isMasterBrain == false, "derive_master_brain_failover_wait_does_not_mark_master");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_failover_wait_skips_persist");

    brain.brains.erase(peer);
    delete peer;
    neuron.private4 = IPAddress("10.0.0.10", false);
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;

    BrainView *peer = makePeer(uint128_t(0x200), 20, 0);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 31;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain(false);

    suite.expect(brain.noMasterYet, "derive_master_brain_waits_for_active_peer_identity_convergence_before_existing_claims");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_identity_convergence_wait_skips_persist");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.isMasterMissing = true;
    brain.overrideMetroReachabilityCheck = true;
    brain.forcedConnectedMajorityAfterMetroCheck = true;
    brain.forcedReachableSwitchMajority = true;

    BrainView *peerA = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.12", false).v4);
    peerA->connected = false;
    peerA->isFixedFile = true;
    peerA->fslot = 53;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.13", false).v4);
    peerB->connected = false;
    peerB->isFixedFile = true;
    peerB->fslot = 54;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrainIf();

    suite.expect(brain.metroReachabilityChecks == 1, "derive_master_brain_if_non_majority_runs_metro_check");
    suite.expect(peerA->isMasterBrain, "derive_master_brain_if_metro_majority_rederives_master");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_if_metro_majority_persists");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.isMasterMissing = true;
    brain.overrideMetroReachabilityCheck = true;
    brain.forcedConnectedMajorityAfterMetroCheck = false;
    brain.forcedReachableSwitchMajority = false;

    BrainView *peerA = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.12", false).v4);
    peerA->connected = false;
    peerA->isFixedFile = true;
    peerA->fslot = 55;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.13", false).v4);
    peerB->connected = false;
    peerB->isFixedFile = true;
    peerB->fslot = 56;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrainIf();

    suite.expect(brain.metroReachabilityChecks == 1, "derive_master_brain_if_non_majority_failed_check_runs_once");
    suite.expect(brain.noMasterYet, "derive_master_brain_if_non_majority_failed_check_keeps_no_master");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_if_non_majority_failed_check_skips_persist");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;

    BrainView *peer = makePeer(uint128_t(0), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 32;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet, "derive_master_brain_waits_for_active_peer_registration");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_active_registration_wait_skips_persist");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;

    BrainView *peer = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.11", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 23;
    brain.brains.insert(peer);

    BrainView *peerB = makePeer(uint128_t(0x200), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 24;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrainIf();

    suite.expect(peer->isMasterBrain, "derive_master_brain_if_majority_reuses_master_derivation");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_if_majority_persists");

    brain.brains.erase(peer);
    brain.brains.erase(peerB);
    delete peer;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;

    BrainView *peer = makePeer(uint128_t(0x200), 20, 0);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 33;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet, "derive_master_brain_second_failover_waits_for_identity_convergence");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_second_failover_identity_wait_skips_persist");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.hasCompletedInitialMasterElection = true;

    neuron.private4 = IPAddress("10.0.0.11", false);

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.10", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 37;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain();

    suite.expect(brain.noMasterYet, "derive_master_brain_second_failover_waits_for_lower_address_peer");
    suite.expect(brain.persistCalls == 0, "derive_master_brain_second_failover_lower_peer_wait_skips_persist");

    brain.brains.erase(peer);
    delete peer;
    neuron.private4 = IPAddress("10.0.0.10", false);
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.noMasterYet = true;
    brain.pendingDesignatedMasterPeerKey = uint128_t(0x444);
    brain.hasCompletedInitialMasterElection = false;

    brain.testElectBrainToMaster(nullptr);

    suite.expect(brain.noMasterYet, "elect_brain_to_master_null_preserves_no_master_flag");
    suite.expect(brain.pendingDesignatedMasterPeerKey == uint128_t(0x444), "elect_brain_to_master_null_preserves_pending_designated_master");
    suite.expect(brain.hasCompletedInitialMasterElection == false, "elect_brain_to_master_null_preserves_initial_election_flag");
    suite.expect(brain.persistCalls == 0, "elect_brain_to_master_null_skips_persist");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;
    brain.noMasterYet = true;
    brain.pendingDesignatedMasterPeerKey = uint128_t(0x555);

    auto makeSocketPair = [&suite](const char *fixtureName, int (&fds)[2]) -> bool {
      if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
      {
        suite.expect(false, fixtureName);
        fds[0] = -1;
        fds[1] = -1;
        return false;
      }

      return true;
    };

    int mothershipUnixPair[2] = {-1, -1};
    int mothershipStreamPair[2] = {-1, -1};
    int neuronPair[2] = {-1, -1};

    if (makeSocketPair("elect_brain_to_master_follower_convergence_creates_mothership_unix_pair", mothershipUnixPair) &&
        makeSocketPair("elect_brain_to_master_follower_convergence_creates_mothership_stream_pair", mothershipStreamPair) &&
        makeSocketPair("elect_brain_to_master_follower_convergence_creates_neuron_pair", neuronPair))
    {
      brain.mothershipUnixSocket.fd = mothershipUnixPair[0];
      brain.mothershipUnixSocket.isFixedFile = false;

      char followerSocketDirectoryTemplate[] = "/tmp/prodigy-brain-follower-master-XXXXXX";
      char *followerSocketDirectory = ::mkdtemp(followerSocketDirectoryTemplate);
      String followerSocketPath = {};
      int staleFollowerListenerFD = -1;
      suite.expect(followerSocketDirectory != nullptr,
                   "elect_brain_to_master_follower_convergence_creates_stale_unix_socket_dir");
      if (followerSocketDirectory != nullptr)
      {
        followerSocketPath.assign(followerSocketDirectory);
        followerSocketPath.append("/mothership.sock"_ctv);
        suite.expect(createUnixListener(followerSocketPath, staleFollowerListenerFD),
                     "elect_brain_to_master_follower_convergence_creates_stale_unix_socket_path");
        suite.expect(::access(followerSocketPath.c_str(), F_OK) == 0,
                     "elect_brain_to_master_follower_convergence_stale_unix_socket_path_exists_before");
        brain.mothershipUnixSocketPath.assign(followerSocketPath);
      }

      Mothership *staleMothership = new Mothership();
      staleMothership->fd = mothershipStreamPair[0];
      staleMothership->isFixedFile = false;
      staleMothership->closeAfterSendDrain = true;
      brain.testRegisterActiveMothership(staleMothership);

      Machine machine = {};
      machine.neuron.machine = &machine;
      machine.neuron.fd = neuronPair[0];
      machine.neuron.isFixedFile = false;
      machine.neuron.connected = true;
      machine.neuron.reconnectAfterClose = true;
      machine.neuron.nConnectionAttempts = 4;
      machine.neuron.nAttemptsBudget = 9;
      brain.neurons.insert(&machine.neuron);

      BrainView *peer = makePeer(uint128_t(0x300), 20, IPAddress("10.0.0.12", false).v4);
      brain.testElectBrainToMaster(peer);

      suite.expect(peer->isMasterBrain, "elect_brain_to_master_follower_convergence_marks_peer_master");
      suite.expect(brain.noMasterYet == false, "elect_brain_to_master_follower_convergence_clears_no_master_flag");
      suite.expect(brain.pendingDesignatedMasterPeerKey == 0, "elect_brain_to_master_follower_convergence_clears_pending_designated_master");
      suite.expect(brain.hasCompletedInitialMasterElection, "elect_brain_to_master_follower_convergence_marks_initial_election_complete");
      suite.expect(brain.persistCalls == 1, "elect_brain_to_master_follower_convergence_persists");
      suite.expect(Ring::socketIsClosing(&brain.mothershipUnixSocket), "elect_brain_to_master_follower_convergence_closes_mothership_unix_listener");
      if (followerSocketPath.size() > 0)
      {
        suite.expect(::access(followerSocketPath.c_str(), F_OK) == 0,
                     "elect_brain_to_master_follower_convergence_preserves_unowned_unix_socket_path");
      }
      suite.expect(Ring::socketIsClosing(staleMothership), "elect_brain_to_master_follower_convergence_closes_active_mothership_stream");
      suite.expect(staleMothership->closeAfterSendDrain == false, "elect_brain_to_master_follower_convergence_disables_mothership_drain_close");
      suite.expect(brain.mothership == nullptr, "elect_brain_to_master_follower_convergence_clears_active_mothership_stream");
      suite.expect(brain.closingMotherships.contains(staleMothership), "elect_brain_to_master_follower_convergence_tracks_retired_mothership_stream");
      suite.expect(machine.neuron.reconnectAfterClose == false, "elect_brain_to_master_follower_convergence_disarms_neuron_reconnect");
      suite.expect(machine.neuron.nConnectionAttempts == 0, "elect_brain_to_master_follower_convergence_resets_neuron_attempts");
      suite.expect(machine.neuron.nAttemptsBudget == 0, "elect_brain_to_master_follower_convergence_resets_neuron_budget");
      suite.expect(machine.neuron.connected == false, "elect_brain_to_master_follower_convergence_marks_neuron_disconnected");
      suite.expect(Ring::socketIsClosing(&machine.neuron), "elect_brain_to_master_follower_convergence_closes_neuron_control_stream");

      brain.neurons.erase(&machine.neuron);
      brain.closingMotherships.erase(staleMothership);
      delete staleMothership;
      delete peer;
      if (staleFollowerListenerFD >= 0)
      {
        ::close(staleFollowerListenerFD);
      }
      if (followerSocketPath.size() > 0)
      {
        ::unlink(followerSocketPath.c_str());
      }
      if (followerSocketDirectory != nullptr)
      {
        ::rmdir(followerSocketDirectory);
      }
    }

    for (int *fds : {mothershipUnixPair, mothershipStreamPair, neuronPair})
    {
      if (fds[0] >= 0)
      {
        ::close(fds[0]);
      }

      if (fds[1] >= 0)
      {
        ::close(fds[1]);
      }
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.pendingDesignatedMasterPeerKey = uint128_t(0x666);

    Machine machine = {};
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.nConnectionAttempts = 5;
    machine.neuron.nAttemptsBudget = 11;
    brain.neurons.insert(&machine.neuron);

    BrainView *peer = makePeer(uint128_t(0x301), 21, IPAddress("10.0.0.13", false).v4);
    brain.testElectBrainToMaster(peer);

    suite.expect(brain.weAreMaster == false, "elect_brain_to_master_master_handoff_clears_local_master_flag");
    suite.expect(peer->isMasterBrain, "elect_brain_to_master_master_handoff_marks_peer_master");
    suite.expect(brain.noMasterYet == false, "elect_brain_to_master_master_handoff_clears_no_master_flag_after_handoff");
    suite.expect(brain.pendingDesignatedMasterPeerKey == 0, "elect_brain_to_master_master_handoff_clears_pending_designated_master");
    suite.expect(machine.neuron.reconnectAfterClose == false, "elect_brain_to_master_master_handoff_disarms_neuron_reconnect");
    suite.expect(machine.neuron.nConnectionAttempts == 0, "elect_brain_to_master_master_handoff_resets_neuron_attempts");
    suite.expect(machine.neuron.nAttemptsBudget == 0, "elect_brain_to_master_master_handoff_resets_neuron_budget");
    suite.expect(machine.neuron.connected == false, "elect_brain_to_master_master_handoff_marks_neuron_disconnected");
    suite.expect(brain.persistCalls == 1, "elect_brain_to_master_master_handoff_persists");

    brain.neurons.erase(&machine.neuron);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x300), 20, IPAddress("10.0.0.12", false).v4);
    brain.testElectBrainToMaster(peer);

    suite.expect(peer->isMasterBrain, "elect_brain_to_master_marks_peer_master");
    suite.expect(brain.noMasterYet == false, "elect_brain_to_master_clears_no_master_flag");
    suite.expect(brain.persistCalls == 1, "elect_brain_to_master_persists");

    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    BrainView *peer = makePeer(uint128_t(0x302), 23, IPAddress("10.0.0.14", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 42;
    brain.brains.insert(peer);

    // A full writer must leave the follower's live ownership and control path
    // untouched. Repeated registration observes the same immutable peer but
    // must not create another pending election or consume another admission.
    brain.updateSelfPersistenceBackpressureResponses = 2;
    brain.testElectBrainToMaster(peer);
    brain.testElectBrainToMaster(peer);
    suite.expect(brain.noMasterYet && !peer->isMasterBrain && brain.persistCalls == 0 &&
                     brain.testPeerMasterElectionPersistenceRetryPending() &&
                     brain.updateSelfPersistenceBackpressureResponses == 1,
                 "elect_peer_master_backpressure_coalesces_without_mutating_election");

    // The existing heartbeat owns the retry. Its first turn remains
    // backpressured; the next accepted turn persists and only then publishes
    // the peer-master identity through the normal durable receipt path.
    brain.runBrainPeerHeartbeatTick();
    suite.expect(brain.noMasterYet && !peer->isMasterBrain && brain.persistCalls == 0 &&
                     brain.testPeerMasterElectionPersistenceRetryPending(),
                 "elect_peer_master_backpressure_heartbeat_retains_one_retry");
    brain.runBrainPeerHeartbeatTick();
    suite.expect(!brain.noMasterYet && peer->isMasterBrain && brain.persistCalls == 1 &&
                     !brain.testPeerMasterElectionPersistenceRetryPending() &&
                     !brain.peerMasterIdentityPublicationPending,
                 "elect_peer_master_backpressure_heartbeat_persists_before_publication");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.pendingDesignatedMasterPeerKey = uint128_t(IPAddress("10.0.0.12", false).v4);

    BrainView *peer = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 39;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(7),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "registration_pending_designated_master_elects_peer");
    suite.expect(brain.noMasterYet == false, "registration_pending_designated_master_clears_no_master_flag");
    suite.expect(brain.persistCalls == 1, "registration_pending_designated_master_persists_peer_election");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.updateSelfState = TestBrain::UpdateSelfState::waitingForFollowerReboots;
    brain.pendingDesignatedMasterPeerKey = uint128_t(IPAddress("10.0.0.12", false).v4);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 40;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(8),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "registration_update_self_waiting_follower_reboots_elects_designated_peer");
    suite.expect(brain.updateSelfState == TestBrain::UpdateSelfState::waitingForFollowerReboots, "registration_update_self_waiting_follower_reboots_keeps_state");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x060), 21, IPAddress("10.0.0.13", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 46;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(buffer, BrainTopic::peerHeartbeat, false, uint64_t(7));
    brain.testBrainHandler(peer, message);

    Message *queued = (peer->wBuffer.size() > 0 ? reinterpret_cast<Message *>(peer->wBuffer.data()) : nullptr);
    uint8_t *queuedArgs = (queued ? queued->args : nullptr);
    bool echoedResponse = false;
    uint64_t echoedNonce = 0;
    bool parsedEchoedNonce = (queuedArgs && Message::extractArg<ArgumentNature::fixed>(queuedArgs, echoedResponse) && Message::extractArg<ArgumentNature::fixed>(queuedArgs, echoedNonce));
    suite.expect(peer->lastReceiveMs > 0, "peer_heartbeat_request_updates_last_receive");
    suite.expect(queued != nullptr && BrainTopic(queued->topic) == BrainTopic::peerHeartbeat, "peer_heartbeat_request_queues_response");
    suite.expect(parsedEchoedNonce && echoedResponse && echoedNonce == 7, "peer_heartbeat_request_preserves_nonce");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x0601), 211, IPAddress("10.0.0.23", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 461;
    peer->lastHeartbeatSentNonce = 11;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(buffer, BrainTopic::peerHeartbeat, true, uint64_t(11));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->lastHeartbeatAckNonce == 11, "peer_heartbeat_response_updates_ack_nonce");
    suite.expect(peer->lastHeartbeatAckMs > 0, "peer_heartbeat_response_updates_ack_time");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.brainPeerHeartbeatIntervalMs = 1000;
    brain.brainPeerHeartbeatTimeoutMs = 1;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peerA = makePeer(uint128_t(0x0607), 217, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    peerA->connected = true;
    int peerAFD = -1;

    BrainView *peerB = makePeer(uint128_t(0x0608), 218, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    peerB->connected = true;
    int peerBFD = -1;

    bool installedA = installBrainPeerSocket(brain, *peerA, peerAFD);
    bool installedB = installBrainPeerSocket(brain, *peerB, peerBFD);
    suite.expect(installedA && installedB, "master_heartbeat_majority_loss_installs_peer_sockets");
    if (installedA && installedB)
    {
      brain.brains.insert(peerA);
      brain.brains.insert(peerB);
      peerA->noteTransportActivated();
      peerB->noteTransportActivated();
      peerA->lastHeartbeatAckMs = Time::msSinceBoot() - 10;
      peerA->lastReceiveMs = peerA->lastHeartbeatAckMs;
      peerA->lastHeartbeatSendMs = peerA->lastHeartbeatAckMs;
      peerA->lastHeartbeatSentNonce = 2;
      peerA->lastHeartbeatAckNonce = 1;
      peerB->lastHeartbeatAckMs = Time::msSinceBoot() - 10;
      peerB->lastReceiveMs = peerB->lastHeartbeatAckMs;
      peerB->lastHeartbeatSendMs = peerB->lastHeartbeatAckMs;
      peerB->lastHeartbeatSentNonce = 2;
      peerB->lastHeartbeatAckNonce = 1;

      brain.testRunBrainPeerHeartbeatTick();

      suite.expect(peerA->quarantined, "master_heartbeat_majority_loss_quarantines_first_stale_peer");
      suite.expect(peerB->quarantined, "master_heartbeat_majority_loss_quarantines_second_stale_peer");
      suite.expect(Ring::socketIsClosing(peerA), "master_heartbeat_majority_loss_closes_first_stale_peer");
      suite.expect(Ring::socketIsClosing(peerB), "master_heartbeat_majority_loss_closes_second_stale_peer");
      suite.expect(brain.weAreMaster == false, "master_heartbeat_majority_loss_forfeits_master");
      suite.expect(brain.noMasterYet, "master_heartbeat_majority_loss_returns_to_no_master");

      cleanupBrainPeerSocket(*peerA, peerAFD);
      cleanupBrainPeerSocket(*peerB, peerBFD);
    }
    else
    {
      if (installedA)
      {
        cleanupBrainPeerSocket(*peerA, peerAFD);
      }
      if (installedB)
      {
        cleanupBrainPeerSocket(*peerB, peerBFD);
      }
    }

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;
    brain.brainPeerHeartbeatTimeoutMs = 1234;

    BrainView *peer = makePeer(uint128_t(0x0602), 212, IPAddress("10.0.0.24", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "master_liveness_registration_installs_socket");
    if (installed)
    {
      brain.brains.insert(peer);

      String buffer = {};
      Message *message = buildBrainMessage(
          buffer,
          BrainTopic::registration,
          peer->uuid,
          peer->boottimens,
          uint64_t(3),
          peer->uuid);
      brain.testBrainHandler(peer, message);

      TimeoutPacket *waiter = brain.testGetBrainLivenessWaiter(peer);
      suite.expect(waiter != nullptr, "master_liveness_registration_arms_waiter");
      suite.expect(waiter != nullptr && waiter->timeoutMs() == 1234, "master_liveness_registration_uses_heartbeat_timeout");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testCancelBrainLivenessWaiter(peer, "unit-cleanup");
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x0606), 216, IPAddress("10.0.0.28", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_recv_partial_frame_liveness_installs_socket");
    if (installed)
    {
      brain.brains.insert(peer);
      peer->pendingRecv = true;
      peer->lastReceiveMs = Time::msSinceBoot() - 1000;
      int64_t oldLastReceiveMs = peer->lastReceiveMs;

      String frame = {};
      Message::construct(frame, BrainTopic::peerHeartbeat, false, uint64_t(99));
      memcpy(peer->rBuffer.pTail(), frame.data(), sizeof(uint32_t));
      peer->connected = false;

      brain.testRecvHandler(peer, int(sizeof(uint32_t)));

      suite.expect(peer->lastReceiveMs > oldLastReceiveMs, "brain_recv_partial_frame_liveness_updates_last_receive_without_complete_message");
      suite.expect(peer->rBuffer.outstandingBytes() == sizeof(uint32_t), "brain_recv_partial_frame_liveness_preserves_partial_frame");
      suite.expect(peer->pendingRecv == false, "brain_recv_partial_frame_liveness_does_not_leave_pending_recv");
      suite.expect(Ring::socketIsClosing(peer) == false, "brain_recv_partial_frame_liveness_keeps_peer_open");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;
    brain.brainPeerHeartbeatTimeoutMs = 2000;

    BrainView *peer = makePeer(uint128_t(0x0603), 213, IPAddress("10.0.0.25", false).v4);
    peer->existingMasterUUID = peer->uuid;
    peer->connected = true;
    peer->lastHeartbeatSentNonce = 71;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "master_liveness_message_refresh_installs_socket");
    if (installed)
    {
      brain.brains.insert(peer);
      brain.testRefreshMasterPeerLivenessWaiter(peer, "first");
      TimeoutPacket *firstWaiter = brain.testGetBrainLivenessWaiter(peer);

      String requestBuffer = {};
      Message *request = buildBrainMessage(requestBuffer, BrainTopic::peerHeartbeat, false, uint64_t(70));
      brain.testBrainHandler(peer, request);
      suite.expect(brain.testGetBrainLivenessWaiter(peer) == firstWaiter, "master_liveness_message_refresh_ignores_heartbeat_request");

      String buffer = {};
      Message *message = buildBrainMessage(buffer, BrainTopic::peerHeartbeat, true, uint64_t(71));
      brain.testBrainHandler(peer, message);

      TimeoutPacket *refreshedWaiter = brain.testGetBrainLivenessWaiter(peer);
      suite.expect(firstWaiter != nullptr, "master_liveness_message_refresh_fixture_arms_waiter");
      suite.expect(refreshedWaiter != nullptr, "master_liveness_message_refresh_keeps_waiter");
      suite.expect(refreshedWaiter != firstWaiter, "master_liveness_message_refresh_replaces_waiter");
      suite.expect(firstWaiter != nullptr && firstWaiter->flags == uint64_t(BrainTimeoutFlags::canceled), "master_liveness_message_refresh_cancels_old_waiter");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testCancelBrainLivenessWaiter(peer, "unit-cleanup");
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;
    brain.brainPeerHeartbeatTimeoutMs = 2000;

    BrainView *peer = makePeer(uint128_t(0x0604), 214, IPAddress("10.0.0.26", false).v4);
    peer->existingMasterUUID = peer->uuid;
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "master_liveness_timeout_installs_socket");
    if (installed)
    {
      brain.brains.insert(peer);
      peer->noteTransportActivated();
      brain.testRefreshMasterPeerLivenessWaiter(peer, "timeout-fixture");
      TimeoutPacket *waiter = brain.testGetBrainLivenessWaiter(peer);
      suite.expect(waiter != nullptr, "master_liveness_timeout_fixture_arms_waiter");
      if (waiter != nullptr)
      {
        brain.testDispatchTimeout(waiter);
      }

      suite.expect(brain.testHasBrainLivenessWaiter(peer) == false, "master_liveness_timeout_clears_waiter");
      suite.expect(peer->confirmedMissingTransportEpoch == peer->transportEpoch, "master_liveness_timeout_marks_confirmed_missing_epoch");
      suite.expect(peer->queuedCloseTransportEpoch == peer->transportEpoch, "master_liveness_timeout_queues_close_for_current_master");
      suite.expect(Ring::socketIsClosing(peer), "master_liveness_timeout_marks_current_master_closing");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.noMasterYet = false;
    brain.brainPeerHeartbeatTimeoutMs = 2000;

    BrainView *peer = makePeer(uint128_t(0x0605), 215, IPAddress("10.0.0.27", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "master_liveness_non_master_timeout_installs_socket");
    if (installed)
    {
      brain.brains.insert(peer);
      peer->noteTransportActivated();

      TimeoutPacket *waiter = brain.testInsertBrainLivenessWaiter(peer);
      brain.testDispatchTimeout(waiter);

      suite.expect(brain.testHasBrainLivenessWaiter(peer) == false, "master_liveness_non_master_timeout_clears_waiter");
      suite.expect(peer->confirmedMissingTransportEpoch == 0, "master_liveness_non_master_timeout_keeps_confirmed_missing_clear");
      suite.expect(Ring::socketIsClosing(peer) == false, "master_liveness_non_master_timeout_keeps_peer_open");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainPeerHeartbeatIntervalMs = 1;
    brain.brainPeerHeartbeatTimeoutMs = 1000;

    BrainView *peer = makePeer(uint128_t(0x061), 22, IPAddress("10.0.0.14", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_installs_socket");
    if (installed)
    {
      peer->lastReceiveMs = Time::msSinceBoot();
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      Message *queued = (peer->wBuffer.size() > 0 ? reinterpret_cast<Message *>(peer->wBuffer.data()) : nullptr);
      uint8_t *queuedArgs = (queued ? queued->args : nullptr);
      bool queuedResponse = true;
      uint64_t queuedNonce = 0;
      bool parsedQueuedNonce = (queuedArgs && Message::extractArg<ArgumentNature::fixed>(queuedArgs, queuedResponse) && Message::extractArg<ArgumentNature::fixed>(queuedArgs, queuedNonce));
      suite.expect(peer->lastHeartbeatSendMs > 0, "brain_peer_heartbeat_tick_records_send_time");
      suite.expect(peer->lastHeartbeatSentNonce == 1, "brain_peer_heartbeat_tick_records_sent_nonce");
      suite.expect(queued != nullptr && BrainTopic(queued->topic) == BrainTopic::peerHeartbeat, "brain_peer_heartbeat_tick_queues_ping");
      suite.expect(queued != nullptr && queued->isEcho() == false, "brain_peer_heartbeat_tick_queues_request_payload");
      suite.expect(parsedQueuedNonce && queuedResponse == false && queuedNonce == 1, "brain_peer_heartbeat_tick_queues_nonce");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.boottimens = 10;
    brain.version = 77;
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = uint128_t(0x7000);
    brain.localBrainPeerAddress = IPAddress("127.0.0.20", false);
    brain.localBrainPeerAddressText = "127.0.0.20"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"127.0.0.20"_ctv, 32});
    brain.brainPeerHeartbeatIntervalMs = 1;
    brain.brainPeerHeartbeatTimeoutMs = 1000;

    BrainView *peer = makePeer(uint128_t(0x0612), 222, IPAddress("127.0.0.18", false).v4, "127.0.0.18");
    peer->connected = false;
    peer->isFixedFile = false;
    peer->fd = -1;
    brain.brains.insert(peer);

    brain.runBrainPeerHeartbeatTick();

    suite.expect(peer->reconnectAfterClose, "brain_peer_heartbeat_tick_master_arms_force_reconnect_until_ack_when_peer_inactive_arms_reconnect");
    suite.expect(peer->forceConnectorOwnershipUntilMasterAck, "brain_peer_heartbeat_tick_master_arms_force_reconnect_until_ack_when_peer_inactive_keeps_connector_ownership");

    if (peer->isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(peer);
    }
    else if (peer->fd >= 0)
    {
      ::close(peer->fd);
    }
    peer->fd = -1;
    peer->isFixedFile = false;

    brain.brains.erase(peer);
    delete peer;
    neuron.uuid = savedNeuronUUID;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.boottimens = 10;
    brain.version = 77;
    brain.brainPeerHeartbeatIntervalMs = 1;
    brain.brainPeerHeartbeatTimeoutMs = 1000;

    BrainView *peer = makePeer(uint128_t(0x0611), 221, IPAddress("10.0.0.18", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_master_installs_socket");
    if (installed)
    {
      peer->lastReceiveMs = Time::msSinceBoot();
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      bool sawRegistration = false;
      bool sawHeartbeat = false;
      uint128_t registrationUUID = 0;
      uint128_t advertisedMasterUUID = 0;
      forEachMessageInBuffer(peer->wBuffer, [&](Message *message) {
        if (BrainTopic(message->topic) == BrainTopic::registration)
        {
          uint8_t *args = message->args;
          int64_t echoedBoottimens = 0;
          uint64_t echoedVersion = 0;
          (void)Message::extractArg<ArgumentNature::fixed>(args, registrationUUID);
          (void)Message::extractArg<ArgumentNature::fixed>(args, echoedBoottimens);
          (void)Message::extractArg<ArgumentNature::fixed>(args, echoedVersion);
          (void)Message::extractArg<ArgumentNature::fixed>(args, advertisedMasterUUID);
          sawRegistration = true;
        }
        else if (BrainTopic(message->topic) == BrainTopic::peerHeartbeat)
        {
          sawHeartbeat = true;
        }
      });

      suite.expect(sawRegistration, "brain_peer_heartbeat_tick_master_advertises_registration_until_ack");
      suite.expect(registrationUUID == neuron.uuid, "brain_peer_heartbeat_tick_master_advertises_self_uuid");
      suite.expect(advertisedMasterUUID == neuron.uuid, "brain_peer_heartbeat_tick_master_advertises_self_master_uuid");
      suite.expect(peer->lastMasterRegistrationAdvertiseMs > 0, "brain_peer_heartbeat_tick_master_records_registration_advertise_time");
      suite.expect(sawHeartbeat, "brain_peer_heartbeat_tick_master_still_queues_heartbeat");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainPeerHeartbeatIntervalMs = 1000;
    brain.brainPeerHeartbeatTimeoutMs = 1;

    BrainView *peer = makePeer(uint128_t(0x062), 23, IPAddress("10.0.0.15", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_stale_peer_installs_socket");
    if (installed)
    {
      peer->noteTransportActivated();
      peer->lastHeartbeatAckMs = Time::msSinceBoot() - 10;
      peer->lastReceiveMs = Time::msSinceBoot() - 10;
      peer->lastHeartbeatSendMs = peer->lastHeartbeatAckMs;
      peer->lastHeartbeatSentNonce = 2;
      peer->lastHeartbeatAckNonce = 1;
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      suite.expect(peer->confirmedMissingTransportEpoch == peer->transportEpoch, "brain_peer_heartbeat_tick_marks_stale_peer_confirmed_missing_epoch");
      suite.expect(peer->queuedCloseTransportEpoch == peer->transportEpoch, "brain_peer_heartbeat_tick_queues_close_for_stale_peer");
      suite.expect(Ring::socketIsClosing(peer), "brain_peer_heartbeat_tick_marks_stale_peer_closing");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainPeerHeartbeatIntervalMs = 1000;
    brain.brainPeerHeartbeatTimeoutMs = 1;

    BrainView *peer = makePeer(uint128_t(0x0621), 231, IPAddress("10.0.0.16", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_last_receive_stale_peer_installs_socket");
    if (installed)
    {
      peer->noteTransportActivated();
      peer->lastHeartbeatAckMs = 0;
      peer->lastReceiveMs = Time::msSinceBoot() - 10;
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      suite.expect(peer->confirmedMissingTransportEpoch == 0, "brain_peer_heartbeat_tick_probes_stale_peer_without_outstanding_heartbeat");
      suite.expect(peer->queuedCloseTransportEpoch == 0, "brain_peer_heartbeat_tick_does_not_close_before_probe_ack_deadline");
      suite.expect(Ring::socketIsClosing(peer) == false, "brain_peer_heartbeat_tick_keeps_unprobed_stale_peer_open");
      suite.expect(peer->lastHeartbeatSentNonce == 1, "brain_peer_heartbeat_tick_sends_first_probe_to_unprobed_stale_peer");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainPeerHeartbeatIntervalMs = 1000;
    brain.brainPeerHeartbeatTimeoutMs = 1;

    BrainView *peer = makePeer(uint128_t(0x0622), 232, IPAddress("10.0.0.17", false).v4);
    peer->connected = true;
    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_peer_heartbeat_tick_recent_receive_peer_installs_socket");
    if (installed)
    {
      peer->noteTransportActivated();
      peer->lastHeartbeatAckMs = Time::msSinceBoot() - 10;
      peer->lastReceiveMs = Time::msSinceBoot();
      brain.brains.insert(peer);

      brain.runBrainPeerHeartbeatTick();

      suite.expect(peer->confirmedMissingTransportEpoch == 0, "brain_peer_heartbeat_tick_recent_receive_without_ack_keeps_confirmed_missing_clear");
      suite.expect(peer->queuedCloseTransportEpoch == 0, "brain_peer_heartbeat_tick_recent_receive_without_ack_does_not_queue_close");
      suite.expect(Ring::socketIsClosing(peer) == false, "brain_peer_heartbeat_tick_recent_receive_without_ack_keeps_peer_open");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 2;
    brain.boottimens = 10;

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    brain.brains.insert(peer);
    int peerFD = -1;
    const bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "registration_without_designated_master_installs_socket");

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x050),
        int64_t(20),
        uint64_t(9),
        uint128_t(0));
    if (installed)
    {
      brain.testBrainHandler(peer, message);
    }

    suite.expect(peer->isMasterBrain, "registration_without_designated_master_derives_master");
    suite.expect(brain.noMasterYet == false, "registration_without_designated_master_clears_no_master_flag");
    bool sawReconcileState = false;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      sawReconcileState = sawReconcileState || BrainTopic(queued->topic) == BrainTopic::reconcileState;
    });
    suite.expect(peer->pendingSend && sawReconcileState,
                 "registration_without_designated_master_queues_reconcile_state");

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  withUniqueMothershipSocket("registration_consistent_self_master_claim_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.masterQuorumDegraded = true;

    brain.testSelfElectAsMaster("unit-test");

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 46;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(11),
        neuron.uuid);
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "registration_consistent_self_master_claim_keeps_self_master");
    suite.expect(brain.masterQuorumDegraded == false, "registration_consistent_self_master_claim_clears_quorum_degraded");
    suite.expect(brain.persistCalls == 1, "registration_consistent_self_master_claim_skips_extra_persist");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_consistent_self_master_claim_keeps_older_peer_unadmitted");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("registration_self_master_claim_echo_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.testSelfElectAsMaster("unit-test");

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 47;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(0),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    bool sawRegistration = false;
    uint128_t echoedMasterUUID = 0;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      if (BrainTopic(queued->topic) != BrainTopic::registration)
      {
        return;
      }

      uint8_t *args = queued->args;
      uint128_t echoedUUID = 0;
      int64_t echoedBoottimens = 0;
      uint64_t echoedVersion = 0;
      uint128_t queuedExistingMasterUUID = 0;
      if (Message::extractArg<ArgumentNature::fixed>(args, echoedUUID) && Message::extractArg<ArgumentNature::fixed>(args, echoedBoottimens) && Message::extractArg<ArgumentNature::fixed>(args, echoedVersion) && Message::extractArg<ArgumentNature::fixed>(args, queuedExistingMasterUUID))
      {
        sawRegistration = true;
        echoedMasterUUID = queuedExistingMasterUUID;
      }
    });

    suite.expect(sawRegistration, "registration_self_master_claim_echoes_registration");
    suite.expect(echoedMasterUUID == neuron.uuid, "registration_self_master_claim_echoes_self_master_uuid");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_self_master_claim_keeps_older_peer_unadmitted");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("registration_conflicting_self_master_claim_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.testSelfElectAsMaster("unit-test");
    brain.masterQuorumDegraded = true;

    BrainView *conflictingPeer = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    conflictingPeer->connected = true;
    conflictingPeer->isFixedFile = true;
    conflictingPeer->fslot = 47;
    conflictingPeer->existingMasterUUID = conflictingPeer->uuid;
    brain.brains.insert(conflictingPeer);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 48;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(12),
        neuron.uuid);
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "registration_conflicting_self_master_claim_keeps_self_master");
    suite.expect(brain.masterQuorumDegraded, "registration_conflicting_self_master_claim_preserves_quorum_degraded");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_conflicting_self_master_claim_keeps_older_peer_unadmitted");

    brain.brains.erase(conflictingPeer);
    brain.brains.erase(peer);
    delete conflictingPeer;
    delete peer;
  });

  // This invokes only the post-frontier action.  The production caller reaches
  // it after resolveAuthorityElectionFrontier has accepted authenticated,
  // durable peer evidence; the fixture ensures that winning that qualified
  // decision republishes one stable master identity to every live peer.
  withUniqueMothershipSocket("qualified_live_master_conflict_winner_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.brainConfig.clusterUUID = uint128_t(0x7403);
    brain.testSelfElectAsMaster("unit-test");

    BrainView *first = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    first->connected = true;
    first->isFixedFile = true;
    first->fslot = 47;
    first->existingMasterUUID = first->uuid;
    first->registrationFresh = true;
    BrainView *second = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    second->connected = true;
    second->isFixedFile = true;
    second->fslot = 48;
    second->existingMasterUUID = second->uuid;
    second->registrationFresh = true;
    brain.brains.insert(first);
    brain.brains.insert(second);

    const bool applied = brain.testApplyQualifiedLiveMasterConflictDecision(true);
    auto hasRegistration = [](String& buffer) {
      bool found = false;
      forEachMessageInBuffer(buffer, [&](Message *message) {
        found = found || BrainTopic(message->topic) == BrainTopic::registration;
      });
      return found;
    };
    suite.expect(applied && brain.weAreMaster && brain.noMasterYet == false,
                 "qualified_live_master_conflict_winner_retains_qualified_master");
    suite.expect(hasRegistration(first->wBuffer) && hasRegistration(second->wBuffer),
                 "qualified_live_master_conflict_winner_republishes_to_each_peer");

    brain.brains.erase(first);
    brain.brains.erase(second);
    delete first;
    delete second;
  });

  withUniqueMothershipSocket("registration_degraded_rejoin_single_self_claim_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.brainConfig.clusterUUID = uint128_t(0x7364);

    brain.testSelfElectAsMaster("unit-test");
    brain.masterQuorumDegraded = true;

    // A cold-rebooted follower can reconnect before it has learned the
    // incumbent's identity and temporarily advertise itself.  Its one vote is
    // not a quorum to displace the still-live master.
    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 49;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(12),
        uint128_t(0x200));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster,
                 "registration_degraded_rejoin_single_self_claim_keeps_incumbent_master");
    suite.expect(brain.testMothershipUnixListenerActive(),
                 "registration_degraded_rejoin_single_self_claim_keeps_control_listener_active");
    suite.expect(peer->isMasterBrain == false,
                 "registration_degraded_rejoin_single_self_claim_does_not_elect_rejoining_follower");
    suite.expect(brain.noMasterYet == false,
                 "registration_degraded_rejoin_single_self_claim_keeps_cluster_mastered");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("registration_majority_override_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.brainConfig.clusterUUID = uint128_t(0x7363);

    brain.testSelfElectAsMaster("unit-test");

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 47;
    candidate->existingMasterUUID = candidate->uuid;
    brain.brains.insert(candidate);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 48;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(12),
        uint128_t(0x300));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster == false, "registration_majority_override_relinquishes_self_master");
    suite.expect(candidate->isMasterBrain, "registration_majority_override_elects_reported_master_peer");
    suite.expect(brain.noMasterYet == false, "registration_majority_override_keeps_cluster_mastered");
    suite.expect(brain.persistCalls == 2, "registration_majority_override_persists_new_master");

    brain.brains.erase(candidate);
    brain.brains.erase(peer);
    delete candidate;
    delete peer;
  });

  withUniqueMothershipSocket("registration_majority_override_ignores_stale_candidate_claim_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.brainConfig.clusterUUID = uint128_t(0x7404);

    brain.testSelfElectAsMaster("unit-test");

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 51;
    candidate->existingMasterUUID = candidate->uuid;
    candidate->registrationFresh = false;
    brain.brains.insert(candidate);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 52;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(12),
        uint128_t(0x300));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "registration_majority_override_ignores_stale_candidate_claim_keeps_self_master");
    suite.expect(candidate->isMasterBrain == false, "registration_majority_override_ignores_stale_candidate_claim_does_not_elect_candidate");
    suite.expect(brain.persistCalls == 1, "registration_majority_override_ignores_stale_candidate_claim_skips_extra_persist");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_majority_override_ignores_stale_candidate_claim_keeps_older_peer_unadmitted");

    brain.brains.erase(candidate);
    brain.brains.erase(peer);
    delete candidate;
    delete peer;
  });

  withUniqueMothershipSocket("registration_non_majority_override_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 5;
    brain.brainConfig.clusterUUID = uint128_t(0x7445);

    brain.testSelfElectAsMaster("unit-test");

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 49;
    candidate->existingMasterUUID = candidate->uuid;
    brain.brains.insert(candidate);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 50;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(13),
        uint128_t(0x300));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "registration_non_majority_override_keeps_self_master");
    suite.expect(candidate->isMasterBrain == false, "registration_non_majority_override_does_not_elect_candidate");
    suite.expect(brain.persistCalls == 1, "registration_non_majority_override_skips_extra_persist");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_non_majority_override_keeps_older_peer_unadmitted");

    brain.brains.erase(candidate);
    brain.brains.erase(peer);
    delete candidate;
    delete peer;
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 44;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(10),
        uint128_t(0x200));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "registration_existing_master_claim_elects_peer");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.pendingDesignatedMasterPeerKey = uint128_t(IPAddress("10.0.0.12", false).v4);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 44;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(8),
        neuron.uuid);
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "registration_pending_designated_master_ignores_stale_self_claim");
    suite.expect(brain.weAreMaster == false, "registration_pending_designated_master_stale_self_claim_does_not_self_elect");
    suite.expect(brain.noMasterYet == false, "registration_pending_designated_master_stale_self_claim_clears_no_master");
    suite.expect(brain.pendingDesignatedMasterPeerKey == 0, "registration_pending_designated_master_stale_self_claim_clears_pending");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.updateSelfState = TestBrain::UpdateSelfState::waitingForRelinquishEchos;
    brain.pendingDesignatedMasterPeerKey = uint128_t(IPAddress("10.0.0.12", false).v4);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 40;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(8),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "registration_update_self_waiting_relinquish_echos_elects_designated_peer");
    suite.expect(brain.updateSelfState == TestBrain::UpdateSelfState::waitingForRelinquishEchos, "registration_update_self_waiting_relinquish_echos_keeps_state");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.pendingDesignatedMasterPeerKey = uint128_t(IPAddress("10.0.0.99", false).v4);

    BrainView *candidate = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.13", false).v4);
    candidate->connected = true;
    candidate->isFixedFile = true;
    candidate->fslot = 49;
    brain.brains.insert(candidate);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 50;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(13),
        uint128_t(0x300));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.noMasterYet, "registration_non_designated_master_claim_defers_election");
    suite.expect(candidate->isMasterBrain == false, "registration_non_designated_master_claim_keeps_candidate_unselected");
    suite.expect(brain.pendingDesignatedMasterPeerKey == uint128_t(IPAddress("10.0.0.99", false).v4), "registration_non_designated_master_claim_retains_pending_designation");
    suite.expect(brain.persistCalls == 0, "registration_non_designated_master_claim_skips_persist");

    brain.brains.erase(candidate);
    brain.brains.erase(peer);
    delete candidate;
    delete peer;
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.version = 12;

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 51;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(9),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.artifactIO == nullptr,
                 "registration_master_late_join_does_not_start_unadmitted_artifact_io");
    suite.expect(!queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_master_late_join_does_not_queue_bundle_or_transition");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 2;
    brain.boottimens = 10;
    brain.isMasterMissing = true;

    BrainView *peer = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 45;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainEcho(buffer, BrainTopic::masterMissing);
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "master_missing_agreement_derives_master");
    suite.expect(peer->wBuffer.size() > 0 && BrainTopic(reinterpret_cast<Message *>(peer->wBuffer.data())->topic) == BrainTopic::masterMissing, "master_missing_echo_queues_response");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 2;
    brain.boottimens = 10;
    brain.isMasterMissing = false;

    BrainView *peer = makePeer(uint128_t(0x050), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 52;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::masterMissing,
        uint8_t(1));
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterMissing, "master_missing_response_records_peer_vote");
    suite.expect(brain.noMasterYet, "master_missing_response_without_local_vote_does_not_force_election");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 40;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        uint8_t(1),
        peer->uuid);
    brain.testBrainHandler(peer, message);

    suite.expect(peer->isMasterBrain, "relinquish_status_designated_peer_elects_peer");
    suite.expect(brain.pendingDesignatedMasterPeerKey == 0, "relinquish_status_designated_peer_clears_pending_key_after_election");
    suite.expect(brain.persistCalls == 2, "relinquish_status_designated_peer_persists");

    brain.brains.erase(peer);
    delete peer;
  }

  withUniqueMothershipSocket("self_elect_master_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 1;
    brain.boottimens = 10;

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.weAreMaster, "self_elect_master_sets_master_flag");
    suite.expect(brain.noMasterYet == false, "self_elect_master_clears_no_master_flag");
    suite.expect(brain.hasCompletedInitialMasterElection, "self_elect_master_marks_initial_election_complete");
    suite.expect(brain.persistCalls == 1, "self_elect_master_persists_runtime_state");
  });

  withUniqueMothershipSocket("registration_pending_designated_master_self_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.pendingDesignatedMasterPeerKey = uint128_t(neuron.private4.v4);

    BrainView *peer = makePeer(uint128_t(0), 0, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 41;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::registration,
        uint128_t(0x200),
        int64_t(20),
        uint64_t(8),
        uint128_t(0));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "registration_pending_designated_master_elects_self");
    suite.expect(brain.persistCalls == 1, "registration_pending_designated_master_self_persists");
    suite.expect(brain.artifactIO == nullptr && !queuedBrainBundleUpdateOrTransition(peer->wBuffer),
                 "registration_pending_designated_master_keeps_older_peer_unadmitted");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("derive_master_brain_existing_master_self_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x7800);

    BrainView *peerA = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.11", false).v4);
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 34;
    peerA->existingMasterUUID = neuron.uuid;
    brain.brains.insert(peerA);

    BrainView *peerB = makePeer(uint128_t(0x300), 30, IPAddress("10.0.0.12", false).v4);
    peerB->connected = true;
    peerB->isFixedFile = true;
    peerB->fslot = 35;
    peerB->existingMasterUUID = neuron.uuid;
    brain.brains.insert(peerB);

    brain.testDeriveMasterBrain();

    suite.expect(brain.weAreMaster, "derive_master_brain_adopts_consistent_existing_master_self");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_existing_master_self_persists");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  });

  withUniqueMothershipSocket("derive_master_brain_failover_self_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x7900);
    brain.hasCompletedInitialMasterElection = true;

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 36;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain(false);

    suite.expect(brain.weAreMaster, "derive_master_brain_failover_self_elects_by_address_order");
    suite.expect(brain.persistCalls == 1, "derive_master_brain_failover_self_election_persists");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("derive_master_brain_rebooted_failover_majority_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    ProdigyPersistentMasterAuthorityPackage package = {};
    package.runtimeState.hasCompletedInitialMasterElection = true;
    brain.applyPersistentMasterAuthorityPackage(package);
    brain.brainConfig.clusterUUID = uint128_t(0x7a00);

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 42;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain();

    suite.expect(brain.hasCompletedInitialMasterElection, "derive_master_brain_rebooted_failover_restores_completed_initial_election");
    suite.expect(brain.weAreMaster, "derive_master_brain_rebooted_failover_self_elects_with_majority");
    suite.expect(brain.noMasterYet == false, "derive_master_brain_rebooted_failover_clears_no_master");
    suite.expect(brain.persistCalls == 1, "derive_master_brain_rebooted_failover_persists_self_election");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("derive_master_brain_single_brain_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 1;
    brain.boottimens = 10;

    brain.testDeriveMasterBrain();

    suite.expect(brain.weAreMaster, "derive_master_brain_single_brain_fallback_self_elects");
    suite.expect(brain.persistCalls == 2, "derive_master_brain_single_brain_fallback_persists");
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.pendingDesignatedMasterPeerKey = uint128_t(0x777);

    brain.testSelfElectAsMaster("already-master");

    suite.expect(brain.weAreMaster, "self_elect_as_master_already_master_preserves_master_flag");
    suite.expect(brain.noMasterYet == false, "self_elect_as_master_already_master_preserves_no_master_flag");
    suite.expect(brain.pendingDesignatedMasterPeerKey == uint128_t(0x777), "self_elect_as_master_already_master_preserves_pending_designated_master");
    suite.expect(brain.persistCalls == 0, "self_elect_as_master_already_master_skips_persist");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.pendingDesignatedMasterPeerKey = uint128_t(0x888);

    const char *previousSocketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    String previousSocketPathText = {};
    if (previousSocketPath != nullptr)
    {
      previousSocketPathText.assign(previousSocketPath);
    }

    String invalidSocketPath = {};
    unsigned long long invalidSocketSeed = ((unsigned long long)::getpid() << 32) | 0xabcULL;
    String invalidSocketSeedText = {};
    invalidSocketSeedText.snprintf<"{itoa}"_ctv>(invalidSocketSeed);
    invalidSocketPath.assign("/tmp/prodigy-self-elect-invalid-"_ctv);
    invalidSocketPath.append(invalidSocketSeedText);
    invalidSocketPath.append("/mothership.sock"_ctv);
    ::setenv("PRODIGY_MOTHERSHIP_SOCKET", invalidSocketPath.c_str(), 1);

    brain.testSelfElectAsMaster("unix-listener-fail");

    suite.expect(brain.weAreMaster == false, "self_elect_as_master_listener_failure_clears_master_flag");
    suite.expect(brain.noMasterYet, "self_elect_as_master_listener_failure_preserves_no_master_flag");
    suite.expect(brain.pendingDesignatedMasterPeerKey == uint128_t(0x888), "self_elect_as_master_listener_failure_preserves_pending_designated_master");
    suite.expect(brain.mothershipUnixAcceptArmed == false, "self_elect_as_master_listener_failure_leaves_unix_accept_disarmed");
    suite.expect(brain.testMothershipUnixListenerActive() == false, "self_elect_as_master_listener_failure_leaves_unix_listener_inactive");
    suite.expect(brain.persistCalls == 0, "self_elect_as_master_listener_failure_skips_persist");

    if (previousSocketPath != nullptr)
    {
      ::setenv("PRODIGY_MOTHERSHIP_SOCKET", previousSocketPathText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
    }
  }

  withUniqueMothershipSocket("self_elect_as_master_rearms_connector_peers_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;
    brain.localBrainPeerAddress = IPAddress("127.0.0.1", false);
    brain.localBrainPeerAddressText = "127.0.0.1"_ctv;
    brain.localBrainPeerAddresses.push_back(
        ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});
    int listenerFD = -1;
    suite.expect(createLoopbackBrainListener(listenerFD),
                 "self_elect_as_master_rearms_connector_peers_binds_loopback_brain_listener");

    BrainView *activeConnectorPeer = makePeer(uint128_t(0x210), 20, IPAddress("10.0.0.11", false).v4);
    activeConnectorPeer->weConnectToIt = true;
    activeConnectorPeer->connected = true;
    activeConnectorPeer->isFixedFile = true;
    activeConnectorPeer->fslot = 52;
    activeConnectorPeer->reconnectAfterClose = false;
    activeConnectorPeer->nConnectionAttempts = 3;
    activeConnectorPeer->nAttemptsBudget = 7;
    brain.brains.insert(activeConnectorPeer);

    BrainView *inactiveConnectorPeer = makePeer(uint128_t(0x220), 21, IPAddress("127.0.0.1", false).v4);
    inactiveConnectorPeer->weConnectToIt = true;
    inactiveConnectorPeer->connected = false;
    inactiveConnectorPeer->reconnectAfterClose = false;
    inactiveConnectorPeer->nConnectionAttempts = 6;
    inactiveConnectorPeer->nAttemptsBudget = 9;
    inactiveConnectorPeer->attemptDeadlineMs = 12'345;
    brain.brains.insert(inactiveConnectorPeer);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.weAreMaster, "self_elect_as_master_rearms_connector_peers_sets_master");
    suite.expect(activeConnectorPeer->fslot == 52, "self_elect_as_master_rearms_connector_peers_keeps_active_peer_socket");
    suite.expect(Ring::socketIsClosing(activeConnectorPeer) == false, "self_elect_as_master_rearms_connector_peers_keeps_active_peer_open");
    suite.expect(activeConnectorPeer->reconnectAfterClose == false, "self_elect_as_master_rearms_connector_peers_skips_active_peer_rearm");
    suite.expect(activeConnectorPeer->nConnectionAttempts == 3, "self_elect_as_master_rearms_connector_peers_preserves_active_peer_attempts");
    suite.expect(activeConnectorPeer->pendingSend || activeConnectorPeer->wBuffer.outstandingBytes() > 0, "self_elect_as_master_rearms_connector_peers_pushes_master_registration_over_active_peer");
    suite.expect(inactiveConnectorPeer->reconnectAfterClose, "self_elect_as_master_rearms_connector_peers_rearms_inactive_peer");
    suite.expect(inactiveConnectorPeer->nConnectionAttempts == 0, "self_elect_as_master_rearms_connector_peers_resets_inactive_peer_attempts");
    suite.expect(inactiveConnectorPeer->nAttemptsBudget == 9, "self_elect_as_master_rearms_connector_peers_preserves_inactive_peer_budget");
    suite.expect(inactiveConnectorPeer->attemptDeadlineMs == 12'345, "self_elect_as_master_rearms_connector_peers_preserves_inactive_peer_deadline");
    const bool inactivePeerRearmed = inactiveConnectorPeer->isFixedFile && inactiveConnectorPeer->fslot >= 0 &&
                                     inactiveConnectorPeer->daddrLen > 0;
    if (!inactivePeerRearmed)
    {
      reportBrainPeerReconnectState("self_elect_as_master_rearms_connector_peers", *inactiveConnectorPeer);
    }
    suite.expect(inactivePeerRearmed,
                 "self_elect_as_master_rearms_connector_peers_recreates_inactive_peer_socket");

    brain.brains.erase(activeConnectorPeer);
    brain.brains.erase(inactiveConnectorPeer);
    if (inactiveConnectorPeer->fd >= 0)
    {
      ::close(inactiveConnectorPeer->fd);
      inactiveConnectorPeer->fd = -1;
    }
    delete activeConnectorPeer;
    delete inactiveConnectorPeer;
    if (listenerFD >= 0)
    {
      ::close(listenerFD);
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_preserves_active_accepted_peer_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    BrainView *acceptedPeer = makePeer(uint128_t(0x230), 22, IPAddress("10.0.0.13", false).v4);
    acceptedPeer->weConnectToIt = false;
    acceptedPeer->connected = true;
    acceptedPeer->currentStreamAccepted = true;
    acceptedPeer->isFixedFile = true;
    acceptedPeer->fslot = 61;
    acceptedPeer->reconnectAfterClose = false;
    brain.brains.insert(acceptedPeer);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.weAreMaster, "self_elect_as_master_preserves_active_accepted_peer_sets_master");
    suite.expect(acceptedPeer->currentStreamAccepted, "self_elect_as_master_preserves_active_accepted_peer_keeps_accepted_flag");
    suite.expect(Ring::socketIsClosing(acceptedPeer) == false, "self_elect_as_master_preserves_active_accepted_peer_keeps_socket_open");
    suite.expect(acceptedPeer->reconnectAfterClose == false, "self_elect_as_master_preserves_active_accepted_peer_skips_forced_reconnect");
    suite.expect(acceptedPeer->forceConnectorOwnershipUntilMasterAck == false, "self_elect_as_master_preserves_active_accepted_peer_skips_force_connector_flag");
    suite.expect(acceptedPeer->pendingSend || acceptedPeer->wBuffer.outstandingBytes() > 0, "self_elect_as_master_preserves_active_accepted_peer_pushes_master_registration");

    brain.brains.erase(acceptedPeer);
    delete acceptedPeer;
  });

  withUniqueMothershipSocket("arm_mothership_unix_listener_preserves_live_existing_path", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "arm_mothership_unix_listener_preserves_live_existing_path_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    int existingListenerFD = -1;
    suite.expect(createUnixListener(String(socketPath), existingListenerFD),
                 "arm_mothership_unix_listener_preserves_live_existing_path_creates_existing_listener");
    if (existingListenerFD < 0)
    {
      return;
    }

    suite.expect(brain.testArmMothershipUnixListener() == false,
                 "arm_mothership_unix_listener_preserves_live_existing_path_defers_rebind");
    suite.expect(::access(socketPath, F_OK) == 0,
                 "arm_mothership_unix_listener_preserves_live_existing_path_keeps_socket_path");

    int probeFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    suite.expect(probeFD >= 0,
                 "arm_mothership_unix_listener_preserves_live_existing_path_creates_probe_socket");
    if (probeFD >= 0)
    {
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath);
      socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));
      suite.expect(::connect(probeFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) == 0,
                   "arm_mothership_unix_listener_preserves_live_existing_path_connects_existing_listener");
      ::close(probeFD);
    }

    ::close(existingListenerFD);
    ::unlink(socketPath);
  });

  withUniqueMothershipSocket("unlink_mothership_unix_socket_path_requires_local_ownership", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "unlink_mothership_unix_socket_path_requires_local_ownership_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    int existingListenerFD = -1;
    suite.expect(createUnixListener(String(socketPath), existingListenerFD),
                 "unlink_mothership_unix_socket_path_requires_local_ownership_creates_existing_listener");
    if (existingListenerFD < 0)
    {
      return;
    }

    brain.mothershipUnixSocketPath.assign(socketPath);
    suite.expect(brain.testMothershipUnixSocketPathOwnedByLocalListener() == false,
                 "unlink_mothership_unix_socket_path_requires_local_ownership_detects_unowned_path");

    brain.testUnlinkMothershipUnixSocketPath("unit-test");
    suite.expect(::access(socketPath, F_OK) == 0,
                 "unlink_mothership_unix_socket_path_requires_local_ownership_preserves_unowned_path");

    int probeFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    suite.expect(probeFD >= 0,
                 "unlink_mothership_unix_socket_path_requires_local_ownership_creates_probe_socket");
    if (probeFD >= 0)
    {
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath);
      socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));
      suite.expect(::connect(probeFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) == 0,
                   "unlink_mothership_unix_socket_path_requires_local_ownership_preserves_live_listener");
      ::close(probeFD);
    }

    brain.testUnlinkMothershipUnixSocketPath("unit-test-force", false);
    suite.expect(::access(socketPath, F_OK) != 0,
                 "unlink_mothership_unix_socket_path_requires_local_ownership_allows_forced_unlink");

    ::close(existingListenerFD);
    ::unlink(socketPath);
  });

  withUniqueMothershipSocket("unlink_mothership_unix_socket_path_unlinks_owned_listener", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "unlink_mothership_unix_socket_path_unlinks_owned_listener_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    suite.expect(brain.testArmMothershipUnixListener(),
                 "unlink_mothership_unix_socket_path_unlinks_owned_listener_arms_listener");
    suite.expect(brain.testMothershipUnixSocketPathOwnedByLocalListener(),
                 "unlink_mothership_unix_socket_path_unlinks_owned_listener_detects_owned_path");

    brain.testUnlinkMothershipUnixSocketPath("unit-test");
    suite.expect(::access(socketPath, F_OK) != 0,
                 "unlink_mothership_unix_socket_path_unlinks_owned_listener_removes_path");

    if (brain.mothershipUnixSocket.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&brain.mothershipUnixSocket);
    }
    if (brain.mothershipUnixSocket.fd >= 0)
    {
      ::close(brain.mothershipUnixSocket.fd);
      brain.mothershipUnixSocket.fd = -1;
    }
    brain.mothershipUnixSocket.fslot = -1;
    brain.mothershipUnixSocket.isFixedFile = false;
  });

  withUniqueMothershipSocket("self_elect_as_master_failover_replaces_live_listener_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "self_elect_as_master_failover_replaces_live_listener_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    int existingListenerFD = -1;
    suite.expect(createUnixListener(String(socketPath), existingListenerFD),
                 "self_elect_as_master_failover_replaces_live_listener_creates_existing_listener");
    if (existingListenerFD < 0)
    {
      return;
    }

    brain.testSelfElectAsMaster("unit-test-failover", true);

    suite.expect(brain.weAreMaster, "self_elect_as_master_failover_replaces_live_listener_sets_master");
    suite.expect(::access(socketPath, F_OK) == 0,
                 "self_elect_as_master_failover_replaces_live_listener_keeps_socket_path");

    int probeFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    suite.expect(probeFD >= 0,
                 "self_elect_as_master_failover_replaces_live_listener_creates_probe_socket");
    if (probeFD >= 0)
    {
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath);
      socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));
      suite.expect(::connect(probeFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) == 0,
                   "self_elect_as_master_failover_replaces_live_listener_connects_new_listener");
      ::close(probeFD);
    }

    ::close(existingListenerFD);
    ::unlink(socketPath);
  });

  withUniqueMothershipSocket("self_elect_as_master_preserves_active_machine_neuron_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;
    brain.overrideNeuronControlInstallFromBrain = true;
    brain.forcedNeuronControlInstallFromBrain = true;

    Machine machine = {};
    machine.uuid = uint128_t(0x901);
    machine.privateAddress = "10.0.0.21"_ctv;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = false;
    machine.neuron.nConnectionAttempts = 5;
    machine.neuron.nAttemptsBudget = 8;
    brain.machines.insert(&machine);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "self_elect_as_master_preserves_active_machine_neuron_installs_socket");
    if (installed)
    {
      const int preservedFslot = machine.neuron.fslot;
      brain.testSelfElectAsMaster("unit-test");

      suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_preserves_active_machine_neuron_registers_neuron");
      suite.expect(machine.neuron.isFixedFile, "self_elect_as_master_preserves_active_machine_neuron_keeps_fixed_file");
      suite.expect(machine.neuron.fslot == preservedFslot, "self_elect_as_master_preserves_active_machine_neuron_keeps_fixed_file_slot");
      suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_preserves_active_machine_neuron_sets_reconnect_flag");
      suite.expect(machine.neuron.nConnectionAttempts == 0, "self_elect_as_master_preserves_active_machine_neuron_resets_attempts");
      suite.expect(machine.neuron.nAttemptsBudget == 0, "self_elect_as_master_preserves_active_machine_neuron_resets_budget");
      suite.expect(brain.neuronControlInstallFromBrainCalls == 0, "self_elect_as_master_preserves_active_machine_neuron_skips_reinstall");
    }

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
    if (machine.neuron.isFixedFile == false && machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_preserves_connect_pending_machine_neuron_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;
    brain.overrideNeuronControlInstallFromBrain = true;
    brain.forcedNeuronControlInstallFromBrain = true;

    Machine machine = {};
    machine.uuid = uint128_t(0x90101);
    machine.privateAddress = "10.0.0.210"_ctv;
    machine.neuron.machine = &machine;
    machine.neuron.connected = false;
    machine.neuron.hadSuccessfulConnection = false;
    machine.neuron.pendingConnect = true;
    machine.neuron.reconnectAfterClose = false;
    machine.neuron.nConnectionAttempts = 5;
    machine.neuron.nAttemptsBudget = 8;
    machine.neuron.attemptDeadlineMs = Time::now<TimeResolution::ms>() + 1000;
    brain.machines.insert(&machine);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "self_elect_as_master_preserves_connect_pending_machine_neuron_installs_socket");
    if (installed)
    {
      const int preservedFslot = machine.neuron.fslot;
      const int64_t preservedDeadlineMs = machine.neuron.attemptDeadlineMs;
      brain.testSelfElectAsMaster("unit-test");

      suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_preserves_connect_pending_machine_neuron_registers_neuron");
      suite.expect(machine.neuron.isFixedFile, "self_elect_as_master_preserves_connect_pending_machine_neuron_keeps_fixed_file");
      suite.expect(machine.neuron.fslot == preservedFslot, "self_elect_as_master_preserves_connect_pending_machine_neuron_keeps_fixed_file_slot");
      suite.expect(machine.neuron.pendingConnect, "self_elect_as_master_preserves_connect_pending_machine_neuron_keeps_connect_pending");
      suite.expect(machine.neuron.attemptDeadlineMs == preservedDeadlineMs, "self_elect_as_master_preserves_connect_pending_machine_neuron_keeps_attempt_deadline");
      suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_preserves_connect_pending_machine_neuron_sets_reconnect_flag");
      suite.expect(machine.neuron.nConnectionAttempts == 0, "self_elect_as_master_preserves_connect_pending_machine_neuron_resets_attempts");
      suite.expect(machine.neuron.nAttemptsBudget == 0, "self_elect_as_master_preserves_connect_pending_machine_neuron_resets_budget");
      suite.expect(brain.neuronControlInstallFromBrainCalls == 0, "self_elect_as_master_preserves_connect_pending_machine_neuron_skips_reinstall");
    }

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
    if (machine.neuron.isFixedFile == false && machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_rebuilds_disconnected_machine_neuron_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;
    brain.overrideNeuronControlInstallFromBrain = true;
    brain.forcedNeuronControlInstallFromBrain = true;

    Machine machine = {};
    machine.uuid = uint128_t(0x9011);
    machine.privateAddress = "10.0.0.211"_ctv;
    machine.neuron.machine = &machine;
    machine.neuron.connected = false;
    machine.neuron.reconnectAfterClose = false;
    machine.neuron.nConnectionAttempts = 5;
    machine.neuron.nAttemptsBudget = 8;
    brain.machines.insert(&machine);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "self_elect_as_master_rebuilds_disconnected_machine_neuron_installs_socket");
    if (installed)
    {
      const int staleFslot = machine.neuron.fslot;
      brain.testSelfElectAsMaster("unit-test");

      suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_rebuilds_disconnected_machine_neuron_registers_neuron");
      suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_rebuilds_disconnected_machine_neuron_sets_reconnect_flag");
      suite.expect(machine.neuron.nConnectionAttempts == 0, "self_elect_as_master_rebuilds_disconnected_machine_neuron_resets_attempts");
      suite.expect(machine.neuron.nAttemptsBudget > 0, "self_elect_as_master_rebuilds_disconnected_machine_neuron_rearms_attempt_budget");
      suite.expect(machine.neuron.fd >= 0, "self_elect_as_master_rebuilds_disconnected_machine_neuron_recreates_socket");
      suite.expect(machine.neuron.fslot != staleFslot, "self_elect_as_master_rebuilds_disconnected_machine_neuron_replaces_stale_fixed_slot");
      suite.expect(brain.neuronControlInstallFromBrainCalls == 1, "self_elect_as_master_rebuilds_disconnected_machine_neuron_reinstalls_socket");
    }

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
    if (machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_rearms_unarmed_machine_neuron_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    Machine machine = {};
    machine.uuid = uint128_t(0x902);
    machine.privateAddress = "10.0.0.22"_ctv;
    machine.neuron.machine = &machine;
    brain.machines.insert(&machine);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_rearms_unarmed_machine_neuron_registers_neuron");
    suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_rearms_unarmed_machine_neuron_sets_reconnect_flag");
    suite.expect(machine.neuron.nConnectionAttempts == 0, "self_elect_as_master_rearms_unarmed_machine_neuron_resets_attempts");
    suite.expect(machine.neuron.nAttemptsBudget == 0, "self_elect_as_master_rearms_unarmed_machine_neuron_resets_budget");
    suite.expect(machine.neuron.machine == &machine, "self_elect_as_master_rearms_unarmed_machine_neuron_preserves_machine_backpointer");
    suite.expect(Ring::socketIsClosing(&machine.neuron) == false, "self_elect_as_master_rearms_unarmed_machine_neuron_leaves_socket_open_for_reconnect");

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_connects_machine_neuron_socket_dir_created", [&] {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;
    brain.overrideNeuronControlInstallFromBrain = true;
    brain.forcedNeuronControlInstallFromBrain = true;

    Machine machine = {};
    machine.uuid = uint128_t(0x903);
    machine.creationTimeMs = Time::now<TimeResolution::ms>() - 1000;
    machine.neuron.machine = &machine;
    brain.machines.insert(&machine);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_connects_machine_neuron_registers_neuron");
    suite.expect(brain.neuronControlInstallFromBrainCalls == 1, "self_elect_as_master_connects_machine_neuron_invokes_install_seam");
    suite.expect(machine.neuron.fd >= 0, "self_elect_as_master_connects_machine_neuron_recreates_socket");
    suite.expect(machine.neuron.daddrLen > 0, "self_elect_as_master_connects_machine_neuron_configures_destination");
    suite.expect(machine.neuron.attemptDeadlineMs > 0, "self_elect_as_master_connects_machine_neuron_arms_attempt_window");
    suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_connects_machine_neuron_keeps_reconnect_enabled");
    suite.expect(Ring::socketIsClosing(&machine.neuron) == false, "self_elect_as_master_connects_machine_neuron_leaves_socket_open");

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
  });

  withUniqueMothershipSocket("self_elect_as_master_awaits_machine_inventory_suspend_socket_dir_created", [&] {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    SuspendedGetMachinesBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.boottimens = 10;
    brain.overrideSelfElectionMachineInventoryAwait = true;

    Machine machine = {};
    machine.uuid = uint128_t(0x904);
    machine.creationTimeMs = Time::now<TimeResolution::ms>() - 2000;
    machine.neuron.machine = &machine;
    iaas.machineToPublish = &machine;

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(iaas.getMachinesCalls == 1, "self_elect_as_master_machine_inventory_suspend_invokes_iaas_lookup_once");
    suite.expect(brain.selfElectionMachineInventoryAwaitCalls == 1, "self_elect_as_master_machine_inventory_suspend_awaits_inventory");
    suite.expect(iaas.resumedAfterSuspend, "self_elect_as_master_machine_inventory_suspend_resumes_inventory_coroutine");
    suite.expect(brain.machines.contains(&machine), "self_elect_as_master_machine_inventory_suspend_publishes_machine_before_neuron_rearm");
    suite.expect(brain.neurons.contains(&machine.neuron), "self_elect_as_master_machine_inventory_suspend_registers_machine_neuron_after_resume");
    suite.expect(machine.neuron.reconnectAfterClose, "self_elect_as_master_machine_inventory_suspend_enables_neuron_reconnect_after_resume");

    brain.machines.erase(&machine);
    brain.neurons.erase(&machine.neuron);
    if (machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }

    brain.iaas = nullptr;
  });

  withUniqueMothershipSocket("self_elect_as_master_recovers_pending_deployments_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    DeploymentPlan plan = makeDeploymentPlan(61'000, 1);
    brain.deploymentPlans.insert_or_assign(plan.config.deploymentID(), plan);

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.deploymentPlans.empty(), "self_elect_as_master_recovers_pending_deployments_clears_pending_plan_map");
    suite.expect(brain.deployments.contains(plan.config.deploymentID()), "self_elect_as_master_recovers_pending_deployments_materializes_deployment");
    suite.expect(brain.deploymentsByApp.contains(plan.config.applicationID), "self_elect_as_master_recovers_pending_deployments_indexes_by_application");

    ApplicationDeployment *deployment = brain.deployments[plan.config.deploymentID()];
    suite.expect(deployment != nullptr, "self_elect_as_master_recovers_pending_deployments_stores_non_null_deployment");
    if (deployment != nullptr)
    {
      suite.expect(deployment->plan.config.deploymentID() == plan.config.deploymentID(), "self_elect_as_master_recovers_pending_deployments_preserves_plan_identity");
      suite.expect(brain.deploymentsByApp[plan.config.applicationID] == deployment, "self_elect_as_master_recovers_pending_deployments_points_app_index_at_materialized_deployment");
      delete deployment;
    }

    brain.deployments.clear();
    brain.deploymentsByApp.clear();
  });

  withUniqueMothershipSocket("self_elect_as_master_materializes_deployments_before_neuron_inventory_socket_dir_created", [&] {
    TestBrain brain = {};
    StateUploadingGetMachinesBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.brainConfig.datacenterFragment = 1;
    BrainBase *previousBrain = thisBrain;
    thisBrain = &brain;

    DeploymentPlan plan = makeDeploymentPlan(61'005, 1);
    Wormhole wormhole = {};
    wormhole.name.assign("public"_ctv);
    wormhole.externalAddress = IPAddress("2602:fac0:0:12ab:34cd::1", true);
    wormhole.externalPort = 443;
    wormhole.containerPort = 8443;
    wormhole.layer4 = IPPROTO_TCP;
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = uint128_t(0x6100501);
    plan.wormholes.push_back(wormhole);
    brain.deploymentPlans.insert_or_assign(plan.config.deploymentID(), plan);

    Rack rack = {};
    rack.uuid = 61'005;
    Machine machine = {};
    machine.uuid = uint128_t(0x6100502);
    machine.private4 = IPAddress("10.0.0.45", false).v4;
    machine.fragment = 0x1234;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.rack = &rack;
    machine.rackUUID = rack.uuid;
    machine.neuron.machine = &machine;
    rack.machines.insert(&machine);
    brain.racks.insert_or_assign(rack.uuid, &rack);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

    ContainerView seed = {};
    seed.uuid = uint128_t(0x6100503);
    seed.deploymentID = plan.config.deploymentID();
    seed.applicationID = plan.config.applicationID;
    seed.machine = &machine;
    seed.lifetime = ApplicationLifetime::base;
    seed.state = ContainerState::healthy;
    seed.runtimeReady = true;
    seed.fragment = 7;
    seed.createdAtMs = 123'465;
    seed.wormholes = plan.wormholes;
    seed.setMeshAddress(
        container_network_subnet6, brain.brainConfig.datacenterFragment, machine.fragment, seed.fragment);
    seed.addresses.emplace_back(seed.meshAddress, uint8_t(128));

    ContainerView replacementSeed = {};
    replacementSeed.uuid = uint128_t(0x6100505);
    replacementSeed.deploymentID = plan.config.deploymentID();
    replacementSeed.applicationID = plan.config.applicationID;
    replacementSeed.machine = &machine;
    replacementSeed.lifetime = ApplicationLifetime::base;
    replacementSeed.state = ContainerState::healthy;
    replacementSeed.runtimeReady = true;
    replacementSeed.fragment = 8;
    replacementSeed.createdAtMs = 123'466;
    replacementSeed.wormholes = plan.wormholes;
    replacementSeed.setMeshAddress(
        container_network_subnet6, brain.brainConfig.datacenterFragment, machine.fragment, replacementSeed.fragment);
    replacementSeed.addresses.emplace_back(replacementSeed.meshAddress, uint8_t(128));

    constexpr uint64_t recoveredService = 61'005'001;
    constexpr uint64_t retiredService = 61'005'002;
    const uint128_t recoveredPairingSecret = uint128_t(0x6100504);
    const uint128_t replacementPairingSecret = uint128_t(0x6100506);
    const uint128_t retiredPairingSecret = uint128_t(0x6100507);
    iaas.brain = &brain;
    iaas.machine = &machine;
    iaas.plan = seed.generatePlan(plan);
    iaas.plan.subscriptions.insert_or_assign(
        recoveredService,
        Subscription(recoveredService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
    iaas.plan.advertisements.insert_or_assign(
        recoveredService,
        Advertisement(recoveredService, ContainerState::scheduled, ContainerState::destroying, 8443));
    iaas.plan.subscriptionPairings.insert(
        recoveredService,
        SubscriptionPairing(recoveredPairingSecret, seed.pairingAddress(), recoveredService, 8443));
    iaas.plan.advertisementPairings.insert(
        recoveredService,
        AdvertisementPairing(recoveredPairingSecret, seed.pairingAddress(), recoveredService));
    iaas.plan.advertisements.insert_or_assign(
        retiredService,
        Advertisement(retiredService, ContainerState::scheduled, ContainerState::destroying, 8444));
    iaas.plan.advertisementPairings.insert(
        retiredService,
        AdvertisementPairing(retiredPairingSecret, replacementSeed.pairingAddress(), retiredService));

    brain.testSelfElectAsMaster("unit-test-restart-reconstruction");

    suite.expect(iaas.uploaded, "self_elect_restart_reconstruction_receives_neuron_state_during_inventory");
    suite.expect(iaas.deploymentPresentAtUpload, "self_elect_restart_reconstruction_materializes_persisted_deployment_before_upload");
    auto deploymentIt = brain.deployments.find(plan.config.deploymentID());
    ApplicationDeployment *deployment = deploymentIt != brain.deployments.end() ? deploymentIt->second : nullptr;
    auto containerIt = brain.containers.find(seed.uuid);
    ContainerView *restored = containerIt != brain.containers.end() ? containerIt->second : nullptr;
    suite.expect(deployment != nullptr && deployment->containers.size() == 1,
                 "self_elect_restart_reconstruction_restores_single_current_container");
    suite.expect(restored != nullptr && restored->state == ContainerState::healthy,
                 "self_elect_restart_reconstruction_preserves_healthy_container");
    suite.expect(deployment != nullptr && deployment->nHealthy() == 1,
                 "self_elect_restart_reconstruction_counts_healthy_container_once");
    suite.expect(brain.testRecoveringPersistedNeuronInventory(),
                 "self_elect_restart_reconstruction_gates_scheduling_until_ignition");

    brain.ignited = true;
    machine.runtimeReady = false;
    brain.testRecoverDeploymentsAfterNeuronState();
    suite.expect(brain.testRecoveringPersistedNeuronInventory(),
                 "self_elect_restart_reconstruction_keeps_gate_during_partial_inventory");
    suite.expect(deployment != nullptr && deployment->containers.size() == 1 && deployment->nHealthy() == 1,
                 "self_elect_restart_reconstruction_partial_inventory_schedules_no_duplicate");

    if (deployment != nullptr && restored != nullptr)
    {
      deployment->countPerMachine[&machine] = 1;
      deployment->countPerRack[&rack] = 1;
      deployment->containerFailed(restored, 123'467, SIGKILL, String("recovery retirement"_ctv), false);
      restored = nullptr;
    }
    ContainerPlan replacementPlan = replacementSeed.generatePlan(plan);
    replacementPlan.subscriptions.insert_or_assign(
        recoveredService,
        Subscription(recoveredService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
    replacementPlan.advertisements.insert_or_assign(
        recoveredService,
        Advertisement(recoveredService, ContainerState::scheduled, ContainerState::destroying, 8443));
    replacementPlan.subscriptionPairings.insert(
        recoveredService,
        SubscriptionPairing(replacementPairingSecret, replacementSeed.pairingAddress(), recoveredService, 8443));
    replacementPlan.advertisementPairings.insert(
        recoveredService,
        AdvertisementPairing(replacementPairingSecret, replacementSeed.pairingAddress(), recoveredService));
    replacementPlan.subscriptions.insert_or_assign(
        retiredService,
        Subscription(retiredService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
    replacementPlan.subscriptionPairings.insert(
        retiredService,
        SubscriptionPairing(retiredPairingSecret, seed.pairingAddress(), retiredService, 8444));
    iaas.uploadPlan(replacementPlan);
    auto replacementIt = brain.containers.find(replacementSeed.uuid);
    restored = replacementIt != brain.containers.end() ? replacementIt->second : nullptr;
    suite.expect(brain.containers.contains(seed.uuid) == false && restored != nullptr,
                 "self_elect_restart_reconstruction_retires_recovered_container_before_replacement");
    suite.expect(deployment != nullptr && deployment->containers.size() == 1 && deployment->nHealthy() == 1,
                 "self_elect_restart_reconstruction_replacement_restores_single_healthy_runtime");

    machine.runtimeReady = true;
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecoveryWithoutMesh() == false &&
                     brain.testRecoveringPersistedNeuronInventory(),
                 "self_elect_restart_reconstruction_fails_closed_without_mesh");
    if (restored != nullptr)
    {
      restored->wormholeRuntimePendingMachines.insert(machine.fragment);
    }
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory(),
                 "self_elect_restart_reconstruction_keeps_gate_until_routes_converge");
    if (restored != nullptr)
    {
      restored->wormholeRuntimePendingMachines.clear();
    }
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() == false &&
                     brain.testRecoveringPersistedNeuronInventory(),
                 "self_elect_restart_reconstruction_keeps_gate_until_retirement_authority_acknowledged");
    brain.provideAuthoritativeSingleBrainTopology();
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery(),
                 "self_elect_restart_reconstruction_finalizes_authoritative_inventory");
    suite.expect(brain.testRecoveringPersistedNeuronInventory() == false,
                 "self_elect_restart_reconstruction_releases_gate_after_authoritative_inventory");
    suite.expect(deployment != nullptr && deployment->containers.size() == 1,
                 "self_elect_restart_reconstruction_keeps_single_runtime_after_reconcile");
    suite.expect(deployment != nullptr && deployment->nHealthy() == 1,
                 "self_elect_restart_reconstruction_keeps_single_healthy_count_after_reconcile");
    suite.expect(restored != nullptr &&
                     brain.testPairingSecretFor(restored, restored, recoveredService) == replacementPairingSecret,
                 "self_elect_restart_reconstruction_unifies_subscription_pairing_once");
    suite.expect(brain.testFinalizePersistedNeuronInventoryRecovery() && restored != nullptr &&
                     brain.testPairingSecretFor(restored, restored, recoveredService) == replacementPairingSecret,
                 "self_elect_restart_reconstruction_keeps_subscription_pairing_stable");
    suite.expect(restored != nullptr && restored->subscribedTo.countEntriesFor(retiredService) == 0,
                 "self_elect_restart_reconstruction_never_relinks_retired_recovery_endpoint");

    SwitchboardWormholeOperation operation = {};
    Vector<Wormhole> reconstructed = {};
    bool prepared = restored != nullptr &&
                    prodigyPrepareSwitchboardWormholeOperation(restored->generateContainerID(), restored->wormholes, operation) &&
                    BitseryEngine::deserializeSafe(operation.desired, reconstructed);
    suite.expect(prepared && reconstructed.size() == 1 &&
                     reconstructed[0].source == ExternalAddressSource::registeredRoutablePrefix &&
                     reconstructed[0].externalAddress.equals(wormhole.externalAddress),
                 "self_elect_restart_reconstruction_rebuilds_registered_prefix_wormhole");

    if (restored != nullptr)
    {
      machine.removeContainerIndexEntry(restored->deploymentID, restored);
      brain.containers.erase(restored->uuid);
      if (deployment != nullptr)
      {
        deployment->containers.erase(restored);
      }
      delete restored;
    }
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    delete deployment;
    brain.neurons.erase(&machine.neuron);
    brain.machines.erase(&machine);
    brain.machinesByUUID.erase(machine.uuid);
    brain.racks.erase(rack.uuid);
    rack.machines.erase(&machine);
    if (machine.neuron.fd >= 0)
    {
      ::close(machine.neuron.fd);
      machine.neuron.fd = -1;
    }
    brain.iaas = nullptr;
    thisBrain = previousBrain;
  });

  withUniqueMothershipSocket("recover_deployments_walks_empty_successor_to_ready_owner_socket_dir_created", [&] {
    ScopedRing scopedRing = {};
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.ignited = true;
    Mesh mesh = {};
    brain.mesh = &mesh;
    BrainBase *savedBrain = thisBrain;
    thisBrain = &brain;

    Rack rack = {};
    rack.uuid = 61'020;
    Machine machine = {};
    machine.uuid = uint128_t(0x6102001);
    machine.private4 = IPAddress("10.0.0.120", false).v4;
    machine.rack = &rack;
    machine.rackUUID = rack.uuid;
    machine.fragment = 1;
    machine.state = MachineState::healthy;
    machine.ownedLogicalCores = 4;
    machine.memoryMB_available = 4096;
    machine.storageMB_available = 4096;
    prodigyRecomputeMachineCPUAvailability(&machine, prodigyActiveSharedCPUOvercommitPermille());
    rack.machines.insert(&machine);
    brain.racks.insert_or_assign(rack.uuid, &rack);
    brain.machines.insert(&machine);

    DeploymentPlan oldPlan = makeDeploymentPlan(61'020, 1);
    oldPlan.config.type = ApplicationType::stateful;
    oldPlan.isStateful = true;
    oldPlan.canaryCount = 0;
    DeploymentPlan successorPlan = makeDeploymentPlan(61'020, 2);
    successorPlan.config.type = ApplicationType::stateful;
    successorPlan.isStateful = true;
    successorPlan.canaryCount = 0;
    // Every launch requires an API credential declaration; this application
    // explicitly declares that it needs no credentials.
    suite.expect(brain.deploymentApiCredentialsAvailableForLaunch(successorPlan) == false,
                 "recover_deployments_successor_launch_requires_credential_declaration");
    oldPlan.hasApiCredentialPolicy = true;
    oldPlan.apiCredentialPolicy.applicationID = oldPlan.config.applicationID;
    successorPlan.hasApiCredentialPolicy = true;
    successorPlan.apiCredentialPolicy.applicationID = successorPlan.config.applicationID;
    ApplicationDeployment *old = new ApplicationDeployment();
    old->plan = oldPlan;
    old->state = DeploymentState::none;
    ApplicationDeployment *successor = new ApplicationDeployment();
    successor->plan = successorPlan;
    successor->state = DeploymentState::waitingToDeploy;
    old->next = successor;
    successor->previous = old;

    ContainerView restored[3] = {};
    for (uint32_t i = 0; i < 3; ++i)
    {
      restored[i].uuid = uint128_t(0x6102010 + i);
      restored[i].applicationID = oldPlan.config.applicationID;
      restored[i].deploymentID = oldPlan.config.deploymentID();
      restored[i].machine = &machine;
      restored[i].lifetime = ApplicationLifetime::base;
      restored[i].isStateful = true;
      restored[i].shardGroup = 0;
      restored[i].state = ContainerState::healthy;
      old->containers.insert(&restored[i]);
    }
    brain.deployments.insert_or_assign(oldPlan.config.deploymentID(), old);
    brain.deployments.insert_or_assign(successorPlan.config.deploymentID(), successor);
    brain.deploymentsByApp.insert_or_assign(oldPlan.config.applicationID, successor);

    // A routine stateful version change follows its plan: this constructive
    // successor of a healthy predecessor may roll forward without a special
    // handoff owner.
    suite.expect(successor->routineStatefulVersionChange() &&
                     successor->routineStatefulVersionChangeRefusal().empty(),
                 "recover_deployments_routine_stateful_successor_follows_its_constructive_plan");

    brain.provideAuthoritativeSingleBrainTopology();
    brain.testRecoverDeploymentsAfterNeuronState();
    suite.expect(old->state == DeploymentState::none && successor->state == DeploymentState::waitingToDeploy,
                 "recover_deployments_waits_for_durable_authority_snapshot");

    brain.markMasterAuthorityRuntimeStateDurable();
    brain.testRecoverDeploymentsAfterNeuronState();

    suite.expect(old->state == DeploymentState::decommissioning,
                 "recover_deployments_ready_owner_restores_then_rolls_forward_once");
    suite.expect(successor->state == DeploymentState::deploying,
                 "recover_deployments_ready_owner_advances_waiting_successor");
    suite.expect(old->nDeployed() == 3 && old->nHealthy() == 3,
                 "recover_deployments_ready_owner_keeps_recovered_healthy_inventory");

    old->containers.clear();
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    brain.machines.erase(&machine);
    brain.racks.erase(rack.uuid);
    rack.machines.erase(&machine);
    delete successor;
    delete old;
    thisBrain = savedBrain;
  });

  withUniqueMothershipSocket("recover_deployments_keeps_empty_successor_waiting_when_owner_underprovisioned_socket_dir_created", [&] {
    ScopedRing scopedRing = {};
    NoopBrainIaaS provider = {};
    TestBrain brain = {};
    brain.iaas = &provider;
    brain.weAreMaster = true;
    brain.ignited = true;
    Mesh mesh = {};
    brain.mesh = &mesh;
    BrainBase *savedBrain = thisBrain;
    thisBrain = &brain;

    Rack rack = {};
    rack.uuid = 61'021;
    Machine machine = {};
    machine.uuid = uint128_t(0x6102101);
    machine.private4 = IPAddress("10.0.0.121", false).v4;
    machine.rack = &rack;
    machine.rackUUID = rack.uuid;
    machine.fragment = 1;
    machine.state = MachineState::healthy;
    machine.ownedLogicalCores = 4;
    machine.memoryMB_available = 4096;
    machine.storageMB_available = 4096;
    prodigyRecomputeMachineCPUAvailability(&machine, prodigyActiveSharedCPUOvercommitPermille());
    rack.machines.insert(&machine);
    brain.racks.insert_or_assign(rack.uuid, &rack);
    brain.machines.insert(&machine);

    DeploymentPlan oldPlan = makeDeploymentPlan(61'021, 1);
    oldPlan.config.type = ApplicationType::stateful;
    oldPlan.isStateful = true;
    oldPlan.canaryCount = 0;
    DeploymentPlan successorPlan = makeDeploymentPlan(61'021, 2);
    successorPlan.config.type = ApplicationType::stateful;
    successorPlan.isStateful = true;
    successorPlan.canaryCount = 0;
    ApplicationDeployment *old = new ApplicationDeployment();
    old->plan = oldPlan;
    old->state = DeploymentState::none;
    ApplicationDeployment *successor = new ApplicationDeployment();
    successor->plan = successorPlan;
    successor->state = DeploymentState::waitingToDeploy;
    old->next = successor;
    successor->previous = old;

    ContainerView restored[3] = {};
    for (uint32_t i = 0; i < 3; ++i)
    {
      restored[i].uuid = uint128_t(0x6102110 + i);
      restored[i].applicationID = oldPlan.config.applicationID;
      restored[i].deploymentID = oldPlan.config.deploymentID();
      restored[i].machine = &machine;
      restored[i].lifetime = ApplicationLifetime::base;
      restored[i].isStateful = true;
      restored[i].shardGroup = 0;
      restored[i].state = (i < 2 ? ContainerState::healthy : ContainerState::scheduled);
      old->containers.insert(&restored[i]);
    }
    brain.deployments.insert_or_assign(oldPlan.config.deploymentID(), old);
    brain.deployments.insert_or_assign(successorPlan.config.deploymentID(), successor);
    brain.deploymentsByApp.insert_or_assign(oldPlan.config.applicationID, successor);

    brain.markMasterAuthorityRuntimeStateDurable();
    brain.testRecoverDeploymentsAfterNeuronState();
    suite.expect(old->nTarget() == 0 && old->nDeployed() == 0,
                 "recover_deployments_waits_for_acknowledged_retirement_authority");

    brain.provideAuthoritativeSingleBrainTopology();
    brain.testRecoverDeploymentsAfterNeuronState();

    suite.expect(successor->state == DeploymentState::waitingToDeploy &&
                     successor->containers.empty() && successor->waitingOnContainers.empty() &&
                     successor->toSchedule.empty(),
                 "recover_deployments_underprovisioned_owner_never_schedules_empty_successor");
    suite.expect(old->nTarget() == 3 && old->nDeployed() == 3 && old->nHealthy() == 2,
                 "recover_deployments_underprovisioned_owner_rebuilds_stateful_inventory");

    old->containers.clear();
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    brain.machines.erase(&machine);
    brain.racks.erase(rack.uuid);
    rack.machines.erase(&machine);
    delete successor;
    delete old;
    thisBrain = savedBrain;
  });

  withUniqueMothershipSocket("spin_application_queues_new_deployment_behind_unstarted_baseline_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    DeploymentPlan baselinePlan = makeDeploymentPlan(61'003, 1);
    DeploymentPlan nextPlan = makeDeploymentPlan(61'003, 2);

    ApplicationDeployment *baseline = new ApplicationDeployment();
    baseline->plan = baselinePlan;
    baseline->state = DeploymentState::none;

    ApplicationDeployment *next = new ApplicationDeployment();
    next->plan = nextPlan;

    brain.deployments.insert_or_assign(baselinePlan.config.deploymentID(), baseline);
    brain.deploymentsByApp.insert_or_assign(baselinePlan.config.applicationID, baseline);

    brain.testSpinApplication(next);

    suite.expect(brain.deploymentsByApp[nextPlan.config.applicationID] == next, "spin_application_queues_new_deployment_head_points_to_next");
    suite.expect(brain.deployments.contains(baselinePlan.config.deploymentID()), "spin_application_queues_new_deployment_keeps_unstarted_baseline_indexed");
    suite.expect(brain.deployments.contains(nextPlan.config.deploymentID()), "spin_application_queues_new_deployment_indexes_next");
    suite.expect(baseline->next == next, "spin_application_queues_new_deployment_links_baseline_next");
    suite.expect(next->previous == baseline, "spin_application_queues_new_deployment_links_next_previous");
    suite.expect(next->state == DeploymentState::waitingToDeploy, "spin_application_queues_new_deployment_waits_for_baseline");
    suite.expect(baseline->state == DeploymentState::none, "spin_application_queues_new_deployment_does_not_start_or_delete_baseline");

    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    delete next;
    delete baseline;
  });

  withUniqueMothershipSocket("spin_application_preserves_materialized_middle_deployment_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    DeploymentPlan baselinePlan = makeDeploymentPlan(61'013, 1);
    DeploymentPlan middlePlan = makeDeploymentPlan(61'013, 2);
    DeploymentPlan nextPlan = makeDeploymentPlan(61'013, 3);

    ApplicationDeployment *baseline = new ApplicationDeployment();
    baseline->plan = baselinePlan;
    baseline->state = DeploymentState::running;
    ApplicationDeployment *middle = new ApplicationDeployment();
    middle->plan = middlePlan;
    middle->state = DeploymentState::none;
    ApplicationDeployment *next = new ApplicationDeployment();
    next->plan = nextPlan;

    ContainerView materialized = {};
    materialized.deploymentID = middlePlan.config.deploymentID();
    materialized.state = ContainerState::healthy;
    middle->containers.insert(&materialized);
    baseline->next = middle;
    middle->previous = baseline;
    brain.deployments.insert_or_assign(baselinePlan.config.deploymentID(), baseline);
    brain.deployments.insert_or_assign(middlePlan.config.deploymentID(), middle);
    brain.deploymentsByApp.insert_or_assign(middlePlan.config.applicationID, middle);

    brain.testSpinApplication(next);

    suite.expect(brain.deployments.contains(middlePlan.config.deploymentID()),
                 "spin_application_preserves_materialized_middle_index");
    suite.expect(middle->containers.contains(&materialized),
                 "spin_application_preserves_materialized_middle_container_owner");
    suite.expect(middle->next == next && next->previous == middle,
                 "spin_application_queues_next_behind_materialized_middle");
    suite.expect(next->state == DeploymentState::waitingToDeploy,
                 "spin_application_waits_for_materialized_middle_lifecycle");

    middle->containers.clear();
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    delete next;
    delete middle;
    delete baseline;
  });

  runCollapsedUnstartedSuccessorFixture();
  runRecoveredQueuedIntermediatesFixture();

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.ignited = true;

    BrainBase *savedBrain = thisBrain;
    thisBrain = &brain;

    Rack rack = {};
    rack.uuid = 61'004;

    Machine machine = {};
    machine.uuid = uint128_t(0x61004);
    machine.private4 = IPAddress("10.0.0.44", false).v4;
    machine.rack = &rack;
    machine.state = MachineState::neuronRebooting;
    machine.lifetime = MachineLifetime::owned;
    rack.machines.insert(&machine);
    brain.racks.insert_or_assign(rack.uuid, &rack);
    brain.machines.insert(&machine);

    DeploymentPlan plan = makeDeploymentPlan(61'004, 1);
    ApplicationDeployment *deployment = new ApplicationDeployment();
    deployment->plan = plan;
    deployment->state = DeploymentState::canaries;
    deployment->nSuspended = 1;
    deployment->nTargetBase = 0;
    deployment->nTargetCanary = 1;
    deployment->nDeployedCanary = 1;
    deployment->nHealthyCanary = 1;

    ContainerView *canary = new ContainerView();
    canary->uuid = uint128_t(0x6100401);
    canary->deploymentID = plan.config.deploymentID();
    canary->applicationID = plan.config.applicationID;
    canary->machine = &machine;
    canary->lifetime = ApplicationLifetime::canary;
    canary->state = ContainerState::healthy;
    deployment->containers.insert(canary);
    brain.containers.insert_or_assign(canary->uuid, canary);
    brain.deployments.insert_or_assign(plan.config.deploymentID(), deployment);
    brain.deploymentsByApp.insert_or_assign(plan.config.applicationID, deployment);

    brain.testHandleMachineStateChange(&machine, MachineState::healthy);

    suite.expect(machine.state == MachineState::healthy, "machine_healthy_recovery_marks_machine_healthy");
    suite.expect(deployment->state == DeploymentState::canaries, "machine_healthy_recovery_preserves_active_stateless_canaries_state");
    suite.expect(deployment->toSchedule.empty(), "machine_healthy_recovery_does_not_schedule_active_canary_destruction");
    suite.expect(deployment->containers.contains(canary), "machine_healthy_recovery_keeps_active_canary_container");
    suite.expect(canary->state == ContainerState::healthy, "machine_healthy_recovery_keeps_active_canary_healthy");
    suite.expect(deployment->nTargetCanary == 1 && deployment->nHealthyCanary == 1, "machine_healthy_recovery_preserves_active_canary_counts");

    brain.deployments.erase(plan.config.deploymentID());
    brain.deploymentsByApp.erase(plan.config.applicationID);
    brain.containers.erase(canary->uuid);
    deployment->containers.erase(canary);
    brain.machines.erase(&machine);
    brain.racks.erase(rack.uuid);
    rack.machines.erase(&machine);
    delete canary;
    delete deployment;
    thisBrain = savedBrain;
  }

  runRestoredDeploymentChainFixtures();

  withUniqueMothershipSocket("self_elect_as_master_tolerates_managed_schema_reconcile_failure_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.overrideSelfElectionManagedSchemaReconcile = true;
    brain.forcedSelfElectionManagedSchemaReconcile = false;
    brain.forcedSelfElectionManagedSchemaReconcileFailure = "forced-managed-schema-failure"_ctv;

    brain.testSelfElectAsMaster("unit-test");

    suite.expect(brain.weAreMaster, "self_elect_as_master_tolerates_managed_schema_reconcile_failure_keeps_master");
    suite.expect(brain.selfElectionManagedSchemaReconcileCalls == 1, "self_elect_as_master_tolerates_managed_schema_reconcile_failure_invokes_reconcile_once");
    suite.expect(brain.deploymentPlans.empty(), "self_elect_as_master_tolerates_managed_schema_reconcile_failure_still_clears_pending_plan_map");
  });

  withUniqueMothershipSocket("derive_master_brain_second_failover_self_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.brainConfig.clusterUUID = uint128_t(0x8900);
    brain.hasCompletedInitialMasterElection = true;

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 38;
    brain.brains.insert(peer);

    brain.testDeriveMasterBrain();

    suite.expect(brain.weAreMaster, "derive_master_brain_second_failover_self_elects_by_address_order");
    suite.expect(brain.persistCalls == 1, "derive_master_brain_second_failover_self_election_persists");

    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("relinquish_status_designated_self_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 42;
    brain.brains.insert(peer);

    // The designated successor acknowledges only after it arms the bounded
    // reconnect to the relinquishing master's machine, which is about to exec.
    Machine formerMasterMachine = {};
    formerMasterMachine.uuid = peer->uuid;
    formerMasterMachine.state = MachineState::healthy;
    formerMasterMachine.runtimeReady = true;
    formerMasterMachine.brain = peer;
    formerMasterMachine.neuron.machine = &formerMasterMachine;
    peer->machine = &formerMasterMachine;

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        uint8_t(1),
        uint128_t(neuron.private4.v4));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "relinquish_status_designated_self_elects_self");
    suite.expect(brain.persistCalls == 2, "relinquish_status_designated_self_persists");

    uint32_t relinquishAcknowledgements = 0;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      if (BrainTopic(queued->topic) == BrainTopic::relinquishMasterStatus && queued->isEcho())
      {
        relinquishAcknowledgements += 1;
      }
    });
    suite.expect(relinquishAcknowledgements == 1,
                 "relinquish_status_designated_self_acknowledges_only_after_promotion");
    suite.expect(formerMasterMachine.state == MachineState::neuronRebooting &&
                     formerMasterMachine.runtimeReady == false &&
                     formerMasterMachine.neuron.reconnectAfterClose,
                 "relinquish_status_designated_self_arms_former_master_reconnect_before_ack");

    peer->machine = nullptr;
    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("relinquish_status_os_update_handoff_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 42;
    brain.brains.insert(peer);

    // An OS update handoff's former master keeps running as a follower, so no
    // close follows. Fencing it for a reconnect would leave it neuronRebooting
    // and never eligible for its own update.
    Machine formerMasterMachine = {};
    formerMasterMachine.uuid = peer->uuid;
    formerMasterMachine.state = MachineState::healthy;
    formerMasterMachine.runtimeReady = true;
    formerMasterMachine.brain = peer;
    formerMasterMachine.neuron.machine = &formerMasterMachine;
    peer->machine = &formerMasterMachine;

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        TestBrain::relinquishMasterWithoutExec,
        uint128_t(neuron.private4.v4));
    brain.testBrainHandler(peer, message);

    uint32_t relinquishAcknowledgements = 0;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      if (BrainTopic(queued->topic) == BrainTopic::relinquishMasterStatus && queued->isEcho())
      {
        relinquishAcknowledgements += 1;
      }
    });
    suite.expect(brain.weAreMaster && relinquishAcknowledgements == 1,
                 "relinquish_status_os_update_handoff_elects_and_acknowledges");
    suite.expect(formerMasterMachine.state == MachineState::healthy,
                 "relinquish_status_os_update_handoff_keeps_former_master_healthy");
    suite.expect(formerMasterMachine.runtimeReady,
                 "relinquish_status_os_update_handoff_keeps_former_master_runtime_ready");

    peer->machine = nullptr;
    brain.brains.erase(peer);
    delete peer;
  });

  withUniqueMothershipSocket("relinquish_status_designated_self_without_former_master_machine_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 42;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        uint8_t(1),
        uint128_t(neuron.private4.v4));
    brain.testBrainHandler(peer, message);

    uint32_t relinquishAcknowledgements = 0;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      if (BrainTopic(queued->topic) == BrainTopic::relinquishMasterStatus && queued->isEcho())
      {
        relinquishAcknowledgements += 1;
      }
    });
    suite.expect(brain.weAreMaster && relinquishAcknowledgements == 0,
                 "relinquish_status_designated_self_withholds_ack_without_former_master_machine");

    brain.brains.erase(peer);
    delete peer;
  });

  {
    ScopedRing scopedRing = {};

    const char *previousSocketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    String previousSocketPathText = {};
    if (previousSocketPath != nullptr)
    {
      previousSocketPathText.assign(previousSocketPath);
    }

    String overlongSocketPath = {};
    overlongSocketPath.assign("/tmp/"_ctv);
    for (uint32_t index = 0; index < 128; ++index)
    {
      overlongSocketPath.append("x"_ctv);
    }
    ::setenv("PRODIGY_MOTHERSHIP_SOCKET", overlongSocketPath.c_str(), 1);

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x201), 21, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 44;
    brain.brains.insert(peer);

    // Arming the former master's reconnect would succeed; only the failed
    // control listener may withhold the acknowledgement here.
    Machine formerMasterMachine = {};
    formerMasterMachine.uuid = peer->uuid;
    formerMasterMachine.state = MachineState::healthy;
    formerMasterMachine.brain = peer;
    formerMasterMachine.neuron.machine = &formerMasterMachine;
    peer->machine = &formerMasterMachine;

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        uint8_t(1),
        uint128_t(neuron.private4.v4));
    brain.testBrainHandler(peer, message);

    uint32_t relinquishAcknowledgements = 0;
    forEachMessageInBuffer(peer->wBuffer, [&](Message *queued) {
      if (BrainTopic(queued->topic) == BrainTopic::relinquishMasterStatus && queued->isEcho())
      {
        relinquishAcknowledgements += 1;
      }
    });
    suite.expect(brain.weAreMaster == false,
                 "relinquish_status_designated_self_listener_failure_does_not_promote");
    suite.expect(relinquishAcknowledgements == 0,
                 "relinquish_status_designated_self_listener_failure_does_not_acknowledge");
    suite.expect(brain.persistCalls == 0,
                 "relinquish_status_designated_self_listener_failure_does_not_durably_acknowledge");

    peer->machine = nullptr;
    brain.brains.erase(peer);
    delete peer;

    if (previousSocketPath != nullptr)
    {
      ::setenv("PRODIGY_MOTHERSHIP_SOCKET", previousSocketPathText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
    }
  }

  withUniqueMothershipSocket("relinquish_status_designated_self_replaces_live_listener_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "relinquish_status_designated_self_replaces_live_listener_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    int existingListenerFD = -1;
    suite.expect(createUnixListener(String(socketPath), existingListenerFD),
                 "relinquish_status_designated_self_replaces_live_listener_creates_existing_listener");
    if (existingListenerFD < 0)
    {
      return;
    }

    BrainView *peer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 43;
    brain.brains.insert(peer);

    String buffer = {};
    Message *message = buildBrainMessage(
        buffer,
        BrainTopic::relinquishMasterStatus,
        uint8_t(1),
        uint128_t(neuron.private4.v4));
    brain.testBrainHandler(peer, message);

    suite.expect(brain.weAreMaster, "relinquish_status_designated_self_replaces_live_listener_elects_self");
    suite.expect(brain.pendingDesignatedMasterPeerKey == 0,
                 "relinquish_status_designated_self_replaces_live_listener_clears_pending_key");
    suite.expect(brain.persistCalls == 2, "relinquish_status_designated_self_replaces_live_listener_persists");

    int probeFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    suite.expect(probeFD >= 0, "relinquish_status_designated_self_replaces_live_listener_creates_probe_socket");
    if (probeFD >= 0)
    {
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath);
      socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));
      suite.expect(::connect(probeFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) == 0,
                   "relinquish_status_designated_self_replaces_live_listener_connects_new_listener");
      ::close(probeFD);
    }

    brain.brains.erase(peer);
    delete peer;
    ::close(existingListenerFD);
    ::unlink(socketPath);
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    BrainView *peer = makePeer(uint128_t(0), 0);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 11;
    brain.brains.insert(peer);

    suite.expect(brain.testActiveBrainRegistrationsReadyForMasterElection() == false, "master_election_waits_for_active_peer_registration");

    peer->uuid = uint128_t(0x200);
    peer->boottimens = 20;
    suite.expect(brain.testActiveBrainRegistrationsReadyForMasterElection(), "master_election_accepts_registered_active_peer");

    peer->connected = false;
    peer->uuid = 0;
    peer->boottimens = 0;
    suite.expect(brain.testActiveBrainRegistrationsReadyForMasterElection(), "inactive_peer_without_registration_does_not_block_master_election");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    neuron.private4 = IPAddress("10.0.0.11", false);

    BrainView *peer = makePeer(uint128_t(0x300), 20, IPAddress("10.0.0.12", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 12;
    brain.brains.insert(peer);

    bool preferSelf = false;
    suite.expect(brain.testResolveFailoverMasterByActivePeerAddressOrder(preferSelf), "failover_address_order_resolves_with_active_peer_private4");
    suite.expect(preferSelf, "failover_address_order_prefers_lowest_active_private4");

    peer->private4 = IPAddress("10.0.0.10", false).v4;
    preferSelf = true;
    suite.expect(brain.testResolveFailoverMasterByActivePeerAddressOrder(preferSelf), "failover_address_order_resolves_with_lower_peer_private4");
    suite.expect(preferSelf == false, "failover_address_order_waits_for_lower_active_peer");

    brain.brains.erase(peer);
    delete peer;
    neuron.private4 = IPAddress("10.0.0.10", false);
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    neuron.private4 = IPAddress("10.0.0.10", false);

    BrainView *peer = makePeer(uint128_t(0x100), 20, IPAddress("10.0.0.10", false).v4);
    peer->connected = true;
    peer->isFixedFile = true;
    peer->fslot = 13;
    peer->existingMasterUUID = uint128_t(0x222);
    brain.brains.insert(peer);

    bool preferSelf = false;
    suite.expect(brain.testResolveFailoverMasterByActivePeerAddressOrder(preferSelf), "failover_address_order_ignores_self_aliased_peer");
    suite.expect(preferSelf, "failover_address_order_keeps_self_when_only_self_alias_peer_exists");
    suite.expect(brain.testActiveBrainRegistrationsReadyForMasterElection(), "self_aliased_peer_does_not_block_master_registration_ready");
    suite.expect(brain.resolveConsistentExistingMasterUUID() == 0, "self_aliased_peer_does_not_vote_existing_master");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = 0;
    neuron.private4 = IPAddress("10.0.0.11", false);

    BrainView *lowerPeer = makePeer(uint128_t(0x200), 20, IPAddress("10.0.0.10", false).v4);
    lowerPeer->connected = true;
    lowerPeer->isFixedFile = true;
    lowerPeer->fslot = 14;
    brain.brains.insert(lowerPeer);

    BrainView *incompletePeer = makePeer(uint128_t(0), 20, 0);
    incompletePeer->connected = true;
    incompletePeer->isFixedFile = true;
    incompletePeer->fslot = 15;
    brain.brains.insert(incompletePeer);

    bool preferSelf = true;
    bool sawActivePeer = false;
    suite.expect(
        brain.testResolveFailoverMasterByActivePeerAddressOrder(preferSelf, &sawActivePeer),
        "failover_address_order_ignores_incomplete_active_peer_when_comparable_peer_exists");
    suite.expect(sawActivePeer, "failover_address_order_reports_active_peer_presence");
    suite.expect(preferSelf == false, "failover_address_order_waits_for_lower_peer_despite_incomplete_active_peer");

    brain.brains.erase(lowerPeer);
    brain.brains.erase(incompletePeer);
    delete lowerPeer;
    delete incompletePeer;
    neuron.private4 = IPAddress("10.0.0.10", false);
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.boottimens = 10;

    BrainView *incompletePeer = makePeer(uint128_t(0), 20, 0);
    incompletePeer->connected = true;
    incompletePeer->isFixedFile = true;
    incompletePeer->fslot = 16;
    brain.brains.insert(incompletePeer);

    bool preferSelf = true;
    bool sawActivePeer = false;
    suite.expect(
        brain.testResolveFailoverMasterByActivePeerAddressOrder(preferSelf, &sawActivePeer) == false,
        "failover_address_order_waits_when_only_active_peer_identity_is_incomplete");
    suite.expect(sawActivePeer, "failover_address_order_tracks_incomplete_active_peer_presence");

    brain.brains.erase(incompletePeer);
    delete incompletePeer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peerA = makePeer(uint128_t(0x200), 1);
    BrainView *peerB = makePeer(uint128_t(0x300), 1);
    peerA->existingMasterUUID = uint128_t(0x300);
    peerB->existingMasterUUID = uint128_t(0x300);
    brain.brains.insert(peerA);
    brain.brains.insert(peerB);

    suite.expect(brain.resolveConsistentExistingMasterUUID() == uint128_t(0x300), "consistent_existing_master_uuid_roundtrips");

    peerB->existingMasterUUID = uint128_t(0x400);
    suite.expect(brain.resolveConsistentExistingMasterUUID() == 0, "conflicting_existing_master_uuid_rejected");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Machine machine = {};
    machine.neuron.machine = &machine;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.pendingConnect = true;
    machine.neuron.nConnectionAttempts = 2;
    machine.neuron.nAttemptsBudget = 7;
    machine.neuron.attemptDeadlineMs = Time::now<TimeResolution::ms>() + 1000;

    brain.weAreMaster = true;
    suite.expect(brain.testShouldReconnectNeuronControl(&machine.neuron), "neuron_control_reconnect_requires_active_master");

    brain.weAreMaster = false;
    suite.expect(brain.testShouldReconnectNeuronControl(&machine.neuron) == false, "neuron_control_reconnect_rejected_for_followers");

    brain.testDisarmNeuronControlReconnect(&machine.neuron);
    suite.expect(machine.neuron.reconnectAfterClose == false, "neuron_control_reconnect_disarm_clears_flag");
    suite.expect(machine.neuron.pendingConnect == false, "neuron_control_reconnect_disarm_clears_pending_connect");
    suite.expect(machine.neuron.nConnectionAttempts == 0, "neuron_control_reconnect_disarm_resets_attempts");
    suite.expect(machine.neuron.nAttemptsBudget == 0, "neuron_control_reconnect_disarm_resets_budget");
    suite.expect(machine.neuron.attemptDeadlineMs == 0, "neuron_control_reconnect_disarm_resets_deadline");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Machine machine = {};
    machine.neuron.machine = &machine;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.pendingConnect = true;
    machine.neuron.nConnectionAttempts = 3;
    machine.neuron.nAttemptsBudget = 9;
    machine.neuron.attemptDeadlineMs = Time::now<TimeResolution::ms>() + 1000;

    brain.neurons.insert(&machine.neuron);
    brain.weAreMaster = true;
    brain.forfeitMasterStatus();

    suite.expect(brain.weAreMaster == false, "forfeit_master_status_clears_master_flag");
    suite.expect(machine.neuron.reconnectAfterClose == false, "forfeit_master_status_disarms_neuron_reconnect");
    suite.expect(machine.neuron.pendingConnect == false, "forfeit_master_status_clears_pending_neuron_connect");
    suite.expect(machine.neuron.nConnectionAttempts == 0, "forfeit_master_status_resets_neuron_attempts");
    suite.expect(machine.neuron.nAttemptsBudget == 0, "forfeit_master_status_resets_neuron_budget");
    suite.expect(machine.neuron.attemptDeadlineMs == 0, "forfeit_master_status_resets_neuron_deadline");
  }

  withUniqueMothershipSocket("forfeit_master_status_disarms_unix_listener_socket_dir_created", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.noMasterYet = false;

    const char *socketPath = ::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    suite.expect(socketPath != nullptr, "forfeit_master_status_disarms_unix_listener_has_env");
    if (socketPath == nullptr)
    {
      return;
    }

    suite.expect(brain.testArmMothershipUnixListener(),
                 "forfeit_master_status_disarms_unix_listener_arms_listener");
    suite.expect(brain.testMothershipUnixListenerActive(),
                 "forfeit_master_status_disarms_unix_listener_starts_active");
    suite.expect(::access(socketPath, F_OK) == 0,
                 "forfeit_master_status_disarms_unix_listener_creates_socket_path");

    brain.forfeitMasterStatus();

    suite.expect(brain.weAreMaster == false,
                 "forfeit_master_status_disarms_unix_listener_clears_master_flag");
    suite.expect(brain.testMothershipUnixListenerActive() == false,
                 "forfeit_master_status_disarms_unix_listener_marks_listener_inactive");
    suite.expect(::access(socketPath, F_OK) != 0,
                 "forfeit_master_status_disarms_unix_listener_unlinks_socket_path");

    int probeFD = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    suite.expect(probeFD >= 0,
                 "forfeit_master_status_disarms_unix_listener_creates_probe_socket");
    if (probeFD >= 0)
    {
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", socketPath);
      socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));
      suite.expect(::connect(probeFD, reinterpret_cast<struct sockaddr *>(&address), addressLen) != 0,
                   "forfeit_master_status_disarms_unix_listener_rejects_new_clients");
      ::close(probeFD);
    }
  });

  {
    TestBrain brain = {};

    BrainView peer = {};
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = 77;
    peer.pendingSend = true;
    peer.pendingRecv = true;
    peer.pendingSendBytes = 19;
    peer.tlsPeerVerified = true;
    peer.tlsPeerUUID = 123;
    peer.wBuffer.assign("queued"_ctv);
    peer.rBuffer.assign("recv"_ctv);
    uint8_t previousGeneration = peer.ioGeneration;

    brain.testAbandonPeerSocketGeneration(&peer);

    suite.expect(peer.connected == false, "abandon_peer_socket_generation_clears_connected");
    suite.expect(peer.isFixedFile == false, "abandon_peer_socket_generation_clears_fixed_flag");
    suite.expect(peer.fslot == -1, "abandon_peer_socket_generation_clears_fixed_slot");
    suite.expect(peer.pendingSend == false, "abandon_peer_socket_generation_clears_pending_send");
    suite.expect(peer.pendingRecv == false, "abandon_peer_socket_generation_clears_pending_recv");
    suite.expect(peer.pendingSendBytes == 0, "abandon_peer_socket_generation_clears_pending_send_bytes");
    suite.expect(peer.ioGeneration != previousGeneration, "abandon_peer_socket_generation_bumps_generation");
    suite.expect(peer.wBuffer.size() == 0, "abandon_peer_socket_generation_clears_send_buffer");
    suite.expect(peer.rBuffer.size() == 0, "abandon_peer_socket_generation_clears_recv_buffer");
    suite.expect(peer.tlsPeerVerified == false, "abandon_peer_socket_generation_clears_tls_verification");
    suite.expect(peer.tlsPeerUUID == 0, "abandon_peer_socket_generation_clears_tls_uuid");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;

    BrainView *peerA = makePeer(uint128_t(0x200), 1, 0, "10.0.0.11");
    BrainView *peerB = makePeer(uint128_t(0x300), 1, 0, "10.0.0.12");
    peerA->connected = true;
    peerA->isFixedFile = true;
    peerA->fslot = 11;
    peerB->connected = false;
    brain.brains.insert(peerA);
    brain.brains.insert(peerB);

    suite.expect(brain.testShouldRetainMasterControlOnBrainLoss(), "brain_missing_master_retains_with_connected_majority");

    peerA->connected = false;
    peerA->fslot = -1;
    suite.expect(brain.testShouldRetainMasterControlOnBrainLoss() == false, "brain_missing_master_forfeits_without_connected_majority");

    brain.brains.erase(peerA);
    brain.brains.erase(peerB);
    delete peerA;
    delete peerB;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.updateSelfState = TestBrain::UpdateSelfState::waitingForFollowerReboots;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 20, 0, "10.0.0.05");
    peer->connected = true;
    brain.brains.insert(peer);

    brain.updateSelfFollowerBootNsByPeerKey.insert_or_assign(brain.testUpdateSelfPeerTrackingKey(peer), peer->boottimens);
    brain.testBrainMissing(peer);

    suite.expect(peer->connected == false, "brain_missing_expected_update_reboot_marks_peer_disconnected");
    suite.expect(peer->quarantined == false, "brain_missing_expected_update_reboot_skips_quarantine");
    suite.expect(brain.weAreMaster == false, "brain_missing_expected_update_reboot_keeps_follower_role");
    suite.expect(brain.isMasterMissing == false, "brain_missing_expected_update_reboot_does_not_mark_master_missing");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peer = {};
    peer.weConnectToIt = true;
    peer.connected = false;
    peer.isFixedFile = false;
    peer.fslot = -1;
    peer.fd = ::dup(STDERR_FILENO);
    peer.connectTimeoutMs = 250;
    peer.nDefaultAttemptsBudget = 4;
    peer.nConnectionAttempts = 3;
    peer.attemptForMs(prodigyBrainPeerRecoveryReconnectMinMs);
    const int64_t expectedDeadlineMs = peer.attemptDeadlineMs;
    const uint32_t expectedAttemptsBudget = peer.nAttemptsBudget;

    brain.testArmOutboundPeerReconnect(&peer);

    suite.expect(peer.connected == false, "arm_outbound_peer_reconnect_marks_peer_disconnected");
    suite.expect(peer.reconnectAfterClose, "arm_outbound_peer_reconnect_arms_reconnect");
    suite.expect(peer.nConnectionAttempts == 0, "arm_outbound_peer_reconnect_resets_attempt_counter");
    suite.expect(peer.attemptDeadlineMs == expectedDeadlineMs, "arm_outbound_peer_reconnect_preserves_attempt_deadline");
    suite.expect(peer.nAttemptsBudget == expectedAttemptsBudget, "arm_outbound_peer_reconnect_preserves_attempt_budget");
    suite.expect(peer.isFixedFile == false, "arm_outbound_peer_reconnect_does_not_install_invalid_socket_without_address");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peer = {};
    peer.weConnectToIt = true;
    peer.currentStreamAccepted = true;
    peer.connected = false;
    peer.isFixedFile = false;
    peer.fslot = -1;
    peer.fd = -1;

    brain.testArmOutboundPeerReconnect(&peer);

    suite.expect(peer.currentStreamAccepted == false, "arm_outbound_peer_reconnect_claims_connector_generation");
    suite.expect(peer.isFixedFile == false, "arm_outbound_peer_reconnect_claims_connector_generation_without_address");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("127.0.0.1", false);
    brain.localBrainPeerAddressText = "127.0.0.1"_ctv;
    brain.localBrainPeerAddresses.push_back(
        ClusterMachinePeerAddress {"127.0.0.1"_ctv, 8});

    BrainView peer = {};
    peer.private4 = IPAddress("127.0.0.2", false).v4;
    peer.peerAddresses.push_back(
        ClusterMachinePeerAddress {"127.0.0.2"_ctv, 8});
    peer.weConnectToIt = true;

    brain.testArmOutboundPeerReconnect(&peer);

    suite.expect(peer.daddrLen > 0, "arm_outbound_peer_reconnect_addressful_configures_destination");
    suite.expect(peer.isFixedFile && peer.fslot >= 0, "arm_outbound_peer_reconnect_addressful_installs_socket");
    suite.expect(peer.connectAttemptPending(), "arm_outbound_peer_reconnect_addressful_arms_connect");

    if (peer.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&peer);
    }
    else if (peer.fd >= 0)
    {
      ::close(peer.fd);
    }
    peer.fd = -1;
    peer.isFixedFile = false;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peer = {};
    peer.private4 = IPAddress("10.0.0.24", false).v4;
    peer.weConnectToIt = true;
    peer.connected = false;
    peer.isFixedFile = false;
    peer.fslot = -1;
    peer.fd = ::dup(STDERR_FILENO);
    peer.connectTimeoutMs = 250;
    peer.nDefaultAttemptsBudget = 4;
    brain.testInsertBrainWaiter(&peer);

    TimeoutPacket *waiter = brain.testGetBrainWaiter(&peer);
    suite.expect(waiter != nullptr, "arm_outbound_peer_reconnect_cancels_stale_waiter_installs_waiter");

    brain.testArmOutboundPeerReconnect(&peer);

    suite.expect(brain.testHasBrainWaiter(&peer) == false, "arm_outbound_peer_reconnect_cancels_stale_waiter_erases_waiter");
    suite.expect(waiter != nullptr && waiter->flags == uint64_t(BrainTimeoutFlags::canceled), "arm_outbound_peer_reconnect_cancels_stale_waiter_marks_canceled");

    if (peer.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&peer);
    }
    else if (peer.fd >= 0)
    {
      ::close(peer.fd);
    }
    peer.fd = -1;
    peer.isFixedFile = false;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x21e), 0, IPAddress("10.0.0.18", false).v4, "10.0.0.18");
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->nConnectionAttempts = 2;
    peer->nAttemptsBudget = 9;
    peer->attemptDeadlineMs = 12'345;
    peer->fd = -1;
    peer->isFixedFile = false;
    brain.brains.insert(peer);

    brain.testInsertBrainWaiter(peer);
    TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
    suite.expect(waiter != nullptr, "brain_close_handler_connector_inert_duplicate_cancels_waiter_fixture_arms_waiter");

    brain.testCloseHandler(peer);

    suite.expect(brain.testHasBrainWaiter(peer), "brain_close_handler_connector_inert_duplicate_preserves_waiter");
    suite.expect(waiter != nullptr && waiter->flags == 0, "brain_close_handler_connector_inert_duplicate_keeps_waiter_live");
    suite.expect(peer->fd == -1, "brain_close_handler_connector_inert_duplicate_keeps_fd_unarmed");
    suite.expect(peer->isFixedFile == false, "brain_close_handler_connector_inert_duplicate_keeps_fixed_slot_unarmed");
    suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_inert_duplicate_preserves_reconnect_policy");
    suite.expect(peer->nConnectionAttempts == 2, "brain_close_handler_connector_inert_duplicate_preserves_attempt_counter");
    suite.expect(peer->nAttemptsBudget == 9, "brain_close_handler_connector_inert_duplicate_preserves_attempt_budget");
    suite.expect(peer->attemptDeadlineMs == 12'345, "brain_close_handler_connector_inert_duplicate_preserves_attempt_deadline");

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;

    BrainView *peer = makePeer(uint128_t(0x2202), 202, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->existingMasterUUID = peer->uuid;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_master_claim_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
      suite.expect(waiter != nullptr, "brain_close_handler_connector_master_claim_arms_missing_waiter");
      suite.expect(peer->connected == false, "brain_close_handler_connector_master_claim_marks_peer_disconnected");
      suite.expect(peer->registrationFresh == false, "brain_close_handler_connector_master_claim_clears_registration_freshness");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_master_claim_rearms_reconnect");
      suite.expect(waiter != nullptr && waiter->timeoutMs() == int64_t(peer->nDefaultAttemptsBudget * peer->connectTimeoutMs + prodigyBrainPeerInboundMissingSlackMs), "brain_close_handler_connector_master_claim_waiter_uses_failover_window");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x21f), 19);
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_cqe_cleared_closing_installs_fixture");
    if (installed)
    {
      suite.expect(Ring::socketIsClosing(peer) == false, "brain_close_handler_connector_cqe_cleared_closing_precondition");
      peer->noteCloseQueuedForCurrentTransport();
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_cqe_cleared_closing_marks_disconnected");
      suite.expect(peer->registrationFresh == false, "brain_close_handler_connector_cqe_cleared_closing_clears_registration_freshness");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_cqe_cleared_closing_rearms_reconnect");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x21f1), 191, IPAddress("10.0.0.19", false).v4, "10.0.0.19");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_cancels_stale_waiter_installs_fixture");
    if (installed)
    {
      brain.testInsertBrainWaiter(peer);
      TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
      suite.expect(waiter != nullptr, "brain_close_handler_connector_cancels_stale_waiter_arms_waiter");

      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_close_handler_connector_cancels_stale_waiter_erases_waiter");
      suite.expect(waiter != nullptr && waiter->flags == uint64_t(BrainTimeoutFlags::canceled), "brain_close_handler_connector_cancels_stale_waiter_marks_canceled");
      suite.expect(peer->connected == false, "brain_close_handler_connector_cancels_stale_waiter_marks_disconnected");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_cancels_stale_waiter_rearms_reconnect");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x220), 20);
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_marks_peer_disconnected");
      suite.expect(peer->registrationFresh == false, "brain_close_handler_connector_clears_registration_freshness");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_rearms_reconnect");
      TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
      suite.expect(reconnectWaiter != nullptr, "brain_close_handler_connector_arms_reconnect_waiter");
      suite.expect(peer->attemptDeadlineMs == 0, "brain_close_handler_connector_defers_persistent_reconnect_deadline_until_timer");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testEraseBrainReconnectWaiter(peer);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;

    BrainView *peer = makePeer(uint128_t(0x2201), 201, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    peer->isMasterBrain = true;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_master_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
      suite.expect(waiter != nullptr, "brain_close_handler_connector_master_arms_missing_waiter");
      suite.expect(peer->connected == false, "brain_close_handler_connector_master_marks_peer_disconnected");
      suite.expect(peer->registrationFresh == false, "brain_close_handler_connector_master_clears_registration_freshness");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_master_rearms_reconnect");
      TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
      suite.expect(reconnectWaiter != nullptr, "brain_close_handler_connector_master_arms_reconnect_waiter");
      suite.expect(peer->attemptDeadlineMs == 0, "brain_close_handler_connector_master_defers_persistent_reconnect_deadline_until_timer");
      suite.expect(waiter != nullptr && waiter->timeoutMs() == int64_t(peer->nDefaultAttemptsBudget * peer->connectTimeoutMs + prodigyBrainPeerInboundMissingSlackMs), "brain_close_handler_connector_master_waiter_uses_failover_window");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testEraseBrainReconnectWaiter(peer);
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.updateSelfState = TestBrain::UpdateSelfState::waitingForFollowerReboots;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x221), 21, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);
    brain.updateSelfFollowerBootNsByPeerKey.insert_or_assign(brain.testUpdateSelfPeerTrackingKey(peer), peer->boottimens);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_inbound_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_inbound_marks_peer_disconnected");
      suite.expect(peer->registrationFresh == false, "brain_close_handler_inbound_clears_registration_freshness");
      suite.expect(brain.testHasBrainWaiter(peer), "brain_close_handler_inbound_arms_missing_waiter");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x2212), 212, IPAddress("127.0.0.1", false).v4, "127.0.0.1");
    peer->connected = false;
    peer->quarantined = true;
    peer->weConnectToIt = false;
    brain.brains.insert(peer);
    brain.testInsertBrainWaiter(peer);

    TimeoutPacket *waiter = brain.testGetBrainWaiter(peer);
    suite.expect(waiter != nullptr, "brain_accept_handler_known_peer_cancels_stale_waiter_installs_waiter");

    RingDispatcher::installMultiplexee(&brain.brainSocket, &brain);
    int listenerPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, listenerPair) == 0,
        "brain_accept_handler_known_peer_cancels_stale_waiter_creates_listener_pair");
    if (listenerPair[0] >= 0)
    {
      brain.brainSocket.fd = listenerPair[0];
      Ring::installFDIntoFixedFileSlot(&brain.brainSocket);
    }

    int acceptedFD = -1;
    int acceptedSlot = -1;
    int peerFD = -1;
    int acceptedPair[2] = {-1, -1};
    suite.expect(
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, acceptedPair) == 0,
        "brain_accept_handler_known_peer_cancels_stale_waiter_creates_accepted_pair");
    if (acceptedPair[0] >= 0)
    {
      acceptedFD = acceptedPair[0];
      peerFD = acceptedPair[1];
    }

    if (acceptedFD >= 0)
    {
      struct sockaddr_in *acceptedAddress = reinterpret_cast<struct sockaddr_in *>(&brain.brain_saddr);
      memset(&brain.brain_saddr, 0, sizeof(brain.brain_saddr));
      acceptedAddress->sin_family = AF_INET;
      acceptedAddress->sin_port = htons(uint16_t(ReservedPorts::brain));
      acceptedAddress->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      brain.brain_saddrlen = sizeof(struct sockaddr_in);

      acceptedSlot = Ring::adoptProcessFDIntoFixedFileSlot(acceptedFD, false);
      suite.expect(acceptedSlot >= 0, "brain_accept_handler_known_peer_cancels_stale_waiter_adopts_fixed_slot");
      if (acceptedSlot >= 0)
      {
        brain.testAcceptHandler(&brain.brainSocket, acceptedSlot);

        suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_accept_handler_known_peer_cancels_stale_waiter_erases_waiter");
        suite.expect(waiter != nullptr && waiter->flags == uint64_t(BrainTimeoutFlags::canceled), "brain_accept_handler_known_peer_cancels_stale_waiter_marks_canceled");
        suite.expect(peer->connected, "brain_accept_handler_known_peer_cancels_stale_waiter_marks_connected");
        suite.expect(peer->currentStreamAccepted, "brain_accept_handler_known_peer_cancels_stale_waiter_marks_accepted_stream");
        suite.expect(peer->pendingRecv, "brain_accept_handler_known_peer_cancels_stale_waiter_arms_recv");

        cleanupBrainPeerSocket(*peer, peerFD);
      }
    }

    if (acceptedFD >= 0)
    {
      ::close(acceptedFD);
    }
    if (brain.brainSocket.isFixedFile)
    {
      Ring::uninstallFromFixedFileSlot(&brain.brainSocket);
    }
    if (brain.brainSocket.fd >= 0)
    {
      ::close(brain.brainSocket.fd);
      brain.brainSocket.fd = -1;
    }
    if (listenerPair[1] >= 0)
    {
      ::close(listenerPair[1]);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x2211), 211, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    peer->connected = true;
    peer->weConnectToIt = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_inbound_duplicate_close_preserves_existing_waiter_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      TimeoutPacket *firstWaiter = brain.testGetBrainWaiter(peer);
      suite.expect(firstWaiter != nullptr, "brain_close_handler_inbound_duplicate_close_preserves_existing_waiter_arms_waiter");

      brain.testCloseHandler(peer);

      suite.expect(brain.testGetBrainWaiter(peer) == firstWaiter, "brain_close_handler_inbound_duplicate_close_preserves_existing_waiter_pointer");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x222), 22);
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_retry_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_retry_marks_peer_disconnected");
      suite.expect(peer->reconnectAfterClose, "brain_close_handler_connector_retry_keeps_reconnect_armed");
      suite.expect(peer->nAttemptsBudget == 0, "brain_close_handler_connector_retry_leaves_attempt_budget_unset");

      cleanupBrainPeerSocket(*peer, peerFD);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x2221), 22, IPAddress("10.0.0.31", false).v4, "10.0.0.31");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_retry_addressful_installs_fixture");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_retry_addressful_marks_peer_disconnected");
      TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
      suite.expect(reconnectWaiter != nullptr, "brain_close_handler_connector_retry_addressful_arms_reconnect_waiter");
      suite.expect(peer->isFixedFile == false, "brain_close_handler_connector_retry_addressful_defers_peer_socket_install");
      suite.expect(peer->fslot < 0, "brain_close_handler_connector_retry_addressful_defers_fixed_file_slot");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testEraseBrainReconnectWaiter(peer);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x223), 23);
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 0;
    peer->nDefaultAttemptsBudget = 7;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_zero_timeout_installs_socket");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_zero_timeout_marks_peer_disconnected");
      TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
      suite.expect(reconnectWaiter != nullptr, "brain_close_handler_connector_zero_timeout_arms_reconnect_waiter");
      suite.expect(peer->nAttemptsBudget == 0, "brain_close_handler_connector_zero_timeout_defers_default_attempt_budget_until_timer");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testEraseBrainReconnectWaiter(peer);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView *peer = makePeer(uint128_t(0x2231), 23, IPAddress("10.0.0.32", false).v4, "10.0.0.32");
    peer->connected = true;
    peer->weConnectToIt = true;
    peer->reconnectAfterClose = false;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_close_handler_connector_persistent_addressful_installs_fixture");
    if (installed)
    {
      peer->noteCloseQueuedForCurrentTransport();
      Ring::queueClose(peer);
      brain.testCloseHandler(peer);

      suite.expect(peer->connected == false, "brain_close_handler_connector_persistent_addressful_marks_peer_disconnected");
      TimeoutPacket *reconnectWaiter = brain.testGetBrainReconnectWaiter(peer);
      suite.expect(reconnectWaiter != nullptr, "brain_close_handler_connector_persistent_addressful_arms_reconnect_waiter");
      suite.expect(peer->attemptDeadlineMs == 0, "brain_close_handler_connector_persistent_addressful_defers_reconnect_deadline_until_timer");
      suite.expect(peer->isFixedFile == false, "brain_close_handler_connector_persistent_addressful_defers_peer_socket_install");
      suite.expect(peer->fslot < 0, "brain_close_handler_connector_persistent_addressful_defers_fixed_file_slot");

      cleanupBrainPeerSocket(*peer, peerFD);
      brain.testEraseBrainReconnectWaiter(peer);
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    NeuronBase *savedLocalNeuron = thisNeuron;
    thisNeuron = nullptr;

    Machine machine = {};
    machine.privateAddress.assign("10.0.0.19"_ctv);
    machine.private4 = IPAddress("10.0.0.19", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = false;
    machine.neuron.reconnectAfterClose = false;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    machine.neuron.setIPVersion(AF_INET);
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_expired_master_neuron_installs_fixture");
    if (installed)
    {
      // Model the close CQE having retired the expired socket before Brain
      // receives its close callback.
      cleanupNeuronSocket(machine.neuron, peerFD);
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.reconnectAfterClose, "brain_close_handler_expired_master_neuron_restores_persistent_reconnect");
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_close_handler_expired_master_neuron_arms_reconnect_waiter");
      if (waiter != nullptr)
      {
        brain.testDispatchTimeout(waiter);
      }
      suite.expect(machine.neuron.pendingConnect, "brain_close_handler_expired_master_neuron_rearms_connect_after_waiter");

      cleanupNeuronSocket(machine.neuron, peerFD);
    }

    thisNeuron = savedLocalNeuron;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    NeuronBase *savedLocalNeuron = thisNeuron;
    thisNeuron = nullptr;

    Machine machine = {};
    machine.privateAddress.assign("10.0.0.226"_ctv);
    machine.private4 = IPAddress("10.0.0.226", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = false;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    machine.neuron.setIPVersion(AF_INET);
    brain.neurons.insert(&machine.neuron);

    int retiredFD = -1;
    bool installed = installNeuronSocket(brain, machine, retiredFD);
    suite.expect(installed, "brain_neuron_reconnect_timeout_inert_generation_installs_retired_fixture");
    if (installed)
    {
      brain.testCloseHandler(&machine.neuron);
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_neuron_reconnect_timeout_inert_generation_arms_waiter");

      int inertFD = -1;
      suite.expect(installNeuronSocket(brain, machine, inertFD), "brain_neuron_reconnect_timeout_inert_generation_installs_crossed_generation");
      suite.expect(machine.neuron.connected == false && machine.neuron.pendingConnect == false,
                   "brain_neuron_reconnect_timeout_inert_generation_models_failed_connect_before_close_cqe");

      if (waiter != nullptr)
      {
        brain.testDispatchTimeout(waiter);
      }
      suite.expect(machine.neuron.pendingConnect,
                   "brain_neuron_reconnect_timeout_inert_generation_retires_stale_socket_and_reconnects");

      cleanupNeuronSocket(machine.neuron, inertFD);
      if (retiredFD >= 0)
      {
        ::close(retiredFD);
      }
    }

    thisNeuron = savedLocalNeuron;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;

    Machine machine = {};
    machine.private4 = IPAddress("10.0.0.20", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_master_neuron_cqe_cleared_closing_installs_fixture");
    if (installed)
    {
      suite.expect(Ring::socketIsClosing(&machine.neuron) == false, "brain_close_handler_master_neuron_cqe_cleared_closing_precondition");
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.connected == false, "brain_close_handler_master_neuron_cqe_cleared_closing_marks_disconnected");
      suite.expect(machine.neuron.reconnectAfterClose, "brain_close_handler_master_neuron_cqe_cleared_closing_keeps_reconnect_armed");
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_close_handler_master_neuron_cqe_cleared_closing_arms_reconnect_waiter");
      suite.expect(waiter != nullptr && waiter->timeoutMs() == machine.neuron.connectTimeoutMs, "brain_close_handler_master_neuron_cqe_cleared_closing_uses_connect_timeout_retry");
      brain.testEraseNeuronReconnectWaiter(&machine.neuron);

      cleanupNeuronSocket(machine.neuron, peerFD);
    }
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;

    Machine machine = {};
    machine.private4 = IPAddress("10.0.0.20", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_master_neuron_installs_socket");
    if (installed)
    {
      Ring::queueClose(&machine.neuron);
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.connected == false, "brain_close_handler_master_neuron_marks_disconnected");
      suite.expect(machine.neuron.reconnectAfterClose, "brain_close_handler_master_neuron_keeps_reconnect_armed");
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_close_handler_master_neuron_arms_reconnect_waiter");

      brain.testCloseHandler(&machine.neuron);
      suite.expect(brain.testGetNeuronReconnectWaiter(&machine.neuron) == waiter, "brain_close_handler_master_neuron_duplicate_close_preserves_reconnect_waiter");
      brain.testEraseNeuronReconnectWaiter(&machine.neuron);

      cleanupNeuronSocket(machine.neuron, peerFD);
    }
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    NeuronBase *savedLocalNeuron = thisNeuron;
    thisNeuron = nullptr;

    Machine machine = {};
    machine.privateAddress.assign("10.0.0.22"_ctv);
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    machine.neuron.setIPVersion(AF_INET);
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_master_neuron_addressful_installs_fixture");
    if (installed)
    {
      Ring::queueClose(&machine.neuron);
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.connected == false, "brain_close_handler_master_neuron_addressful_marks_disconnected");
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_close_handler_master_neuron_addressful_arms_reconnect_waiter");

      if (waiter != nullptr)
      {
        brain.testDispatchTimeout(waiter);
      }

      suite.expect(machine.neuron.isFixedFile == false, "brain_close_handler_master_neuron_addressful_waits_for_close_completion_before_socket_install");
      suite.expect(machine.neuron.fslot < 0, "brain_close_handler_master_neuron_addressful_keeps_fixed_file_slot_clear_while_close_in_flight");
      suite.expect(machine.neuron.pendingConnect == false, "brain_close_handler_master_neuron_addressful_defers_connect_while_close_in_flight");
      TimeoutPacket *deferredWaiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(deferredWaiter != nullptr, "brain_close_handler_master_neuron_addressful_rearms_reconnect_waiter_while_close_in_flight");
      brain.testEraseNeuronReconnectWaiter(&machine.neuron);

      cleanupNeuronSocket(machine.neuron, peerFD);
    }

    thisNeuron = savedLocalNeuron;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    NeuronBase *savedLocalNeuron = thisNeuron;
    thisNeuron = nullptr;

    Machine machine = {};
    machine.uuid = uint128_t(0x90225);
    machine.privateAddress.assign("10.0.0.225"_ctv);
    machine.private4 = IPAddress("10.0.0.225", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.hadSuccessfulConnection = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.connectTimeoutMs = 250;
    machine.neuron.nDefaultAttemptsBudget = 4;
    machine.neuron.pendingSend = true;
    machine.neuron.pendingRecv = true;
    machine.neuron.pendingSendBytes = 17;
    machine.neuron.pendingConnect = true;
    machine.neuron.attemptDeadlineMs = Time::now<TimeResolution::ms>() + 1000;
    machine.neuron.tlsPeerVerified = true;
    machine.neuron.setIPVersion(AF_INET);
    Message::construct(machine.neuron.wBuffer, NeuronTopic::spinContainer, uint128_t(0), String("stale"_ctv));
    machine.neuron.rBuffer.reserve(8);
    memset(machine.neuron.rBuffer.pTail(), 0xAB, 4);
    machine.neuron.rBuffer.advance(4);
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_installs_fixture");
    if (installed)
    {
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.pendingSend == false, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_pending_send");
      suite.expect(machine.neuron.pendingRecv == false, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_pending_recv");
      suite.expect(machine.neuron.pendingSendBytes == 0, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_pending_send_bytes");
      suite.expect(machine.neuron.pendingConnect == false, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_defers_connect_until_waiter");
      suite.expect(machine.neuron.wBuffer.outstandingBytes() == 0, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_buffered_send_bytes");
      suite.expect(machine.neuron.rBuffer.outstandingBytes() == 0, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_buffered_recv_bytes");
      suite.expect(machine.neuron.tlsPeerVerified == false, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_clears_tls_peer");
      TimeoutPacket *waiter = brain.testGetNeuronReconnectWaiter(&machine.neuron);
      suite.expect(waiter != nullptr, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_arms_reconnect_waiter");

      if (waiter != nullptr)
      {
        brain.testDispatchTimeout(waiter);
      }
      suite.expect(machine.neuron.pendingConnect, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_rearms_pending_connect_after_waiter");

      brain.testConnectHandler(&machine.neuron, 0);

      Vector<uint16_t> topics = {};
      suite.expect(countQueuedTopics(machine.neuron.wBuffer, topics), "brain_close_handler_master_neuron_reconnect_resets_transport_generation_parses_messages");
      suite.expect(machine.neuron.pendingConnect == false, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_connect_clears_pending_connect");
      suite.expect(machine.neuron.pendingSend, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_rearms_registration_send");
      suite.expect(machine.neuron.pendingSendBytes > 0, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_tracks_registration_send_bytes");
      suite.expect(topics.size() == 1, "brain_close_handler_master_neuron_reconnect_resets_transport_generation_drops_stale_payload");
      suite.expect(topics[0] == uint16_t(NeuronTopic::registration), "brain_close_handler_master_neuron_reconnect_resets_transport_generation_queues_registration_only");

      cleanupNeuronSocket(machine.neuron, peerFD);
    }

    thisNeuron = savedLocalNeuron;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;

    Machine machine = {};
    machine.private4 = IPAddress("10.0.0.21", false).v4;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.reconnectAfterClose = true;
    machine.neuron.nConnectionAttempts = 2;
    machine.neuron.nAttemptsBudget = 5;
    brain.neurons.insert(&machine.neuron);

    int peerFD = -1;
    bool installed = installNeuronSocket(brain, machine, peerFD);
    suite.expect(installed, "brain_close_handler_follower_neuron_installs_socket");
    if (installed)
    {
      Ring::queueClose(&machine.neuron);
      brain.testCloseHandler(&machine.neuron);

      suite.expect(machine.neuron.connected == false, "brain_close_handler_follower_neuron_marks_disconnected");
      suite.expect(machine.neuron.reconnectAfterClose == false, "brain_close_handler_follower_neuron_disarms_reconnect");
      suite.expect(machine.neuron.nConnectionAttempts == 0, "brain_close_handler_follower_neuron_resets_attempts");
      suite.expect(machine.neuron.nAttemptsBudget == 0, "brain_close_handler_follower_neuron_resets_budget");
      suite.expect(brain.testHasNeuronReconnectWaiter(&machine.neuron) == false, "brain_close_handler_follower_neuron_does_not_arm_reconnect_waiter");

      cleanupNeuronSocket(machine.neuron, peerFD);
    }
  }

  withUniqueMothershipSocket("brain_close_handler_mothership_unix_listener_rearms_when_master", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;

    suite.expect(brain.testArmMothershipUnixListener(), "brain_close_handler_mothership_unix_listener_rearm_fixture_arms_listener");
    suite.expect(brain.testMothershipUnixListenerActive(), "brain_close_handler_mothership_unix_listener_rearm_fixture_listener_active");

    const int closedListenerFD = brain.mothershipUnixSocket.fd;
    Ring::uninstallFromFixedFileSlot(&brain.mothershipUnixSocket);
    ::close(closedListenerFD);
    ::unlink(brain.mothershipUnixSocketPath.c_str());
    brain.mothershipUnixSocket.fd = -1;
    brain.mothershipUnixSocket.fslot = -1;
    brain.mothershipUnixSocket.isFixedFile = false;

    brain.testCloseHandler(&brain.mothershipUnixSocket);

    suite.expect(brain.testMothershipUnixListenerActive(), "brain_close_handler_mothership_unix_listener_rearms_listener_when_master");
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.mothershipUnixAcceptArmed = true;

    char socketDirectoryTemplate[] = "/tmp/prodigy-brain-close-follower-XXXXXX";
    char *socketDirectory = ::mkdtemp(socketDirectoryTemplate);
    String socketPath = {};
    int listenerFD = -1;
    suite.expect(socketDirectory != nullptr, "brain_close_handler_mothership_unix_listener_follower_creates_socket_dir");
    if (socketDirectory != nullptr)
    {
      socketPath.assign(socketDirectory);
      socketPath.append("/mothership.sock"_ctv);
      prodigyTestRequireSocketPathFits(std::string_view(reinterpret_cast<const char *>(socketPath.data()), socketPath.size()));
      suite.expect(createUnixListener(socketPath, listenerFD),
                   "brain_close_handler_mothership_unix_listener_follower_creates_socket_path");
      suite.expect(::access(socketPath.c_str(), F_OK) == 0,
                   "brain_close_handler_mothership_unix_listener_follower_socket_path_exists_before");
      brain.mothershipUnixSocketPath.assign(socketPath);
    }

    brain.testCloseHandler(&brain.mothershipUnixSocket);

    suite.expect(brain.mothershipUnixAcceptArmed == false, "brain_close_handler_mothership_unix_listener_disarms_accept");
    if (socketPath.size() > 0)
    {
      suite.expect(::access(socketPath.c_str(), F_OK) == 0,
                   "brain_close_handler_mothership_unix_listener_follower_preserves_unowned_socket_path");
    }
    if (listenerFD >= 0)
    {
      ::close(listenerFD);
    }
    if (socketPath.size() > 0)
    {
      ::unlink(socketPath.c_str());
    }
    if (socketDirectory != nullptr)
    {
      ::rmdir(socketDirectory);
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.testRegisterActiveMothership(new Mothership());

    brain.testCloseHandler(brain.mothership);

    suite.expect(brain.mothership == nullptr, "brain_close_handler_mothership_stream_clears_active_stream");
  }

  withUniqueMothershipSocket("brain_close_handler_mothership_stream_requeues_unix_accept_when_master", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;

    suite.expect(brain.testArmMothershipUnixListener(), "brain_close_handler_mothership_stream_rearm_fixture_arms_listener");
    brain.mothershipUnixAcceptArmed = false;
    brain.testRegisterActiveMothership(new Mothership());

    brain.testCloseHandler(brain.mothership);

    suite.expect(brain.mothership == nullptr, "brain_close_handler_mothership_stream_master_clears_active_stream");
    suite.expect(brain.testMothershipUnixListenerActive(), "brain_close_handler_mothership_stream_master_keeps_unix_listener_active");
  });

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.mothershipUnixSocketPath.assign("/tmp/prodigy-test-mothership.sock"_ctv);

    int firstPair[2] = {-1, -1};
    int secondPair[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, firstPair) != 0)
    {
      suite.expect(false, "brain_mothership_accept_handler_keeps_existing_stream_creates_first_socketpair");
    }
    else if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, secondPair) != 0)
    {
      suite.expect(false, "brain_mothership_accept_handler_keeps_existing_stream_creates_second_socketpair");
    }
    else
    {
      int firstSlot = Ring::adoptProcessFDIntoFixedFileSlot(firstPair[0], false);
      int secondSlot = Ring::adoptProcessFDIntoFixedFileSlot(secondPair[0], false);
      suite.expect(firstSlot >= 0, "brain_mothership_accept_handler_keeps_existing_stream_installs_first_fixed_slot");
      suite.expect(secondSlot >= 0, "brain_mothership_accept_handler_keeps_existing_stream_installs_second_fixed_slot");

      if (firstSlot >= 0 && secondSlot >= 0)
      {
        brain.testAcceptHandler(&brain.mothershipUnixSocket, firstSlot);
        Mothership *firstStream = brain.testCurrentMothership();

        brain.testAcceptHandler(&brain.mothershipUnixSocket, secondSlot);
        Mothership *secondStream = brain.testCurrentMothership();

        suite.expect(firstStream != nullptr, "brain_mothership_accept_handler_keeps_existing_stream_tracks_first_stream");
        suite.expect(secondStream != nullptr, "brain_mothership_accept_handler_keeps_existing_stream_tracks_second_stream");
        suite.expect(secondStream != firstStream, "brain_mothership_accept_handler_keeps_existing_stream_uses_distinct_stream_objects");
        suite.expect(brain.testActiveMothershipCount() == 2, "brain_mothership_accept_handler_keeps_existing_stream_tracks_two_active_streams");
        suite.expect(brain.testContainsActiveMothership(firstStream), "brain_mothership_accept_handler_keeps_existing_stream_preserves_first_stream");
        suite.expect(brain.testContainsActiveMothership(secondStream), "brain_mothership_accept_handler_keeps_existing_stream_preserves_second_stream");
        suite.expect(Ring::socketIsClosing(firstStream) == false, "brain_mothership_accept_handler_keeps_existing_stream_does_not_close_first_stream");
        suite.expect(Ring::socketIsClosing(secondStream) == false, "brain_mothership_accept_handler_keeps_existing_stream_does_not_close_second_stream");

        brain.testCloseHandler(secondStream);
        suite.expect(brain.testActiveMothershipCount() == 1, "brain_mothership_accept_handler_keeps_existing_stream_closing_second_preserves_one_active_stream");
        suite.expect(brain.testContainsActiveMothership(firstStream), "brain_mothership_accept_handler_keeps_existing_stream_closing_second_preserves_first_stream");
        suite.expect(brain.testCurrentMothership() == firstStream, "brain_mothership_accept_handler_keeps_existing_stream_closing_second_repoints_current_stream");

        brain.testCloseHandler(firstStream);
        suite.expect(brain.testActiveMothershipCount() == 0, "brain_mothership_accept_handler_keeps_existing_stream_closing_first_clears_active_streams");
        suite.expect(brain.testCurrentMothership() == nullptr, "brain_mothership_accept_handler_keeps_existing_stream_closing_first_clears_current_stream");
      }
    }

    for (int fd : {firstPair[0], firstPair[1], secondPair[0], secondPair[1]})
    {
      if (fd >= 0)
      {
        ::close(fd);
      }
    }
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    int fds[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0)
    {
      Mothership *retiredStream = new Mothership();
      retiredStream->fd = fds[0];
      retiredStream->isFixedFile = false;
      retiredStream->closeAfterSendDrain = true;
      brain.testRegisterActiveMothership(retiredStream);
      Ring::installFDIntoFixedFileSlot(retiredStream);

      suite.expect(retiredStream->isFixedFile, "brain_destroy_idle_mothership_stream_fixture_installs_fixed_file");
      suite.expect(retiredStream->fslot >= 0, "brain_destroy_idle_mothership_stream_fixture_has_fixed_slot");

      brain.testDestroyIdleMothershipStreamNow(retiredStream);

      suite.expect(brain.mothership == nullptr, "brain_destroy_idle_mothership_stream_retires_active_pointer");
      suite.expect(brain.closingMotherships.contains(retiredStream), "brain_destroy_idle_mothership_stream_tracks_retired_stream");
      suite.expect(Ring::socketIsClosing(retiredStream), "brain_destroy_idle_mothership_stream_marks_stream_closing");
      suite.expect(retiredStream->closeAfterSendDrain == false, "brain_destroy_idle_mothership_stream_clears_drain_flag");
      suite.expect(retiredStream->isFixedFile == false, "brain_destroy_idle_mothership_stream_relinquishes_fixed_file_state");
      suite.expect(retiredStream->fslot == -1, "brain_destroy_idle_mothership_stream_clears_fixed_slot");

      RingInterface *previousInterfacer = Ring::interfacer;
      auto previousLifecycler = Ring::lifecycler;
      Ring::interfacer = &brain;
      Ring::lifecycler = nullptr;
      RingExitDeadline closeDeadline(40);
      brain.exitRingAfterMothershipClose = true;
      closeDeadline.arm();
      Ring::exit = false;
      Ring::start();
      Ring::exit = false;
      closeDeadline.packet.clear();
      brain.exitRingAfterMothershipClose = false;
      Ring::interfacer = previousInterfacer;
      Ring::lifecycler = previousLifecycler;

      suite.expect(closeDeadline.fired == false && brain.mothershipCloseCallbacks == 1 &&
                       brain.closingMotherships.empty(),
                   "brain_destroy_idle_mothership_stream_waits_for_close_completion");

      ::close(fds[1]);
      fds[0] = -1;
      fds[1] = -1;
    }
    else
    {
      suite.expect(false, "brain_destroy_idle_mothership_stream_creates_socketpair");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    Mothership *retiredStream = new Mothership();
    brain.closingMotherships.insert(retiredStream);

    brain.testCloseHandler(retiredStream);

    suite.expect(brain.closingMotherships.contains(retiredStream) == false, "brain_close_handler_mothership_retired_stream_erases_closing_set");
  }

  withUniqueMothershipSocket("brain_close_handler_retired_mothership_stream_requeues_unix_accept_when_master", [&] {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;

    suite.expect(brain.testArmMothershipUnixListener(), "brain_close_handler_retired_mothership_stream_rearm_fixture_arms_listener");
    brain.mothershipUnixAcceptArmed = false;

    Mothership *retiredStream = new Mothership();
    brain.closingMotherships.insert(retiredStream);

    brain.testCloseHandler(retiredStream);

    suite.expect(brain.closingMotherships.contains(retiredStream) == false, "brain_close_handler_retired_mothership_stream_master_erases_closing_set");
    suite.expect(brain.testMothershipUnixListenerActive(), "brain_close_handler_retired_mothership_stream_master_keeps_unix_listener_active");
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    MachineSSH *ssh = new MachineSSH();
    ssh->reconnectAfterClose = false;
    brain.sshs.insert(ssh);

    brain.testCloseHandler(ssh);

    suite.expect(brain.sshs.contains(ssh) == false, "brain_close_handler_ssh_cleanup_erases_ssh_set");
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Machine machine = {};
    machine.state = MachineState::healthy;

    MachineSSH *ssh = new MachineSSH();
    ssh->machine = &machine;
    ssh->reconnectAfterClose = true;
    ssh->connectTimeoutMs = 250;
    ssh->nDefaultAttemptsBudget = 4;
    brain.sshs.insert(ssh);

    brain.testCloseHandler(ssh);

    suite.expect(machine.state == MachineState::neuronRebooting, "brain_close_handler_ssh_reconnect_marks_machine_rebooting");
    suite.expect(brain.sshs.contains(ssh), "brain_close_handler_ssh_reconnect_keeps_ssh_registered");

    brain.sshs.erase(ssh);
    delete ssh;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 0});
    BrainView *peer = makePeer(uint128_t(0x220), 20, IPAddress("10.0.0.11", false).v4);
    peer->quarantined = true;
    peer->weConnectToIt = false;

    brain.testBrainFound(peer);

    suite.expect(peer->boottimens == 0, "brain_found_resets_boottime_until_reregistration");
    suite.expect(peer->quarantined == false, "brain_found_clears_quarantine");
    suite.expect(peer->weConnectToIt, "brain_found_recomputes_connector_ownership");
    suite.expect(peer->peerAddressText.equals("10.0.0.11"_ctv), "brain_found_configures_peer_connect_address_for_connector");

    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 0});
    const uint128_t savedNeuronUUID = neuron.uuid;
    neuron.uuid = uint128_t(0x300);

    BrainView *peer = makePeer(uint128_t(0x220), 21, IPAddress("10.0.0.9", false).v4);
    peer->quarantined = true;
    peer->weConnectToIt = true;

    brain.testBrainFound(peer);

    suite.expect(peer->boottimens == 0, "brain_found_non_connector_resets_boottime_until_reregistration");
    suite.expect(peer->quarantined == false, "brain_found_non_connector_clears_quarantine");
    suite.expect(peer->weConnectToIt == false, "brain_found_non_connector_does_not_claim_connector_ownership");
    suite.expect(peer->peerAddressText.size() == 0, "brain_found_non_connector_does_not_configure_connect_address");

    delete peer;
    neuron.uuid = savedNeuronUUID;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 22);
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    brain.testBrainMissing(peer);

    suite.expect(peer->quarantined, "brain_missing_sets_quarantine_on_first_missing_transition");
    suite.expect(peer->attemptDeadlineMs > 0, "brain_missing_first_transition_arms_reconnect_deadline");
    suite.expect(peer->reconnectAfterClose, "brain_missing_first_transition_marks_peer_for_reconnect");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 221);
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    brain.testInsertBrainWaiter(peer);
    TimeoutPacket *activeWaiter = brain.testGetBrainWaiter(peer);
    suite.expect(activeWaiter != nullptr, "brain_missing_timeout_ignores_stale_untracked_packet_installs_waiter");
    if (activeWaiter != nullptr)
    {
      activeWaiter->flags = uint64_t(BrainTimeoutFlags::brainMissing);

      TimeoutPacket *staleWaiter = new TimeoutPacket();
      staleWaiter->flags = uint64_t(BrainTimeoutFlags::brainMissing);
      staleWaiter->originator = peer;
      staleWaiter->dispatcher = &brain;

      brain.testDispatchTimeout(staleWaiter);

      suite.expect(brain.testGetBrainWaiter(peer) == activeWaiter, "brain_missing_timeout_ignores_stale_untracked_packet_preserves_waiter");
      suite.expect(peer->quarantined == false, "brain_missing_timeout_ignores_stale_untracked_packet_does_not_quarantine");
    }

    brain.testEraseBrainWaiter(peer);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 222);
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);

    brain.testInsertBrainWaiter(peer);
    TimeoutPacket *activeWaiter = brain.testGetBrainWaiter(peer);
    suite.expect(activeWaiter != nullptr, "brain_missing_timeout_tracked_packet_installs_waiter");
    if (activeWaiter != nullptr)
    {
      activeWaiter->flags = uint64_t(BrainTimeoutFlags::brainMissing);
      brain.testDispatchTimeout(activeWaiter);

      suite.expect(brain.testHasBrainWaiter(peer) == false, "brain_missing_timeout_tracked_packet_clears_waiter");
      suite.expect(peer->quarantined, "brain_missing_timeout_tracked_packet_quarantines_peer");
    }

    brain.brains.erase(peer);
    delete peer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = true;
    brain.updateSelfState = TestBrain::UpdateSelfState::waitingForFollowerReboots;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 23);
    peer->connected = true;
    peer->connectTimeoutMs = 250;
    peer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(peer);
    brain.updateSelfFollowerBootNsByPeerKey.insert_or_assign(brain.testUpdateSelfPeerTrackingKey(peer), peer->boottimens);

    brain.testBrainMissing(peer);

    suite.expect(peer->quarantined == false, "brain_missing_expected_update_reboot_master_skips_quarantine");
    suite.expect(peer->reconnectAfterClose, "brain_missing_expected_update_reboot_master_rearms_reconnect");
    suite.expect(peer->attemptDeadlineMs > 0, "brain_missing_expected_update_reboot_master_preserves_reconnect_window");
    suite.expect(brain.weAreMaster, "brain_missing_expected_update_reboot_master_keeps_master_role");

    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 1;
    brain.weAreMaster = true;
    brain.localBrainPeerAddress = IPAddress("10.0.0.12", false);
    brain.localBrainPeerAddressText = "10.0.0.12"_ctv;

    BrainView *peer = makePeer(uint128_t(0x2203), 223, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    peer->connected = true;
    peer->currentStreamAccepted = true;
    peer->registrationFresh = true;
    peer->tlsPeerVerified = true;
    brain.brains.insert(peer);

    int peerFD = -1;
    bool installed = installBrainPeerSocket(brain, *peer, peerFD);
    suite.expect(installed, "brain_missing_master_inflight_close_preserves_force_connector_fixture_installs");
    if (installed)
    {
      Ring::queueClose(peer);
      brain.testBrainMissing(peer);

      suite.expect(peer->quarantined, "brain_missing_master_inflight_close_does_not_stack_redial_quarantines_peer");
      suite.expect(Ring::socketIsClosing(peer), "brain_missing_master_inflight_close_does_not_stack_redial_keeps_close_in_flight");
      suite.expect(peer->connectAttemptPending() == false, "brain_missing_master_inflight_close_does_not_stack_redial_skips_duplicate_connect_attempt");
      suite.expect(brain.weAreMaster, "brain_missing_master_inflight_close_does_not_stack_redial_retains_master_role");

      brain.testCloseHandler(peer);
      if (TimeoutPacket *waiter = brain.testGetBrainWaiter(peer); waiter != nullptr)
      {
        waiter->flags = uint64_t(BrainTimeoutFlags::canceled);
        brain.testDispatchTimeout(waiter);
      }
    }

    cleanupBrainPeerSocket(*peer, peerFD);
    brain.brains.erase(peer);
    delete peer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x220), 20, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    int masterPeerFD = -1;
    suite.expect(installBrainPeerSocket(brain, *masterPeer, masterPeerFD), "brain_missing_master_peer_owns_master_socket");
    masterPeer->isMasterBrain = true;
    brain.brains.insert(masterPeer);

    BrainView *followerPeer = makePeer(uint128_t(0x330), 21, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    followerPeer->connected = true;
    int followerPeerFD = -1;
    suite.expect(installBrainPeerSocket(brain, *followerPeer, followerPeerFD), "brain_missing_master_peer_owns_gossip_socket");
    brain.brains.insert(followerPeer);

    brain.testBrainMissing(masterPeer);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(followerPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    suite.expect(masterPeer->quarantined, "brain_missing_master_peer_quarantines_missing_master");
    suite.expect(brain.isMasterMissing, "brain_missing_master_peer_marks_master_missing");
    suite.expect(sawMasterMissingFrame, "brain_missing_master_peer_gossips_master_missing_to_other_peers");
    suite.expect(brain.weAreMaster == false, "brain_missing_master_peer_does_not_self_elect_immediately");

    cleanupBrainPeerSocket(*masterPeer, masterPeerFD);
    brain.brains.erase(masterPeer);
    cleanupBrainPeerSocket(*followerPeer, followerPeerFD);
    brain.brains.erase(followerPeer);
    delete masterPeer;
    delete followerPeer;
  }

  {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x221), 25, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    int masterPeerFD = -1;
    suite.expect(installBrainPeerSocket(brain, *masterPeer, masterPeerFD), "brain_missing_master_claim_owns_master_socket");
    masterPeer->existingMasterUUID = masterPeer->uuid;
    brain.brains.insert(masterPeer);

    BrainView *followerPeer = makePeer(uint128_t(0x331), 26, IPAddress("10.0.0.12", false).v4, "10.0.0.12");
    followerPeer->connected = true;
    int followerPeerFD = -1;
    suite.expect(installBrainPeerSocket(brain, *followerPeer, followerPeerFD), "brain_missing_master_claim_owns_gossip_socket");
    brain.brains.insert(followerPeer);

    brain.testBrainMissing(masterPeer);

    bool sawMasterMissingFrame = false;
    forEachMessageInBuffer(followerPeer->wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) == BrainTopic::masterMissing)
      {
        sawMasterMissingFrame = true;
      }
    });

    suite.expect(masterPeer->quarantined, "brain_missing_master_claim_quarantines_missing_master");
    suite.expect(brain.isMasterMissing, "brain_missing_master_claim_marks_master_missing");
    suite.expect(sawMasterMissingFrame, "brain_missing_master_claim_gossips_master_missing_to_other_peers");

    cleanupBrainPeerSocket(*masterPeer, masterPeerFD);
    brain.brains.erase(masterPeer);
    cleanupBrainPeerSocket(*followerPeer, followerPeerFD);
    brain.brains.erase(followerPeer);
    delete masterPeer;
    delete followerPeer;
  }

  withUniqueMothershipSocket("brain_missing_single_brain_isolation_socket_dir_created", [&] {
    ScopedRing scopedRing = {};

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 1;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x220), 20, IPAddress("10.0.0.11", false).v4, "10.0.0.11");
    masterPeer->connected = true;
    int masterPeerFD = -1;
    suite.expect(installBrainPeerSocket(brain, *masterPeer, masterPeerFD), "brain_missing_single_brain_owns_master_socket");
    masterPeer->isMasterBrain = true;
    brain.brains.insert(masterPeer);

    brain.testBrainMissing(masterPeer);

    suite.expect(brain.weAreMaster, "brain_missing_single_brain_isolation_self_elects");
    suite.expect(brain.noMasterYet == false, "brain_missing_single_brain_isolation_clears_no_master");
    suite.expect(masterPeer->quarantined, "brain_missing_single_brain_isolation_quarantines_missing_peer");

    cleanupBrainPeerSocket(*masterPeer, masterPeerFD);
    brain.brains.erase(masterPeer);
    delete masterPeer;
  });

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = true;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *missingPeer = makePeer(uint128_t(0x220), 20);
    missingPeer->connected = true;
    missingPeer->connectTimeoutMs = 250;
    missingPeer->nDefaultAttemptsBudget = 4;
    brain.brains.insert(missingPeer);

    BrainView *healthyPeer = makePeer(uint128_t(0x330), 21);
    healthyPeer->connected = true;
    healthyPeer->isFixedFile = true;
    healthyPeer->fslot = 35;
    brain.brains.insert(healthyPeer);

    brain.testBrainMissing(missingPeer);

    suite.expect(brain.masterQuorumDegraded, "brain_missing_master_majority_marks_quorum_degraded");
    suite.expect(brain.weAreMaster, "brain_missing_master_majority_retains_master_role");
    suite.expect(missingPeer->quarantined, "brain_missing_master_majority_quarantines_missing_peer");
    suite.expect(missingPeer->reconnectAfterClose, "brain_missing_master_majority_arms_reconnect");

    brain.brains.erase(missingPeer);
    brain.brains.erase(healthyPeer);
    delete missingPeer;
    delete healthyPeer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 2;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *masterPeer = makePeer(uint128_t(0x220), 24);
    masterPeer->connected = true;
    masterPeer->isMasterBrain = true;
    brain.brains.insert(masterPeer);

    brain.testBrainMissing(masterPeer);

    suite.expect(masterPeer->quarantined, "brain_missing_all_quarantined_multi_brain_quarantines_master_peer");
    suite.expect(brain.isMasterMissing, "brain_missing_all_quarantined_multi_brain_marks_master_missing");
    suite.expect(brain.weAreMaster == false, "brain_missing_all_quarantined_multi_brain_does_not_self_elect");

    brain.brains.erase(masterPeer);
    delete masterPeer;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.nBrains = 3;
    brain.weAreMaster = true;
    brain.localBrainPeerAddress = IPAddress("10.0.0.10", false);
    brain.localBrainPeerAddressText = "10.0.0.10"_ctv;

    BrainView *peer = makePeer(uint128_t(0x220), 20);
    peer->connected = true;
    brain.brains.insert(peer);

    brain.testBrainMissing(peer);

    suite.expect(brain.masterQuorumDegraded, "brain_missing_master_path_marks_quorum_degraded");
    suite.expect(brain.weAreMaster == false, "brain_missing_master_path_forfeits_master_without_majority");
    suite.expect(peer->quarantined, "brain_missing_master_path_quarantines_peer");
    suite.expect(peer->reconnectAfterClose, "brain_missing_master_path_arms_reconnect");

    brain.brains.erase(peer);
    delete peer;
  }

  runRecoveredInventoryWhiteholeFixtures();

  thisNeuron = nullptr;

  if (suite.failed != 0)
  {
    basics_log("prodigy_brain_master_uuid_unit failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("prodigy_brain_master_uuid_unit ok\n");
  return EXIT_SUCCESS;
}
