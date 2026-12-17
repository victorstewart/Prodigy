#include <includes.h>
#include <prodigy/dev/tests/test_signal.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/message.h>
#include <networking/multiplexer.h>
#include <networking/ring.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/test_selector.h>
#include <prodigy/dev/tests/test_btrfs_fixture.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <cstring>
#include <prodigy/dev/tests/test_scratch.h>

class TestSuite {
public:
  int failed = 0;
  int passed = 0;
  void expect(bool value, const char *name)
  {
    if (!value)
    {
      dprintf(STDERR_FILENO, "FAIL: %s\n", name);
      ++failed;
    }
    else ++passed;
  }
  bool require(bool value, const char *name)
  {
    expect(value, name);
    return value;
  }
};

// Frozen pre-G3B Brain/Neuron frame. This topic has no version negotiation;
// current readers and writers must remain byte-compatible with this layout.
struct LegacySwitchboardWormholeOperation {
  uint32_t containerID = 0;
  SwitchboardWormholeOperationStatus status = SwitchboardWormholeOperationStatus::request;
  String revision;
  String desired;
};

template <typename S>
static void serialize(S&& serializer, LegacySwitchboardWormholeOperation& operation)
{
  serializer.value4b(operation.containerID);
  serializer.value1b(operation.status);
  serializer.text1b(operation.revision, 64);
  serializer.text1b(operation.desired, SwitchboardWormholeOperation::maximumDesiredBytes);
}

class ScopedArtifactStore {
public:
  String root = {};
  ScopedArtifactStore()
  {
    std::filesystem::create_directories(".run");
    char pattern[] = ".run/prodigy-neuron-artifact-XXXXXX";
    if (char *created = ::mkdtemp(pattern)) root.assign(created);
  }
  ~ScopedArtifactStore()
  {
    if (root.size()) std::filesystem::remove_all(root.c_str());
  }
};

class ArtifactRing final : public TimeoutDispatcher {
public:
  RingDispatcher dispatcher;
  TimeoutPacket deadline = {};
  bool timedOut = false;
  bool shutdown = false;
  ArtifactRing()
  {
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(64, 128, 8, 2, -1, -1, 8);
    deadline.dispatcher = this;
  }
  ~ArtifactRing()
  {
    shutdownRing();
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    RingDispatcher::dispatcher = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;
  }
  void shutdownRing()
  {
    if (shutdown == false)
    {
      Ring::shutdownForExec();
      shutdown = true;
    }
  }
  void arm(uint64_t ms)
  {
    deadline.clear();
    deadline.setTimeoutMs(ms);
    Ring::queueTimeout(&deadline);
  }
  void dispatchTimeout(TimeoutPacket *) override
  {
    timedOut = true;
    Ring::exit = true;
  }
};

class WithdrawalCloseCallbackHub final : public BGPHub {
public:
  uint32_t closeCallbacks = 0;
  void hasShutdownBGP(void) override {}
  void closeHandler(void *socket) override
  {
    closeCallbacks += 1;
    BGPHub::closeHandler(socket);
  }
};

class SwitchboardRingTestAccess {
public:
  static const local_container_subnet6& subnet(const Switchboard& board)
  {
    return board.subnet;
  }
  static void setBoundaryConsumer(Switchboard& board, BPFProgram *router, EthDevice *ingress)
  {
    board.bpf_router = router;
    board.additionalIngressEth = ingress;
  }

  static bool hasAdditionalIngress(const Switchboard& board)
  {
    return board.additionalIngressEth != nullptr;
  }

  static bool retainedAdditionalIngressWitnessMatches(uint32_t witnessedProgramID,
                                                      uint32_t candidateProgramID,
                                                      uint32_t candidateMapCount,
                                                      uint32_t candidateType,
                                                      const char *candidateName,
                                                      uint8_t candidateTag)
  {
    Switchboard::RetainedAdditionalIngressXDPWitness witness = {};
    witness.programID = witnessedProgramID;
    witness.mapCount = candidateMapCount;
    witness.valid = true;
    memset(witness.tag, candidateTag, sizeof(witness.tag));

    struct bpf_prog_info info = {};
    info.id = candidateProgramID;
    info.type = candidateType;
    info.nr_map_ids = candidateMapCount;
    strncpy(reinterpret_cast<char *>(info.name), candidateName, BPF_OBJ_NAME_LEN - 1);
    memset(info.tag, candidateTag, sizeof(info.tag));
    return Switchboard::retainedAdditionalIngressProgramInfoMatches(witness, candidateProgramID, info);
  }

  static bool retainedAdditionalIngressMatchesCurrentFamily(uint32_t candidateProgramID,
                                                            uint32_t currentProgramID,
                                                            uint32_t candidateMapCount,
                                                            uint8_t candidateTag,
                                                            uint8_t currentTag)
  {
    struct bpf_prog_info candidate = {};
    candidate.id = candidateProgramID;
    candidate.type = BPF_PROG_TYPE_XDP;
    candidate.nr_map_ids = candidateMapCount;
    strncpy(reinterpret_cast<char *>(candidate.name), "bal_ingress", BPF_OBJ_NAME_LEN - 1);
    memset(candidate.tag, candidateTag, sizeof(candidate.tag));
    struct bpf_prog_info current = {};
    current.id = currentProgramID;
    current.type = BPF_PROG_TYPE_XDP;
    current.nr_map_ids = candidateMapCount;
    strncpy(reinterpret_cast<char *>(current.name), "bal_ingress", BPF_OBJ_NAME_LEN - 1);
    memset(current.tag, currentTag, sizeof(current.tag));
    return Switchboard::retainedAdditionalIngressProgramMatchesCurrentFamily(candidateProgramID, candidate, current);
  }
};

class TestNeuron final : public Neuron {
public:
  using Neuron::ProcessPeerIdentity;
  using Neuron::WorkerExecEndpointProof;
  using Neuron::WorkerExecSnapshot;
  using Neuron::WorkerExecFault;
  using Neuron::parseWorkerExecFaultDescriptor;
  using Neuron::takeWorkerExecFaultDescriptor;
  using Neuron::postExecDigestFaultDescriptorActive;
  using Neuron::readPostExecDigestFaultDescriptor;

  bool recordWorkerCarrierRetirementForTest(const ProdigyWorkerBundleTransitionBinding& binding,
                                            uint64_t sequence, bool resumedSource)
  {
    ProcessPeerIdentity identity;
    String bootID;
    if (!ProcessPeerIdentity::captureFromProc(::getpid(), identity) ||
        !ProdigyWorkerBundleExecCarrier::readKernelBootID(bootID)) return false;
    retiredWorkerBundleBinding = binding;
    retiredWorkerBundleSequence = sequence;
    retiredWorkerBundleResumedSource = resumedSource;
    retiredWorkerBundlePID = ::getpid();
    retiredWorkerBundleStartTime = identity.startTime;
    retiredWorkerBundleBootID = std::move(bootID);
    return workerBundleRetirementTombstoneProcessMatches(binding, sequence);
  }

  bool workerCarrierRetirementTombstoneMatchesForTest(
      const ProdigyWorkerBundleTransitionBinding& binding, uint64_t sequence) const
  {
    return workerBundleRetirementTombstoneProcessMatches(binding, sequence);
  }

  bool retiredReceiptCannotAdoptEndpointsForTest(const ProdigyWorkerBundleTransitionBinding& binding)
  {
    retiredWorkerExecEvidence.emplace();
    retiredWorkerExecEvidence->binding = binding;
    ProdigyBoundWorkerSwitchboardReset proof;
    proof.binding = binding;
    if (inheritedWorkerBundleResetBinding() || currentWorkerBundleResetEvidence() ||
        !retainBoundWorkerWormholes(proof)) return false;
    ++proof.binding.operationID;
    if (retainBoundWorkerWormholes(proof)) return false;
    proof.binding = binding;
    proof.owners.owners.push_back({1, 1, binding.sourceBundleSHA256});
    return !retainBoundWorkerWormholes(proof);
  }

  bool pendingRetainedApplicationControlBlocksRetirementForTest(
      const ProdigyWorkerBundleTransitionBinding& binding)
  {
    Container container = {};
    container.plan.uuid = 1;
    container.pid = 1;
    container.fd = 3;
    containers.insert_or_assign(container.plan.uuid, &container);
    inheritedWorkerExecSnapshot.emplace();
    inheritedWorkerExecSnapshot->binding = binding;
    ProdigyBoundWorkerSwitchboardReset proof;
    proof.binding = binding;

    const bool withheldWhileConnecting = !workerExecContainerControlsReady() && !retainBoundWorkerWormholes(proof);
    container.pendingRecv = true;
    const bool allowedAfterRearm = workerExecContainerControlsReady() && retainBoundWorkerWormholes(proof);
    container.fd = -1;
    const bool withheldAfterClose = !workerExecContainerControlsReady() && !retainBoundWorkerWormholes(proof);

    inheritedWorkerExecSnapshot.reset();
    containers.erase(container.plan.uuid);
    return withheldWhileConnecting && allowedAfterRearm && withheldAfterClose;
  }

  bool rejectPreparedWorkerBeforeQuiescenceForTest(const ProdigyWorkerBundleTransitionBinding& binding)
  {
    validatedWorkerBundleTransition = binding;
    acceptedWorkerBundleTransitionOperationID = binding.operationID;
    cancelPreparedWorkerExec("fixture preparation failure");
    return !bundleExecQuiescing && !acceptedWorkerBundleTransitionOperationID &&
        validatedWorkerBundleTransition.empty() && refusedWorkerBundlePreparation == binding &&
        !reportRefusedWorkerBundlePreparation(refusedWorkerBundlePreparation);
  }

  void exerciseUnboundBundleTransitionForTest()
  {
    acceptedWorkerBundleTransitionOperationID = 0;
    bundleExecQuiescing = false;
    transitionToNewBundle();
  }

  [[noreturn]] void finishInterruptedWorkerTransition(
      std::shared_ptr<ProdigyPreparedBundleInstall> install, int carrierFD,
      const String& sourceExecutableSHA256, bool publish, bool failExec)
  {
    workerExecInstall = std::move(install);
    workerExecCarrierFD = carrierFD;
    if (!prepareWorkerExecLaunch(sourceExecutableSHA256) ||
        std::getenv("PRODIGY_INTERNAL_WORKER_BUNDLE_EXEC_FD") != nullptr ||
        !(::fcntl(carrierFD, F_GETFD) & FD_CLOEXEC)) _exit(18);

    String failure;
    if (publish && !prodigyPublishPreparedBundleInstall(*workerExecInstall, &failure)) _exit(9);
    if (failExec)
    {
      workerExecForceTargetExecFailure = true;
      if (!ProdigyWorkerBundleExecCarrier::makeInheritable(carrierFD)) _exit(10);
      execWorkerBundle(true);
    }

    // The retry arrives after authority was cleared during the drain.
    acceptedWorkerBundleTransitionOperationID = 0;
    validatedWorkerBundleTransitionIOGeneration = 0;
    bundleExecQuiescing = true;
    transitionToNewBundle();
    _exit(19);
  }

  std::optional<ScopedContainerStoreRoot> storeRootScope;

  NeuronBrainControlStream *retained = nullptr;
  std::vector<NeuronBrainControlStream *> retired = {};
  uint32_t artifactFinishes = 0;
  bool lastArtifactAdopted = false;
  bool lastArtifactSourceCurrent = false;
  std::function<void(bool)> pendingRestoreCompletion = {};
  uint32_t restoreSubmissions = 0;
  uint32_t publishedContainers = 0;
  uint32_t restoredWaitidCalls = 0;

  uint32_t killAcknowledgements = 0;
  uint128_t lastKillAcknowledgement = 0;
  std::vector<std::unique_ptr<Container>> publishedContainerOwners = {};


  ProdigyHostTask<bool> restoreStateUploadNetworkAsync(
      Container *, CoroutineStack *, String *, std::function<bool()> current) override
  {
    co_return co_await ProdigyHostCompletion<bool>([this, current = std::move(current)](std::function<void(bool)> complete) mutable {
      restoreSubmissions += 1;
      pendingRestoreCompletion = [current = std::move(current), complete = std::move(complete)](bool value) mutable {
        complete(current() && value);
      };
    });
  }

  bool beginStateUploadRestoreForTest(std::unique_ptr<Container> container, uint64_t epoch)
  {
    (void)epoch;
    return beginStateUploadRestore(std::move(container), currentStateUploadRestoreRound());
  }

  bool admitRestoreReplayForTest(const ContainerPlan& plan)
  {
    return admitRepeatedStateUploadRestore(plan, {}, currentStateUploadRestoreRound());
  }
  bool restoreBarrierPendingForTest() const { return stateUploadRestoresPending(); }
  using Neuron::readStateUploadProcess;
  using Neuron::stateUploadProcessUsesRoot;

  bool fixtureCgroupRoot = false;

  String containerCgroupInventoryRoot() const override
  {
    // The fresh, empty fixture has no UUID.slice. No host cgroup lookup.
    if (fixtureCgroupRoot) return String(ContainerStoreTestRoot::path().c_str());
    return Neuron::containerCgroupInventoryRoot();
  }

  // The first frame this Neuron queued to the Brain: containerFailed for
  // the held member, with its hold reason.
  bool reportedHeld(uint128_t member, String& reason)
  {
    if (!brain || brain->wBuffer.size() < Message::headerBytes) return false;
    Message *message = reinterpret_cast<Message *>(brain->wBuffer.data());
    if (message->size > brain->wBuffer.size() || NeuronTopic(message->topic) != NeuronTopic::containerFailed) return false;
    uint8_t *args = message->args;
    uint128_t uuid = 0;
    int64_t approxTimeMs = 0;
    int signal = -1;
    bool restarted = true;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    Message::extractArg<ArgumentNature::fixed>(args, approxTimeMs);
    Message::extractArg<ArgumentNature::fixed>(args, signal);
    Message::extractToStringView(args, reason);
    Message::extractArg<ArgumentNature::fixed>(args, restarted);
    return uuid == member && signal == prodigyContainerRecoveryHeldSignal && !restarted && reason.size();
  }

  // A member whose root is still being retired is held alone: the upload
  // is accepted, nothing is adopted and the Brain is told why.
  bool holdsPendingRetirement(NeuronContainerBootstrap& bootstrap)
  {
    if (brain || thisNeuron || fixtureCgroupRoot || ContainerStoreTestRoot::path().empty())
      return false;
    brain = new NeuronBrainControlStream();
    if (brain->isFixedFile || brain->fd >= 0 || brain->commandsRejected) return false;
    prepareBrainReplyBuffer();
    assignFragmentForLazySwitchboardTest(9, 4, 5, 6);
    String serialized, frame;
    BitseryEngine::serialize(serialized, bootstrap);
    NeuronContainerBootstrap decoded = {};
    uint32_t user = 0, execution = 0;
    if (!BitseryEngine::deserializeSafe(serialized, decoded) || decoded.plan.uuid != bootstrap.plan.uuid ||
        decoded.plan.config.deploymentID() != bootstrap.plan.config.deploymentID() ||
        !prodigyDeriveContainerHostIDs(decoded.plan, user, execution) ||
        !ContainerManager::containerInPlaceRetirementPending(decoded.plan.uuid)) return false;
    const auto header = Message::appendHeader(frame, NeuronTopic::stateUpload);
    Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<const uint8_t *>(&lcsubnet6), sizeof(lcsubnet6));
    Message::appendValue(frame, serialized);
    Message::finish(frame, header);

    auto *message = reinterpret_cast<Message *>(frame.data());
    if (!haveFragments() || message->size != frame.size() ||
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) ||
        std::memcmp(message->args, &lcsubnet6, sizeof(lcsubnet6))) return false;

    fixtureCgroupRoot = true;
    neuronHandler(message);
    fixtureCgroupRoot = false;
    String reason;
    const uint128_t held = bootstrap.plan.uuid;
    const bool reported = reportedHeld(held, reason);
    return !brain->commandsRejected && reported &&
           std::string_view(reinterpret_cast<const char *>(reason.data()), reason.size()).find("in-place recovery held") !=
               std::string_view::npos &&
           ContainerManager::heldInPlaceRecoveries.contains(held) &&
           !restoreSubmissions && !publishedContainers && !restoredWaitidCalls && !killAcknowledgements &&
           containers.empty() && !pendingStateUploadRestoreForTest(held) && !stateUploadRestoreOperationExistsForTest(held);
  }

  bool rejectRestoreForTest()
  {
    stateUploadRestoreReplyPending = true;
    withheldInventoryStream = brain;
    // Leave the exact control identity visible to the late completion,
    // without dispatching an actual close from the file fixture.
    const int fd = std::exchange(brain->fd, -1);
    rejectStateUpload();
    brain->fd = fd;
    return brain->commandsRejected && !stateUploadRestoreReplyPending && !withheldInventoryStream;
  }
  void fenceCurrentRestoreControlForTest() { fenceStateUploadRestoresForControl(brain); }
  void assignFragmentForLazySwitchboardTest(uint8_t datacenter, uint8_t machine0, uint8_t machine1, uint8_t machine2)
  {
    lcsubnet6.dpfx = datacenter;
    lcsubnet6.mpfx[0] = machine0;
    lcsubnet6.mpfx[1] = machine1;
    lcsubnet6.mpfx[2] = machine2;
  }
  Switchboard *createLazySwitchboardForTest() { return ensureSwitchboard(); }

  bool pendingStateUploadRestoreForTest(uint128_t uuid) const
  {
    return isPendingContainerLaunch(uuid);
  }

  bool stateUploadRestoreOperationExistsForTest(uint128_t uuid) const
  {
    return pendingStateUploadRestores.contains(uuid);
  }

  bool retainedCandidatePreservedForTest(uint128_t uuid, pid_t pid) const
  {
    auto found = pendingStateUploadRestores.find(uuid);
    return found != pendingStateUploadRestores.end() && found->second != nullptr &&
           found->second->settled && found->second->container != nullptr &&
           found->second->container->pendingDestroy == false && found->second->container->pid == pid &&
           isPendingContainerLaunch(uuid);
  }

  void receivedContainerArtifactFinished(uint64_t, bool adopted, bool sourceCurrent) override
  {
    ++artifactFinishes;
    lastArtifactAdopted = adopted;
    lastArtifactSourceCurrent = sourceCurrent;
  }
  void pushContainer(Container *container) override
  {
    ++publishedContainers;
    publishedContainerOwners.emplace_back(container);
  }
  void queueRestoredStateUploadContainerWaitid(Container *) override { ++restoredWaitidCalls; }
  void popContainer(Container *container) override
  {
    if (container == nullptr) return;
    containers.erase(container->plan.uuid);
    if (container->pid > 0) containerByPid.erase(container->pid);
    RingDispatcher::eraseMultiplexee(container);
  }
  void queueContainerKillAck(uint128_t containerUUID) override
  {
    ++killAcknowledgements;
    lastKillAcknowledgement = containerUUID;
  }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
  bool ensureHostNetworkingReady(String *failure = nullptr) override
  {
    if (failure) failure->clear();
    return true;
  }

  void releasePublishedContainersAfterRingShutdownForTest()
  {
    publishedContainerOwners.clear();
  }

  bool startForArtifactTest(const String& storeRoot)
  {
    storeRootScope.emplace(storeRoot);
    artifactIO = ProdigyArtifactIO::startOwned();
    if (!artifactIO) return false;
    brain = new NeuronBrainControlStream();
    brain->connected = true;
    brain->fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    return brain->fd >= 0;
  }

  bool submit(uint64_t deploymentID, String&& blob)
  {
    return queueReceivedContainerArtifact(brain, deploymentID, std::move(blob));
  }

  void replaceBrainWithoutClosing(void)
  {
    if (brain != nullptr)
    {
      fenceStateUploadRestoresForControl(brain);
      resetContainerLaunchControlForBrainReplacement();
    }
    if (retained != nullptr) retired.push_back(retained);
    retained = brain;
    brain = new NeuronBrainControlStream();
    brain->connected = true;
    brain->fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  }

  void retainPendingDownload(uint64_t deploymentID)
  {
    pendingContainerDownloads.insert(deploymentID, nullptr);
  }

  bool hasPendingDownload(uint64_t deploymentID)
  {
    return pendingContainerDownloads.contains(deploymentID);
  }

  bool stored(uint64_t deploymentID, const String& expectedBlob) const
  {
    String path = ContainerStore::pathForContainerImage(deploymentID);
    struct stat metadata = {};
    if (::stat(path.c_str(), &metadata) != 0 || S_ISREG(metadata.st_mode) == false) return false;
    String storedBlob = {};
    Filesystem::openReadAtClose(-1, path, storedBlob);
    if (storedBlob.size() != expectedBlob.size()) return false;
    String expectedDigest = {};
    String storedDigest = {};
    return prodigyComputeSHA256Hex(expectedBlob, expectedDigest) &&
           prodigyComputeSHA256Hex(storedBlob, storedDigest) && expectedDigest == storedDigest;
  }

  bool artifactFinished(void) const { return artifactFinishes > 0; }
  void runFailedContainerArtifactGCForTest(void) { cleanupExpiredFailedContainerArtifacts(); }

  bool quiesceArtifactIOForTest()
  {
    if (artifactIO == nullptr && storageTelemetryIO == nullptr) return true;
    if (quiesceArtifactIOForBundleExec() == false) return false;
    storageTelemetryIO.reset();
    artifactIO.reset();
    return true;
  }


  void queueReplacementControl()
  {
    installedBundleDigest.assign("test-installed-bundle-digest"_ctv);
    installedBundleDigestReady = true;
    brain->pendingSend = true; // Inspect the same accepted-stream queue before I/O submission.
    queueAttestedInitialBrainControlFrames(brain);
  }

  int pendingDownloadRequests(uint64_t deploymentID)
  {
    int requests = 0;
    uint64_t offset = 0;
    while (offset + Message::headerBytes <= brain->wBuffer.size())
    {
      Message *message = reinterpret_cast<Message *>(brain->wBuffer.data() + offset);
      if (message->size < Message::headerBytes || offset + message->size > brain->wBuffer.size()) return -1;
      if (NeuronTopic(message->topic) == NeuronTopic::requestContainerBlob)
      {
        if (message->size < Message::headerBytes + sizeof(uint64_t)) return -1;
        uint8_t *args = message->args;
        uint64_t receivedDeploymentID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, receivedDeploymentID);
        if (receivedDeploymentID == deploymentID) ++requests;
      }
      offset += message->size;
    }
    return offset == brain->wBuffer.size() ? requests : -1;
  }

  std::function<void(bool)> prepareWormholeOperationReply(SwitchboardWormholeOperation operation)
  {
    return wormholeOperationReply(std::move(operation));
  }

  std::function<void(bool)> prepareWormholeContainerRefresh(Container *container)
  {
    return wormholeContainerRefresh(container);
  }

  bool buildContainerWormholeDesiredStateForTest(const Vector<Wormhole>& wormholes,
                                                 SwitchboardWormholeDesiredState& desired)
  {
    return buildContainerWormholeDesiredState(wormholes, desired);
  }


  void trackContainerForReplyTest(Container *container)
  {
    containers.insert_or_assign(container->plan.uuid, container);
  }

  void trackContainerForStorageTelemetryTest(Container *container)
  {
    containers.insert_or_assign(container->plan.uuid, container);
  }

  void untrackContainerForStorageTelemetryTest(uint128_t uuid)
  {
    containers.erase(uuid);
    metricSampleStateByContainer.erase(uuid);
    if (storageTelemetryCursorSet && storageTelemetryCursor == uuid) storageTelemetryCursorSet = false;
  }

  void sampleStorageTelemetryForTest(uint64_t nowNs)
  {
    collectContainerMetricsAndForward(nowNs);
  }

  bool sampleStorageTelemetrySynchronouslyForTest(const Container *container, uint64_t& utilPct)
  {
    String path = {};
    uint64_t usageBytes = 0;
    return containerStoragePayloadPath(container, path) && approximateDirectoryUsageBytes(path, usageBytes) &&
        storageUtilPctForUsage(container, usageBytes, utilPct);
  }

  bool storageTelemetryInFlightForTest(void) const { return storageTelemetryInFlight != 0; }

  bool queueStorageTelemetryBlockerForTest(std::atomic<bool>& entered, std::atomic<bool>& release)
  {
    return ensureStorageTelemetryIO() && storageTelemetryIO->submit(0,
        [&entered, &release] { entered.store(true); while (!release.load()) usleep(1'000); },
        [] {}, [](std::exception_ptr) {});
  }

  uint32_t storageMetricMessagesForTest(uint128_t first, uint128_t second) const
  {
    if (brain == nullptr) return 0;
    uint32_t found = 0;
    uint64_t offset = 0;
    while (offset + Message::headerBytes <= brain->wBuffer.size())
    {
      Message *message = reinterpret_cast<Message *>(brain->wBuffer.data() + offset);
      if (message->size < Message::headerBytes || offset + message->size > brain->wBuffer.size()) return 0;
      if (NeuronTopic(message->topic) == NeuronTopic::containerStatistics)
      {
        uint8_t *args = message->args;
        uint64_t deploymentID = 0, key = 0, value = 0;
        uint128_t uuid = 0;
        int64_t sampleTimeMs = 0;
        Message::extractArg<ArgumentNature::fixed>(args, deploymentID);
        Message::extractArg<ArgumentNature::fixed>(args, uuid);
        Message::extractArg<ArgumentNature::fixed>(args, sampleTimeMs);
        Message::extractArg<ArgumentNature::fixed>(args, key);
        Message::extractArg<ArgumentNature::fixed>(args, value);
        if ((uuid == first || uuid == second) && key == ProdigyMetrics::runtimeContainerStorageUtilPctKey()) ++found;
      }
      offset += message->size;
    }
    return found;
  }

  void clearBrainBufferForStorageTelemetryTest(void)
  {
    if (brain != nullptr) brain->wBuffer.clear();
  }

  void untrackContainerForReplyTest(uint128_t uuid)
  {
    containers.erase(uuid);
  }

  void prepareContainerReplyBuffer(Container *container)
  {
    container->wBuffer.clear();
    container->pendingSend = true; // Inspect the queued container reply without I/O.
  }

  bool readContainerWormholeRefresh(Container *container, String& serialized) const
  {
    if (container == nullptr || container->wBuffer.size() < Message::headerBytes) return false;
    Message *message = reinterpret_cast<Message *>(container->wBuffer.data());
    if (message->size != container->wBuffer.size() || ContainerTopic(message->topic) != ContainerTopic::wormholesRefresh)
      return false;
    uint8_t *args = message->args;
    Message::extractToStringView(args, serialized);
    return true;
  }

  void prepareBrainReplyBuffer(void)
  {
    brain->wBuffer.clear();
    brain->pendingSend = true; // Keep the reply in the accepted-stream buffer for inspection.
  }

  bool readWormholeOperationReply(SwitchboardWormholeOperation& operation) const
  {
    if (brain == nullptr || brain->wBuffer.size() < Message::headerBytes) return false;
    Message *message = reinterpret_cast<Message *>(brain->wBuffer.data());
    if (message->size != brain->wBuffer.size() || NeuronTopic(message->topic) != NeuronTopic::openSwitchboardWormholes)
      return false;
    uint8_t *args = message->args;
    String serialized = {};
    Message::extractToStringView(args, serialized);
    return BitseryEngine::deserializeSafe(serialized, operation);
  }

  bool replyBufferEmpty(void) const { return brain == nullptr || brain->wBuffer.size() == 0; }

  void advanceBrainGenerationForReplyTest(void) { ++brain->ioGeneration; }
  void deactivateBrainForReplyTest(void) { brain->connected = false; }
  void reactivateBrainForReplyTest(void) { brain->connected = true; }
  void expireReplyLifetimeForTest(void) { asyncOperationLifetime.reset(); }
  void restoreReplyLifetimeForTest(void) { asyncOperationLifetime = std::make_shared<uint8_t>(0); }
  void prepareBrainForArtifactTest(void)
  {
    brain->wBuffer.clear();
    brain->pendingSend = false;
    brain->connected = true;
  }

  using Neuron::completeDeferredHardwareInventoryIfReady;
  using Neuron::deferredHardwareInventoryInFlight;
  using Neuron::deferredHardwareInventoryRetryAttempts;
  using Neuron::deferredHardwareInventoryRetryDelayMs;
  using Neuron::deferredHardwareInventoryRetryWake;
  using Neuron::latestHardwareProfileIfReady;
  using Neuron::scheduleDeferredHardwareInventoryRetry;

  void finishHardwareProbeForTest(bool complete)
  {
    DeferredHardwareInventoryResult result;
    result.hardware.inventoryComplete = complete;
    BitseryEngine::serialize(result.serializedHardwareProfile, result.hardware);
    std::lock_guard lock(deferredHardwareInventoryMutex);
    deferredHardwareInventoryReady = std::move(result);
    deferredHardwareInventoryInFlight = true;
  }

  ~TestNeuron()
  {
    // main() keeps this owner alive until quiesceForExec observes the terminal
    // raw-poll cancellation CQE. Do not destroy it beside Ring shutdown.
    if (artifactIO != nullptr || storageTelemetryIO != nullptr) std::abort();
    if (brain && brain->fd >= 0) ::close(brain->fd);
    if (retained && retained->fd >= 0) ::close(retained->fd);
    for (NeuronBrainControlStream *stream : retired)
    {
      if (stream && stream->fd >= 0) ::close(stream->fd);
      delete stream;
    }
    delete brain;
    delete retained;
    brain = nullptr;
    retained = nullptr;
  }
};

static bool loadFixture(String& blob)
{
  const char *path = ::getenv("PRODIGY_TEST_APP_ARTIFACT");
  if (path == nullptr || path[0] == '\0') return false;
  Filesystem::openReadAtClose(-1, String(path), blob);
  String header = {};
  String headerText = prodigyDiscombobulatorBlobHeaderText();
  header.assign(blob.substr(0, headerText.size(), Copy::yes));
  String failure = {};
  return blob.size() > headerText.size() && prodigyValidateDiscombobulatorBlobHeaderText(header, &failure);
}

// The deadline is a hang guard, not a latency budget: each caller asserts its
// property once done() holds. On a loaded shared host one hashed, synced and
// published artifact can take seconds.
static constexpr uint64_t artifactRingHangGuardMs = 60'000;

static void runRingUntil(ArtifactRing& ring, const std::function<bool()>& done, uint64_t guardMs = artifactRingHangGuardMs)
{
  Ring::exit = false;
  TimeoutPacket tick = {};
  class Tick final : public TimeoutDispatcher {
  public:
    TimeoutPacket *packet = nullptr;
    std::function<bool()> done = {};
    void dispatchTimeout(TimeoutPacket *) override
    {
      if (done()) { Ring::exit = true; return; }
      packet->clear();
      packet->setTimeoutMs(5);
      Ring::queueTimeout(packet);
    }
  } tickDispatcher;
  tick.dispatcher = &tickDispatcher;
  tickDispatcher.packet = &tick;
  tickDispatcher.done = done;
  tick.setTimeoutMs(5);
  Ring::queueTimeout(&tick);
  ring.arm(guardMs);
  Ring::start();
  Ring::exit = false;
}

class ArtifactMaterializationTask final {
public:
  bool completed = false;
  bool result = true;
  String failure = {};

  void start(Container *container, const String& path, uint64_t admissionGeneration)
  {
    result = co_await ContainerManager::materializeContainerArtifactAsync(
        container, path.substr(0, path.size(), Copy::yes), admissionGeneration, &failure);
    completed = true;
  }
};

class ContainerArtifactVerificationTest final {
public:
  bool completed = false;
  bool result = true;
  bool nextJobAdmitted = false;
  String failure = {};

  void start(const String& path, const String& digest, uint64_t bytes,
             uint128_t uuid, uint64_t admissionGeneration, ProdigyArtifactIO *handoff = nullptr)
  {
    result = co_await ContainerManager::verifyCompressedContainerBlobAsync(
        path, digest, bytes, uuid, admissionGeneration, &failure);
    if (result && handoff)
    {
      nextJobAdmitted = handoff->submit(0, [] {}, [] {}, [](std::exception_ptr) {});
    }
    completed = true;
  }
};

class ArtifactMaterializationPulse final : public TimeoutDispatcher {
public:
  std::atomic<bool> *workerEntered = nullptr;
  bool *completed = nullptr;
  bool firedWhileWorkerBlocked = false;

  void dispatchTimeout(TimeoutPacket *) override
  {
    // The operation itself must still be suspended behind the worker. An
    // inline implementation can leave an unrelated worker busy yet complete
    // this launch before the Ring gets its timer turn.
    firedWhileWorkerBlocked = workerEntered != nullptr && workerEntered->load() &&
        completed != nullptr && *completed == false;
  }
};

static bool waitForArtifactWorker(std::atomic<bool>& entered)
{
  for (uint32_t attempt = 0; attempt != 100; ++attempt)
  {
    if (entered.load()) return true;
    usleep(1'000);
  }
  return entered.load();
}

static void testContainerMaterializationYieldsRingAndFencesRetirement(TestSuite& suite)
{
  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  const bool started = store.root.size() != 0 && neuron.startForArtifactTest(store.root);
  suite.expect(started, "container_materialization_test_starts_artifact_worker");
  if (!started)
  {
    thisNeuron = savedNeuron;
    return;
  }

  auto queueBlocker = [&](std::atomic<bool>& entered) {
    ProdigyArtifactIO *io = neuron.containerArtifactIO();
    return io != nullptr && io->submit(
        0,
        [&entered] { entered.store(true); usleep(250'000); },
        [] {},
        [](std::exception_ptr) {});
  };
  auto queuePulse = [&](std::atomic<bool>& entered, ArtifactMaterializationTask& task,
                        ArtifactMaterializationPulse& pulse, TimeoutPacket& packet) {
    pulse.workerEntered = &entered;
    pulse.completed = &task.completed;
    packet.dispatcher = &pulse;
    packet.clear();
    packet.setTimeoutMs(25);
    Ring::queueTimeout(&packet);
  };

  Container valid = {};
  valid.plan.uuid = uint128_t(0xc011a001);
  valid.name.assignItoa(valid.plan.uuid);
  const uint64_t validGeneration = neuron.beginPendingContainerLaunch(valid.plan);
  std::atomic<bool> validWorkerEntered {false};
  suite.expect(validGeneration != 0 && queueBlocker(validWorkerEntered) && waitForArtifactWorker(validWorkerEntered),
               "container_materialization_test_queues_blocking_predecessor");
  ArtifactMaterializationTask validTask = {};
  validTask.start(&valid, "/prodigy-unit-intentionally-absent-image"_ctv, validGeneration);
  ArtifactMaterializationPulse validPulse = {};
  TimeoutPacket validPacket = {};
  queuePulse(validWorkerEntered, validTask, validPulse, validPacket);
  runRingUntil(ring, [&] { return validTask.completed; });
  suite.expect(ring.timedOut == false && validPulse.firedWhileWorkerBlocked,
               "container_materialization_worker_leaves_ring_timers_responsive");
  suite.expect(validTask.completed && !validTask.result && validTask.failure.size() > 0 &&
                   neuron.isPendingContainerLaunch(valid.plan.uuid),
               "container_materialization_valid_admission_reports_worker_failure_without_retiring_launch");
  neuron.finishPendingContainerLaunch(valid.plan.uuid, validGeneration);

  ring.timedOut = false;
  Container stale = {};
  stale.plan.uuid = uint128_t(0xc011a002);
  stale.name.assignItoa(stale.plan.uuid);
  const uint64_t staleGeneration = neuron.beginPendingContainerLaunch(stale.plan);
  std::atomic<bool> staleWorkerEntered {false};
  suite.expect(staleGeneration != 0 && queueBlocker(staleWorkerEntered) && waitForArtifactWorker(staleWorkerEntered),
               "container_materialization_test_queues_stale_predecessor");
  ArtifactMaterializationTask staleTask = {};
  staleTask.start(&stale, "/prodigy-unit-intentionally-absent-image"_ctv, staleGeneration);
  neuron.finishPendingContainerLaunch(stale.plan.uuid, staleGeneration);
  ArtifactMaterializationPulse stalePulse = {};
  TimeoutPacket stalePacket = {};
  queuePulse(staleWorkerEntered, staleTask, stalePulse, stalePacket);
  runRingUntil(ring, [&] { return staleTask.completed; });
  suite.expect(ring.timedOut == false && stalePulse.firedWhileWorkerBlocked,
               "container_materialization_retired_launch_still_leaves_ring_timers_responsive");
  suite.expect(staleTask.completed && !staleTask.result && !neuron.isPendingContainerLaunch(stale.plan.uuid) &&
                   staleTask.failure.equal("container launch retired during artifact preparation"_ctv),
               "container_materialization_retired_launch_rejects_late_worker_completion_and_finishes_admission");

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  suite.expect(ring.timedOut == false, "container_materialization_test_quiesces_artifact_worker_before_ring_shutdown");
  thisNeuron = savedNeuron;
}

// The 3-hour failed-container GC walks and removes the whole retention tree.
// It runs as an artifact-worker job, so the Neuron's Ring returns at once
// even while the worker is busy, and one pass runs at a time.
static void testFailedContainerArtifactGCRunsOnWorker(TestSuite& suite)
{
  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  const bool started = store.root.size() != 0 && neuron.startForArtifactTest(store.root);
  suite.expect(started, "failed_artifact_gc_test_starts_artifact_worker");
  if (!started)
  {
    thisNeuron = savedNeuron;
    return;
  }
  const std::filesystem::path retention = std::filesystem::absolute(std::filesystem::path(store.root.c_str()) / "failed-containers");
  const std::filesystem::path expired = retention / "77" / "15947919734958006185" / "1000";
  std::filesystem::create_directories(expired);
  std::ofstream(expired / "crashreport.txt") << "crash=segv\n";
  const struct timespec old[2] = {{.tv_sec = 1'000, .tv_nsec = 0}, {.tv_sec = 1'000, .tv_nsec = 0}};
  suite.expect(::utimensat(AT_FDCWD, expired.c_str(), old, 0) == 0, "failed_artifact_gc_test_ages_bundle");
  prodigySetFailedContainerArtifactRootOverride(String(retention.c_str()));

  std::atomic<bool> entered {false};
  std::atomic<bool> release {false};
  ProdigyArtifactIO *io = neuron.containerArtifactIO();
  suite.expect(io != nullptr && io->submit(
                   0,
                   [&] {
                     entered.store(true);
                     const auto cap = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                     while (!release.load() && std::chrono::steady_clock::now() < cap) usleep(1'000);
                   },
                   [] {},
                   [](std::exception_ptr) {}) &&
                   waitForArtifactWorker(entered),
               "failed_artifact_gc_test_blocks_worker");
  neuron.runFailedContainerArtifactGCForTest();
  suite.expect(std::filesystem::exists(expired), "failed_artifact_gc_does_not_walk_the_tree_on_the_ring");
  neuron.runFailedContainerArtifactGCForTest();
  release.store(true);
  runRingUntil(ring, [&] { return !std::filesystem::exists(retention / "77"); });
  suite.expect(ring.timedOut == false && !std::filesystem::exists(retention / "77"), "failed_artifact_gc_removes_expired_bundle_on_worker");

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  suite.expect(ring.timedOut == false, "failed_artifact_gc_test_quiesces_artifact_worker");
  prodigySetFailedContainerArtifactRootOverride(String());
  thisNeuron = savedNeuron;
}

// A live isolated-core defrag (opt-in; a disposable guest's cgroup root, in a
// private mount namespace):
// real cpuset partitions, busy pinned threads, moves on the artifact worker.
// Two requesters queue on one defrag; one owner is destroyed while its move
// runs and another is deleted outright. Every core must end booked to exactly
// one live owner, every moved partition must hold its new range with each
// thread on its core, and the Ring must keep turning throughout.
class IsolatedCoreRequest final {
public:
  bool completed = false;
  bool result = false;
  void start(Container *container)
  {
    result = co_await ContainerManager::allocateCores(container);
    completed = true;
  }
};

namespace IsolatedDefragLive {

std::string readText(const std::string& path)
{
  std::ifstream file(path);
  std::string value((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  while (!value.empty() && (value.back() == '\n' || value.back() == ' ')) value.pop_back();
  return value;
}

bool writeText(const std::string& path, const std::string& value)
{
  const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const bool ok = ::write(fd, value.data(), value.size()) == ssize_t(value.size());
  ::close(fd);
  return ok;
}

std::string range(uint16_t low, uint16_t count)
{
  return count == 1 ? std::to_string(low) : std::to_string(low) + "-" + std::to_string(low + count - 1);
}

struct Owner {
  std::string name;
  uint16_t low = 0, count = 0;
  Container *container = nullptr;
  pid_t pid = -1;
  int quit = -1;
  std::string slice;
};

// A container process in leaf: one busy thread pinned to each of its cores.
bool spawn(Owner& owner)
{
  int pipeFDs[2];
  if (::pipe2(pipeFDs, O_CLOEXEC) != 0) return false;
  const pid_t pid = ::fork();
  if (pid < 0) return false;
  if (pid == 0)
  {
    ::close(pipeFDs[1]);
    if (!writeText(owner.slice + "/leaf/cgroup.procs", "0")) _exit(3);
    static std::atomic<bool> stop {false};
    for (uint16_t index = 0; index < owner.count; ++index)
    {
      pthread_t thread;
      static uint16_t cores[256];
      cores[index] = uint16_t(owner.low + index);
      if (pthread_create(&thread, nullptr, [](void *argument) -> void * {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(*static_cast<uint16_t *>(argument), &set);
            (void)sched_setaffinity(0, sizeof(set), &set);
            while (!stop.load(std::memory_order_relaxed)) { for (volatile int spin = 0; spin < 10'000; ++spin) {} }
            return nullptr;
          }, &cores[index]) != 0) _exit(4);
    }
    char byte;
    (void)::read(pipeFDs[0], &byte, 1);
    _exit(0);
  }
  ::close(pipeFDs[0]);
  owner.pid = pid;
  owner.quit = pipeFDs[1];
  return true;
}

// The threads of the process pinned to one core each, as a sorted core list.
std::vector<int> pinnedCores(pid_t pid)
{
  std::vector<int> cores;
  std::error_code error;
  for (const auto& task : std::filesystem::directory_iterator("/proc/" + std::to_string(pid) + "/task", error))
  {
    // The main thread is not pinned; in a one-core cpuset it still reads as one core.
    const pid_t tid = pid_t(std::atoi(task.path().filename().c_str()));
    if (tid == pid) continue;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(tid, sizeof(set), &set) != 0) continue;
    if (CPU_COUNT(&set) != 1) continue;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
      if (CPU_ISSET(cpu, &set)) cores.push_back(cpu);
  }
  std::sort(cores.begin(), cores.end());
  return cores;
}

void stop(Owner& owner)
{
  if (owner.quit >= 0) { ::close(owner.quit); owner.quit = -1; }
  if (owner.pid > 1)
  {
    // Later children inherited this pipe's write end, so the close alone
    // need not wake it; the process is this test's own child.
    (void)prodigyTestKill(owner.pid, SIGKILL);
    int status = 0;
    (void)::waitpid(owner.pid, &status, 0);
    owner.pid = -1;
  }
  (void)::rmdir((owner.slice + "/leaf").c_str());
  (void)writeText(owner.slice + "/cpuset.cpus.partition", "member");
  (void)::rmdir(owner.slice.c_str());
}

class RingPulse final : public TimeoutDispatcher {
public:
  TimeoutPacket packet = {};
  int64_t lastNs = 0, longestGapNs = 0;
  uint64_t pulses = 0;
  std::function<void()> onPulse;
  static int64_t now()
  {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return int64_t(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
  }
  void arm()
  {
    packet.dispatcher = this;
    packet.clear();
    packet.setTimeoutMs(1);
    Ring::queueTimeout(&packet);
  }
  void dispatchTimeout(TimeoutPacket *) override
  {
    const int64_t at = now();
    if (lastNs) longestGapNs = std::max(longestGapNs, at - lastNs);
    lastNs = at;
    ++pulses;
    if (onPulse) onPulse();
    arm();
  }
};

} // namespace IsolatedDefragLive

static int testIsolatedCoreDefragLive(TestSuite& suite)
{
  using namespace IsolatedDefragLive;
  if (const char *enabled = std::getenv("PRODIGY_ISOLATED_DEFRAG_LIVE"); !enabled || std::strcmp(enabled, "1") != 0)
  {
    std::puts("SKIP: set PRODIGY_ISOLATED_DEFRAG_LIVE=1 as the only user of a disposable guest's cgroup root");
    return 77;
  }
  const std::string base = "/sys/fs/cgroup";
  prodigyTestRequireCgroupBoundary(base.c_str());
  if (readText(base + "/cpuset.cpus.effective") != "0-13")
  {
    std::fprintf(stderr, "FAIL: needs a 14-CPU guest root\n");
    return EXIT_FAILURE;
  }
  // systemd may have turned the root's cpuset off; enable it for the test
  // and put it back as found.
  const bool cpusetWasEnabled = readText(base + "/cgroup.subtree_control").find("cpuset") != std::string::npos;
  const std::string runner = base + "/defrag-live-runner", pool = base + "/defrag-live-pool";
  const bool built = (cpusetWasEnabled || writeText(base + "/cgroup.subtree_control", "+cpuset")) &&
                     ::mkdir(runner.c_str(), 0755) == 0 && writeText(runner + "/cgroup.procs", "0") &&
                     ::mkdir(pool.c_str(), 0755) == 0 && writeText(pool + "/cpuset.cpus", "2-13") &&
                     writeText(pool + "/cpuset.cpus.partition", "root") && writeText(pool + "/cgroup.subtree_control", "+cpuset");
  suite.expect(built && readText(pool + "/cpuset.cpus.partition") == "root", "defrag_live_builds_a_root_partition_pool");
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(pool.c_str()));

  // Cores 0-1 reserved. B 3-4, C 5-6, F 8-9, G 11; free 2, 7, 10, 12, 13:
  // no three contiguous.
  Owner owners[4] = {{"defragB", 3, 2}, {"defragC", 5, 2}, {"defragF", 8, 2}, {"defragG", 11, 1}};
  Owner &ownerB = owners[0], &ownerC = owners[1], &ownerF = owners[2], &ownerG = owners[3];
  bool spawned = built;
  for (Owner& owner : owners)
  {
    owner.slice = pool + "/" + owner.name + ".slice";
    spawned = spawned && ::mkdir(owner.slice.c_str(), 0755) == 0 && writeText(owner.slice + "/cpuset.cpus", range(owner.low, owner.count)) &&
              writeText(owner.slice + "/cpuset.cpus.partition", "root") && ::mkdir((owner.slice + "/leaf").c_str(), 0755) == 0 &&
              spawn(owner);
  }
  suite.expect(spawned, "defrag_live_starts_pinned_containers_in_partitions");
  usleep(200'000);
  for (Owner& owner : owners)
  {
    std::vector<int> want;
    for (uint16_t index = 0; index < owner.count; ++index) want.push_back(owner.low + index);
    suite.expect(spawned && pinnedCores(owner.pid) == want, "defrag_live_threads_start_pinned");
  }

  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  const bool started = spawned && store.root.size() != 0 && neuron.startForArtifactTest(store.root);
  suite.expect(started, "defrag_live_starts_artifact_worker");
  neuron.lcoreCount = 14;
  std::memset(neuron.lcores, 0, sizeof(neuron.lcores));
  uint128_t uuid = 0xdef0;
  auto makeContainer = [&](const char *name, uint16_t count) {
    Container *container = new Container();
    container->plan.uuid = ++uuid;
    container->plan.config.nLogicalCores = count;
    container->name.assign(name);
    neuron.containers.insert_or_assign(container->plan.uuid, container);
    return container;
  };
  for (Owner& owner : owners)
  {
    owner.container = makeContainer(owner.name.c_str(), owner.count);
    for (uint16_t index = 0; index < owner.count; ++index)
    {
      owner.container->lcores[index] = uint16_t(owner.low + index);
      neuron.lcores[owner.low + index] = owner.count;
    }
    owner.container->isolatedCoresHeld = true;
  }
  Container *requesterD = makeContainer("defragD", 3), *requesterE = makeContainer("defragE", 3);

  // Each move waits behind a gate on the worker, so every step is observed
  // on the Ring before it runs: C is destroyed (its cores released) while
  // its move is queued, G is deleted outright while its move is queued.
  ProdigyArtifactIO *io = started ? neuron.containerArtifactIO() : nullptr;
  std::shared_ptr<std::atomic<bool>> gate;
  auto closeGate = [&] {
    auto next = std::make_shared<std::atomic<bool>>(false);
    const bool submitted = io && io->submit(0, [next] {
      const auto cap = std::chrono::steady_clock::now() + std::chrono::seconds(20);
      while (!next->load() && std::chrono::steady_clock::now() < cap) usleep(200);
    }, [] {}, [](std::exception_ptr) {});
    if (gate) gate->store(true);
    gate = next;
    return submitted;
  };
  suite.expect(closeGate(), "defrag_live_gates_the_worker");

  std::vector<std::string> movesSeen;
  bool releasedC = false, deletedG = false;
  Container *lastMoving = nullptr;
  RingPulse pulse;
  pulse.onPulse = [&] {
    Container *moving = nullptr;
    for (const auto& [id, container] : neuron.containers)
      if (container->isolatedCoresMoving) moving = container;
    if (moving == nullptr || moving == lastMoving) return;
    lastMoving = moving;
    movesSeen.push_back(std::string(reinterpret_cast<const char *>(moving->name.data()), moving->name.size()));
    if (moving == ownerC.container && !releasedC)
    {
      ContainerManager::releaseIsolatedCores(moving);
      releasedC = true;
    }
    if (moving == ownerF.container && ownerC.pid > 0)
    {
      // C's destroy finishes before the next move onto its old cores, as
      // the Neuron's cgroup removal would; not counted as a Ring gap.
      stop(ownerC);
      pulse.lastNs = RingPulse::now();
    }
    if (moving == ownerG.container && !deletedG)
    {
      neuron.containers.erase(moving->plan.uuid);
      delete moving;
      ownerG.container = nullptr;
      deletedG = true;
      lastMoving = nullptr;
    }
    (void)closeGate();
  };

  IsolatedCoreRequest requestD, requestE;
  if (started)
  {
    requestD.start(requesterD);
    requestE.start(requesterE);
    suite.expect(!requestD.completed && !requestE.completed, "defrag_live_both_requesters_wait_on_one_defrag");
    pulse.arm();
    runRingUntil(ring, [&] { return requestD.completed && requestE.completed; });
  }
  if (gate) gate->store(true);
  std::string order;
  for (const std::string& name : movesSeen) order += name + " ";
  std::fprintf(stderr, "defrag live: moves=%s pulses=%llu longest Ring gap=%.3f ms D=%s E=%s\n", order.c_str(),
               (unsigned long long)pulse.pulses, double(pulse.longestGapNs) / 1e6,
               range(requesterD->lcores[0], 3).c_str(), range(requesterE->lcores[0], 3).c_str());
  suite.expect(ring.timedOut == false && requestD.result && requestE.result, "defrag_live_both_requesters_get_cores");
  suite.expect(releasedC && deletedG, "defrag_live_destroys_and_deletes_owners_mid_move");
  suite.expect(pulse.longestGapNs < 50'000'000, "defrag_live_ring_never_blocks_for_50ms");

  // Every booked core belongs to exactly one live holder, and the requesters
  // do not overlap.
  uint16_t holders[256] = {};
  bool consistent = true;
  for (const auto& [id, container] : neuron.containers)
  {
    if (!container->isolatedCoresHeld) continue;
    for (uint32_t index = 0; index < container->plan.logicalCores(); ++index)
    {
      const uint16_t core = container->lcores[index];
      consistent = consistent && neuron.lcores[core] == container->plan.logicalCores() && holders[core]++ == 0 &&
                   (index == 0 || core == container->lcores[index - 1] + 1);
    }
  }
  for (uint16_t core = 0; core < 14; ++core) consistent = consistent && ((neuron.lcores[core] != 0) == (holders[core] != 0));
  suite.expect(consistent, "defrag_live_every_booked_core_has_exactly_one_live_holder");
  suite.expect(!ownerC.container->isolatedCoresHeld && !ownerC.container->isolatedCoresMoving,
               "defrag_live_a_destroy_during_the_move_releases_the_cores_after_it");

  // The kernel agrees for the owners still held: each partition holds its
  // booked range and each thread sits on its core.
  for (Owner* owner : {&ownerB, &ownerF})
  {
    const uint16_t low = owner->container->lcores[0];
    std::vector<int> want;
    for (uint16_t index = 0; index < owner->count; ++index) want.push_back(low + index);
    suite.expect(readText(owner->slice + "/cpuset.cpus.effective") == range(low, owner->count) &&
                     readText(owner->slice + "/cpuset.cpus.partition") == "root" && readText(owner->slice + "/cgroup.freeze") == "0" &&
                     pinnedCores(owner->pid) == want,
                 "defrag_live_a_moved_owner_holds_its_booked_range_and_pins");
    suite.expect(low < owner->low, "defrag_live_owner_moved_left");
  }

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  for (const auto& [id, container] : neuron.containers) delete container;
  neuron.containers.clear();
  thisNeuron = savedNeuron;
  for (Owner& owner : owners) stop(owner);
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
  (void)writeText(pool + "/cpuset.cpus.partition", "member");
  (void)writeText(base + "/cgroup.procs", "0");
  bool cleaned = ::rmdir(pool.c_str()) == 0 && ::rmdir(runner.c_str()) == 0;
  if (!cpusetWasEnabled) cleaned = writeText(base + "/cgroup.subtree_control", "-cpuset") && cleaned;
  suite.expect(cleaned, "defrag_live_removes_its_cgroups");
  std::fprintf(stderr, "ISOLATED_DEFRAG_LIVE passed=%d failed=%d\n", suite.passed, suite.failed);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

// Destroying a container whose killed processes have not all exited yet
// must not hold the Neuron's Ring: the cgroup tree is removed by a Ring timer
// once it empties.
static void testCgroupTreeRemovalRetriesOnTheRing(TestSuite& suite)
{
  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  const std::filesystem::path slice = std::filesystem::absolute(std::filesystem::path(store.root.c_str()) / "fake.slice");
  std::filesystem::create_directories(slice / "leaf");
  std::filesystem::create_directories(slice / "background");
  std::filesystem::create_directories(slice / "isolated.0");
  std::ofstream(slice / "leaf" / "still-populated") << "1";
  String path = {};
  path.assign(slice.c_str());

  const auto started = std::chrono::steady_clock::now();
  ContainerCgroupTreeRemoval::start(path, 1, uint128_t(0xc6));
  const auto tookUs = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count();
  suite.expect(tookUs < 5'000 && ContainerCgroupTreeRemoval::live() == 1 && std::filesystem::exists(slice / "leaf"),
               "cgroup_tree_removal_returns_at_once_while_the_tree_is_populated");
  std::filesystem::remove(slice / "leaf" / "still-populated");
  runRingUntil(ring, [&] { return ContainerCgroupTreeRemoval::live() == 0; });
  suite.expect(ring.timedOut == false && std::filesystem::exists(slice) == false,
               "cgroup_tree_removal_removes_the_tree_once_it_empties");

  std::filesystem::remove_all(slice);
}

static void testContainerArtifactVerificationYieldsAndFencesLaunch(TestSuite& suite)
{
  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  const bool started = store.root.size() != 0 && neuron.startForArtifactTest(store.root);
  suite.expect(started, "container_artifact_verification_starts_worker");
  if (!started) { thisNeuron = savedNeuron; return; }

  String validPath = {};
  validPath.snprintf<"{}/valid.zst"_ctv>(store.root);
  String validBlob = {};
  const bool fixtureLoaded = loadFixture(validBlob);
  suite.expect(fixtureLoaded,
               "container_artifact_verification_loads_discombobulator_built_fixture");
  if (!fixtureLoaded)
  {
    runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
    thisNeuron = savedNeuron;
    return;
  }
  suite.expect(Filesystem::openWriteAtClose(-1, validPath, validBlob) == int(validBlob.size()),
               "container_artifact_verification_writes_discombobulator_built_fixture");
  String validDigest = {};
  suite.expect(prodigyComputeSHA256Hex(validBlob, validDigest),
               "container_artifact_verification_hashes_valid_fixture");
  if (validDigest.size() == 0)
  {
    runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
    thisNeuron = savedNeuron;
    return;
  }

  auto queueBlocker = [&](std::atomic<bool>& entered) {
    ProdigyArtifactIO *io = neuron.containerArtifactIO();
    return io != nullptr && io->submit(0,
        [&entered] { entered.store(true); usleep(250'000); }, [] {}, [](std::exception_ptr) {});
  };

  ContainerPlan validPlan = {};
  validPlan.uuid = uint128_t(0xc011b001);
  const uint64_t validGeneration = neuron.beginPendingContainerLaunch(validPlan);
  std::atomic<bool> entered {false};
  suite.expect(validGeneration != 0 && queueBlocker(entered) && waitForArtifactWorker(entered),
               "container_artifact_verification_queues_predecessor_worker_job");
  ContainerArtifactVerificationTest validTask = {};
  validTask.start(validPath, validDigest, validBlob.size(), validPlan.uuid, validGeneration);
  ArtifactMaterializationPulse pulse = {};
  TimeoutPacket pulsePacket = {};
  pulse.workerEntered = &entered;
  pulse.completed = &validTask.completed;
  pulsePacket.dispatcher = &pulse;
  pulsePacket.setTimeoutMs(25);
  Ring::queueTimeout(&pulsePacket);
  runRingUntil(ring, [&] { return validTask.completed; });
  suite.expect(!ring.timedOut && pulse.firedWhileWorkerBlocked,
               "container_artifact_verification_worker_leaves_ring_responsive");
  suite.expect(validTask.result && validTask.failure.empty() && neuron.isPendingContainerLaunch(validPlan.uuid),
               "container_artifact_verification_accepts_full_hash_and_header_before_launch");
  neuron.finishPendingContainerLaunch(validPlan.uuid, validGeneration);

  ContainerPlan stalePlan = {};
  stalePlan.uuid = uint128_t(0xc011b002);
  const uint64_t staleGeneration = neuron.beginPendingContainerLaunch(stalePlan);
  std::atomic<bool> staleEntered {false};
  suite.expect(staleGeneration != 0 && queueBlocker(staleEntered) && waitForArtifactWorker(staleEntered),
               "container_artifact_verification_queues_stale_worker_job");
  ContainerArtifactVerificationTest staleTask = {};
  staleTask.start(validPath, validDigest, validBlob.size(), stalePlan.uuid, staleGeneration);
  neuron.finishPendingContainerLaunch(stalePlan.uuid, staleGeneration);
  runRingUntil(ring, [&] { return staleTask.completed; });
  suite.expect(!staleTask.result && staleTask.failure.equal("container launch retired during artifact verification"_ctv),
               "container_artifact_verification_stale_completion_cannot_authorize_launch");

  ContainerPlan rejectedPlan = {};
  rejectedPlan.uuid = uint128_t(0xc011b003);
  const uint64_t rejectedGeneration = neuron.beginPendingContainerLaunch(rejectedPlan);
  String wrongDigest = validDigest;
  wrongDigest[0] = wrongDigest[0] == '0' ? '1' : '0';
  ContainerArtifactVerificationTest rejectedTask = {};
  rejectedTask.start(validPath, wrongDigest, validBlob.size(), rejectedPlan.uuid, rejectedGeneration);
  runRingUntil(ring, [&] { return rejectedTask.completed; });
  suite.expect(!rejectedTask.result && rejectedTask.failure.size() > 0 && neuron.isPendingContainerLaunch(rejectedPlan.uuid),
               "container_artifact_verification_digest_rejection_preserves_launch_until_failure_report");
  neuron.finishPendingContainerLaunch(rejectedPlan.uuid, rejectedGeneration);

  // Nine admissions exceed ArtifactIO's eight retained-job slots. Every
  // request still runs the same full SHA/header gate after cooperative retry;
  // none may be rejected merely because its co-located replicas arrived first.
  ContainerArtifactVerificationTest burst[9] = {};
  uint128_t burstUUIDs[9] = {};
  uint64_t burstGenerations[9] = {};
  bool burstAdmitted = true;
  for (uint32_t index = 0; index < 9; ++index)
  {
    burstUUIDs[index] = uint128_t(0xc011b100 + index);
    ContainerPlan burstPlan = {};
    burstPlan.uuid = burstUUIDs[index];
    burstGenerations[index] = neuron.beginPendingContainerLaunch(burstPlan);
    burstAdmitted = burstAdmitted && burstGenerations[index] != 0;
    burst[index].start(validPath, validDigest, validBlob.size(), burstUUIDs[index], burstGenerations[index],
                       index == 0 ? neuron.containerArtifactIO() : nullptr);
  }
  runRingUntil(ring, [&] {
    for (const ContainerArtifactVerificationTest& task : burst)
      if (!task.completed) return false;
    return true;
  });
  suite.expect(burst[0].nextJobAdmitted,
               "container_artifact_verification_releases_full_queue_slot_before_materialization");
  bool burstVerified = burstAdmitted;
  for (uint32_t index = 0; index < 9; ++index)
  {
    const bool verified = burst[index].completed && burst[index].result &&
        burst[index].failure.empty() && neuron.isPendingContainerLaunch(burstUUIDs[index]);
    if (!verified || ring.timedOut)
    {
      std::fprintf(stderr, "artifact verification replica %u completed=%d verified=%d pending=%d timeout=%d failure=%s\n",
                   index, burst[index].completed, burst[index].result, neuron.isPendingContainerLaunch(burstUUIDs[index]),
                   ring.timedOut, burst[index].failure.c_str());
    }
    burstVerified = burstVerified && verified;
    neuron.finishPendingContainerLaunch(burstUUIDs[index], burstGenerations[index]);
  }
  suite.expect(!ring.timedOut && burstVerified,
               "container_artifact_verification_retries_nine_co_located_replicas_without_bypassing_gate");

  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  thisNeuron = savedNeuron;
}

static void testStorageTelemetryAsyncFairnessAndSessionFence(TestSuite& suite)
{
  ArtifactRing ring = {};
  ScopedArtifactStore store = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  const bool started = store.root.size() != 0 && neuron.startForArtifactTest(store.root);
  suite.expect(started, "storage_telemetry_test_starts_bounded_worker");
  if (!started) { thisNeuron = savedNeuron; return; }

  const std::filesystem::path firstPath = std::filesystem::path(store.root.c_str()) / "storage-first";
  const std::filesystem::path secondPath = std::filesystem::path(store.root.c_str()) / "storage-second";
  std::filesystem::create_directories(firstPath);
  std::filesystem::create_directories(secondPath);
  for (uint32_t directory = 0; directory < 100; ++directory)
  {
    const std::filesystem::path directoryPath = firstPath / std::to_string(directory);
    std::filesystem::create_directories(directoryPath);
    for (uint32_t file = 0; file < 100; ++file)
      std::ofstream(directoryPath / std::to_string(file), std::ios::binary) << "0123456789abcdef0123456789abcdef";
  }
  std::ofstream(secondPath / "payload") << "second";
  Container first = {}, second = {};
  first.plan.uuid = uint128_t(0x5101); second.plan.uuid = uint128_t(0x5102);
  first.plan.config.storageMB = 1; second.plan.config.storageMB = 1;
  first.neuronScalingDimensionsMask = ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage);
  second.neuronScalingDimensionsMask = first.neuronScalingDimensionsMask;
  first.neuronMetricsCadenceMs = 250; second.neuronMetricsCadenceMs = 250;
  first.storagePayloadPath.assign(firstPath.c_str()); second.storagePayloadPath.assign(secondPath.c_str());
  neuron.trackContainerForStorageTelemetryTest(&first);
  neuron.trackContainerForStorageTelemetryTest(&second);
  struct timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  const uint64_t nowNs = uint64_t(ts.tv_sec) * 1'000'000'000ULL + uint64_t(ts.tv_nsec);
  uint64_t syncUtilPct = 0;
  const auto syncStarted = std::chrono::steady_clock::now();
  const bool syncCollected = neuron.sampleStorageTelemetrySynchronouslyForTest(&first, syncUtilPct);
  const auto syncElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - syncStarted).count();
  const auto dispatchStarted = std::chrono::steady_clock::now();
  neuron.sampleStorageTelemetryForTest(nowNs);
  const auto dispatchElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - dispatchStarted).count();
  std::printf("STORAGE_TELEMETRY_BENCHMARK fixture_files=10000 sync_ok=%d sync_util_pct=%llu sync_walk_us=%lld async_dispatch_us=%lld\n",
              int(syncCollected), static_cast<unsigned long long>(syncUtilPct), static_cast<long long>(syncElapsedUs),
              static_cast<long long>(dispatchElapsedUs));
  runRingUntil(ring, [&] { return neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 2; });
  suite.expect(!ring.timedOut && neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 2,
               "storage_telemetry_rotates_due_containers_without_hash_head_starvation");

  ring.timedOut = false;
  neuron.clearBrainBufferForStorageTelemetryTest();
  std::atomic<bool> entered {false}, release {false};
  suite.expect(neuron.queueStorageTelemetryBlockerForTest(entered, release) && waitForArtifactWorker(entered),
               "storage_telemetry_test_blocks_only_telemetry_worker");
  neuron.sampleStorageTelemetryForTest(nowNs + 250'000'000ULL);
  neuron.advanceBrainGenerationForReplyTest();
  neuron.deactivateBrainForReplyTest();
  release.store(true);
  runRingUntil(ring, [&] { return !neuron.storageTelemetryInFlightForTest(); });
  suite.expect(!ring.timedOut && neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 0,
               "storage_telemetry_rejects_stale_control_session_completion");

  ring.timedOut = false;
  neuron.reactivateBrainForReplyTest();
  neuron.untrackContainerForStorageTelemetryTest(second.plan.uuid);
  neuron.clearBrainBufferForStorageTelemetryTest();
  neuron.sampleStorageTelemetryForTest(nowNs + 500'000'000ULL);
  runRingUntil(ring, [&] { return neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 1; });
  neuron.sampleStorageTelemetryForTest(nowNs + 750'000'000ULL);
  runRingUntil(ring, [&] { return neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 2; });
  suite.expect(!ring.timedOut && neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 2,
               "storage_telemetry_resamples_single_due_container_after_cursor_wrap");

  ring.timedOut = false;
  neuron.clearBrainBufferForStorageTelemetryTest();
  std::atomic<bool> replacementEntered {false}, replacementRelease {false};
  const std::filesystem::path replacementPath = std::filesystem::path(store.root.c_str()) / "storage-replacement";
  std::filesystem::create_directories(replacementPath);
  std::ofstream(replacementPath / "payload") << "replacement";
  suite.expect(neuron.queueStorageTelemetryBlockerForTest(replacementEntered, replacementRelease) &&
                   waitForArtifactWorker(replacementEntered),
               "storage_telemetry_test_blocks_replaced_volume_completion");
  neuron.sampleStorageTelemetryForTest(nowNs + 1'000'000'000ULL);
  first.storagePayloadPath.assign(replacementPath.c_str());
  replacementRelease.store(true);
  runRingUntil(ring, [&] { return !neuron.storageTelemetryInFlightForTest(); });
  suite.expect(!ring.timedOut && neuron.storageMetricMessagesForTest(first.plan.uuid, second.plan.uuid) == 0,
               "storage_telemetry_rejects_replaced_volume_completion");

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  suite.expect(!ring.timedOut, "storage_telemetry_test_quiesces_workers_before_ring_shutdown");
  thisNeuron = savedNeuron;
}

static void testNeuronDeferredHardwareInventoryRetryPacing(TestSuite& suite)
{
  suite.expect(TestNeuron::deferredHardwareInventoryRetryDelayMs(0) == 250 &&
                   TestNeuron::deferredHardwareInventoryRetryDelayMs(1) == 500 &&
                   TestNeuron::deferredHardwareInventoryRetryDelayMs(2) == 1'000 &&
                   TestNeuron::deferredHardwareInventoryRetryDelayMs(3) == 2'000 &&
                   TestNeuron::deferredHardwareInventoryRetryDelayMs(4) == 4'000 &&
                   TestNeuron::deferredHardwareInventoryRetryDelayMs(UINT32_MAX) == 4'000,
               "neuron_deferred_hardware_inventory_retry_delay_is_bounded_exponential");

  ArtifactRing ring = {};
  auto neuron = std::make_unique<TestNeuron>();
  neuron->finishHardwareProbeForTest(false);
  suite.expect(!neuron->completeDeferredHardwareInventoryIfReady(), "incomplete_hardware_requires_retry");
  const auto *wake = neuron->deferredHardwareInventoryRetryWake;
  neuron->scheduleDeferredHardwareInventoryRetry();
  suite.expect(wake && neuron->deferredHardwareInventoryRetryWake == wake && neuron->deferredHardwareInventoryRetryAttempts == 1,
               "incomplete_hardware_schedules_one_retry");

  // The timer must fire on the Ring. An active collector still owns the probe.
  neuron->deferredHardwareInventoryInFlight = true;
  const auto start = std::chrono::steady_clock::now();
  runRingUntil(ring, [&] { return !neuron->deferredHardwareInventoryRetryWake; });
  suite.expect(!ring.timedOut && neuron->deferredHardwareInventoryInFlight &&
                   std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(240),
               "hardware_retry_waits_for_deadline_and_preserves_active_collector");

  neuron->finishHardwareProbeForTest(false);
  (void)neuron->completeDeferredHardwareInventoryIfReady();
  neuron->finishHardwareProbeForTest(true);
  suite.expect(neuron->completeDeferredHardwareInventoryIfReady() && neuron->latestHardwareProfileIfReady() &&
                   !neuron->deferredHardwareInventoryRetryWake && !neuron->deferredHardwareInventoryRetryAttempts,
               "valid_hardware_is_adopted_immediately_and_resets_retry");

  // The canceled wake owns its packet until Ring dispatches the cancellation.
  // Destroy the Neuron before draining Ring to exercise the late-CQE lifetime
  // path without leaving a member TimeoutPacket behind.
  neuron.reset();
  bool drained = false;
  class CancellationDrain final : public TimeoutDispatcher {
  public:
    bool *drained = nullptr;
    void dispatchTimeout(TimeoutPacket *) override { *drained = true; }
  } cancellationDrain;
  TimeoutPacket drainPacket = {};
  drainPacket.dispatcher = &cancellationDrain;
  cancellationDrain.drained = &drained;
  drainPacket.setTimeoutMs(25);
  Ring::queueTimeout(&drainPacket);
  runRingUntil(ring, [&] { return drained; });
  suite.expect(drained && ring.timedOut == false,
               "neuron_deferred_hardware_inventory_cancelled_wake_drains_after_owner_destruction");
  ring.shutdownRing();
}

static constexpr const char *workerExecFixtureMode = "PRODIGY_TEST_WORKER_EXEC_SUCCESSOR";
static constexpr uint128_t workerExecFixtureWorker = 0x7122;
static constexpr uint128_t workerExecFixtureCluster = 0x7123;

static int verifyWorkerExecSuccessor(const char *mode)
{
  const bool claimed = Neuron::claimInheritedWorkerBundleExecCarrier();
  TestNeuron successor;
  successor.controlTransportCredentials.enabled = true;
  successor.controlTransportCredentials.self.clusterUUID = workerExecFixtureCluster;
  successor.controlTransportCredentials.self.nodeUUID = workerExecFixtureWorker;
  const bool verified = claimed && successor.verifyInheritedWorkerBundleExecCarrier();
  const auto *binding = successor.inheritedWorkerBundleTransitionBinding();
  String second;
  const bool consumed = ProdigyWorkerBundleExecCarrier::takeInherited(second) && second.empty();
  if (std::strcmp(mode, "source") == 0)
  {
    const auto *resetBinding = successor.inheritedWorkerBundleResetBinding();
    const bool sourceCarrier = verified && !binding && resetBinding && resetBinding->operationID == uint128_t(0x7121) &&
        successor.readyInstalledBundleDigest() && *successor.readyInstalledBundleDigest() == resetBinding->sourceBundleSHA256 &&
        consumed;
    // Source resumption retains the fence by default.  The explicit helper is
    // intentionally the only route that can discard it after the higher-level
    // authenticated retirement exchange has completed.
    if (sourceCarrier) successor.retireInheritedWorkerBundleTransitionBinding();
    return sourceCarrier && !successor.inheritedWorkerBundleResetBinding() ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (std::strcmp(mode, "positive") != 0)
    return !verified && !binding && consumed ? EXIT_SUCCESS : EXIT_FAILURE;
  if (!verified || !binding || binding->operationID != uint128_t(0x7121) ||
      !successor.readyInstalledBundleDigest() ||
      *successor.readyInstalledBundleDigest() != binding->targetBundleSHA256 || !consumed) return EXIT_FAILURE;
  successor.retireInheritedWorkerBundleTransitionBinding();
  return !successor.inheritedWorkerBundleTransitionBinding() ? EXIT_SUCCESS : EXIT_FAILURE;
}

static void testWorkerExecCarrier(TestSuite& suite)
{
  const pid_t unboundChild = ::fork();
  if (unboundChild == 0)
  {
    TestNeuron neuron;
    neuron.exerciseUnboundBundleTransitionForTest();
    _exit(0);
  }
  int unboundStatus = 0;
  suite.expect(unboundChild > 0 && ::waitpid(unboundChild, &unboundStatus, 0) == unboundChild &&
                   WIFEXITED(unboundStatus) && WEXITSTATUS(unboundStatus) == 0,
               "worker_exec_unbound_transition_is_rejected_while_incumbent_serves");

  const char *archive = std::getenv("PRODIGY_TEST_WORKER_EXEC_ARCHIVE");
  String runningExecutable;
  std::string parentDirectoryTemplate = prodigyTestScratchTemplate("prodigy-worker-exec-test.XXXXXX");
  char *parentDirectory = parentDirectoryTemplate.data();
  char *directory = archive && prodigyResolveCurrentExecutablePath(runningExecutable)
      ? ::mkdtemp(parentDirectory) : nullptr;
  if (!directory)
  {
    suite.expect(false, "worker_exec_private_fixture_inputs_available");
    return;
  }
  const std::filesystem::path scratch(directory);
  const auto root = scratch / "runtime";
  const auto executable = root / "prodigy";
  const auto bundle = root / "prodigy.bundle.tar.zst";
  const auto hash = root / "prodigy.bundle.tar.zst.sha256";
  std::error_code error;
  const bool copied = std::filesystem::create_directory(root, error) &&
      std::filesystem::copy_file(runningExecutable.c_str(), executable, error) &&
      std::filesystem::copy_file(archive, bundle, error) &&
      std::filesystem::copy_file(std::string(archive) + ".sha256", hash, error);
  String bundleDigest, executableDigest;
  const bool prepared = copied &&
      prodigyComputeFileSHA256Hex(String(bundle.c_str()), bundleDigest) &&
      prodigyComputeFileSHA256Hex(String(executable.c_str()), executableDigest);
  suite.expect(prepared, "worker_exec_fixture_has_exact_running_binary_and_existing_bundle");
  if (prepared)
  {
    const char *successorArchive = std::getenv("PRODIGY_TEST_WORKER_EXEC_TARGET_ARCHIVE");
    String targetArchive, targetDigest, targetExecutableDigest, extracted, failure;
    if (successorArchive) targetArchive.assign(successorArchive);
    if (!targetArchive.empty() && prodigyApproveBundleArtifact(targetArchive, targetDigest, &failure) &&
        targetDigest != bundleDigest &&
        prodigyExtractFlatBundleEntryEitherPrefix(targetArchive, "prodigy"_ctv, extracted, 1024ULL * 1024 * 1024, &failure))
    {
      if (!prodigyComputeFileSHA256Hex(extracted, targetExecutableDigest, &failure))
        targetExecutableDigest.clear();
      (void)::unlink(extracted.c_str());
    }
    suite.expect(!targetExecutableDigest.empty(), "worker_exec_rollback_inputs_are_distinct_approved_bundles");

    auto run = [&](const char *mode) {
      const bool failedExec = std::strcmp(mode, "target-exec-failed") == 0;
      const bool lateRevocation = std::strcmp(mode, "late-revocation") == 0;
      const bool revokedAfterExchange = std::strcmp(mode, "late-revocation-after-exchange") == 0;
      const bool interrupted = failedExec || lateRevocation || revokedAfterExchange;
      if (interrupted && targetExecutableDigest.empty()) return false;
      const pid_t child = ::fork();
      if (child < 0) return false;
      if (child == 0)
      {
        TestNeuron::WorkerExecSnapshot snapshot;
        // Existing fixture modes intentionally exercise the installed v4
        // bootstrap carrier.  A v5 carrier is accepted only with an exact
        // prepared predecessor record.
        snapshot.protocolVersion = TestNeuron::WorkerExecSnapshot::legacyVersion;
        snapshot.binding.operationID = 0x7121;
        snapshot.binding.clusterUUID = workerExecFixtureCluster;
        snapshot.binding.masterUUID = 0x7124;
        snapshot.binding.masterBootNs = 900;
        snapshot.binding.authorityGeneration = 45;
        snapshot.binding.sourceBundleSHA256 =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
        snapshot.binding.targetBundleSHA256 = bundleDigest;
        snapshot.workerUUID = workerExecFixtureWorker;
        snapshot.pid = ::getpid();
        TestNeuron::ProcessPeerIdentity identity;
        if (!TestNeuron::ProcessPeerIdentity::captureFromProc(snapshot.pid, identity) ||

            !ProdigyWorkerBundleExecCarrier::readKernelBootID(snapshot.bootID)) _exit(2);
        snapshot.startTime = identity.startTime;
        snapshot.targetExecutableSHA256 = executableDigest;
        snapshot.sourceExecutableSHA256 = executableDigest;
        if (std::strcmp(mode, "source") == 0)
          std::swap(snapshot.binding.sourceBundleSHA256, snapshot.binding.targetBundleSHA256);
        std::shared_ptr<ProdigyPreparedBundleInstall> install;
        if (interrupted)
        {
          snapshot.protocolVersion = TestNeuron::WorkerExecSnapshot::version;
          snapshot.binding.sourceBundleSHA256 = bundleDigest;
          snapshot.binding.targetBundleSHA256 = targetDigest;
          snapshot.targetExecutableSHA256 = targetExecutableDigest;
          install = std::make_shared<ProdigyPreparedBundleInstall>();
          String rootPath(root.c_str());
          if (!prodigyPrepareSelfExecBundleInstall(
                  targetArchive, rootPath, targetDigest, targetExecutableDigest, *install, &failure) ||
              !prodigyCapturePreparedBundleInstallPredecessor(
                  *install, snapshot.predecessorStageRoot, snapshot.predecessorDevice, snapshot.predecessorInode))
            _exit(8);
        }
        if (std::strcmp(mode, "pid") == 0) ++snapshot.pid;
        if (std::strcmp(mode, "start") == 0) ++snapshot.startTime;
        if (std::strcmp(mode, "boot") == 0) snapshot.bootID[0] = snapshot.bootID[0] == '0' ? '1' : '0';
        if (std::strcmp(mode, "archive") == 0) snapshot.binding.targetBundleSHA256 =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
        if (std::strcmp(mode, "binary") == 0) snapshot.targetExecutableSHA256 =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv;
        if (std::strcmp(mode, "cleanup-record") == 0)
        {
          snapshot.protocolVersion = TestNeuron::WorkerExecSnapshot::version;
          snapshot.predecessorStageRoot.assign("/tmp/not-an-owned-predecessor"_ctv);
          snapshot.predecessorDevice = snapshot.predecessorInode = 1;
        }
        if (std::strcmp(mode, "future-version") == 0)
          snapshot.protocolVersion = TestNeuron::WorkerExecSnapshot::version + 1;
        String encoded;
        if (!BitseryEngine::serialize(encoded, snapshot)) _exit(3);
        int fd = ProdigyWorkerBundleExecCarrier::create(encoded);
        if (fd < 0 || (::fcntl(fd, F_GETFD) & FD_CLOEXEC) == 0) _exit(4);
        if (std::strcmp(mode, "revoke-exposure") == 0)
        {
          const bool revoked = ProdigyWorkerBundleExecCarrier::exposeForExec(fd) &&
              ProdigyWorkerBundleExecCarrier::revokeForExec(fd) &&
              (::fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0 &&
              std::getenv("PRODIGY_INTERNAL_WORKER_BUNDLE_EXEC_FD") == nullptr;
          _exit(revoked ? 0 : 20);
        }
        if (std::strcmp(mode, "unsealed") == 0)
        {
          ::close(fd);
          fd = Memfd::create("prodigy-worker-bundle-exec", MFD_ALLOW_SEALING | MFD_CLOEXEC);
          if (fd < 0 || !Memfd::writeAll(fd, encoded) || ::fchmod(fd, 0400) != 0) _exit(5);
        }
        if (interrupted)
        {
          if (::setenv(workerExecFixtureMode, "source", 1) != 0) _exit(11);
          TestNeuron worker;
          worker.finishInterruptedWorkerTransition(
              std::move(install), fd, executableDigest, failedExec || revokedAfterExchange, failedExec);
        }
        if (!ProdigyWorkerBundleExecCarrier::exposeForExec(fd) ||
            ::setenv(workerExecFixtureMode, mode, 1) != 0) _exit(6);
        ::execl(executable.c_str(), executable.c_str(), static_cast<char *>(nullptr));
        _exit(7);
      }
      int status = 0;
      return ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    };
    suite.expect(run("positive"), "worker_exec_sealed_single_use_carrier_crosses_exact_exec");
    suite.expect(run("revoke-exposure"), "worker_exec_exposure_can_be_revoked_before_quiescence");
    suite.expect(run("source"), "worker_exec_source_reentry_adopts_no_target_authority");
    struct stat sourceBefore = {}, sourceAfter = {};
    suite.expect(::stat(executable.c_str(), &sourceBefore) == 0 &&
                     run("target-exec-failed") &&
                     ::stat(executable.c_str(), &sourceAfter) == 0 &&
                     sourceBefore.st_dev == sourceAfter.st_dev && sourceBefore.st_ino == sourceAfter.st_ino,
                 "worker_exec_failed_target_restores_and_executes_exact_source");
    suite.expect(run("late-revocation") &&
                     ::stat(executable.c_str(), &sourceAfter) == 0 &&
                     sourceBefore.st_dev == sourceAfter.st_dev && sourceBefore.st_ino == sourceAfter.st_ino,
                 "worker_exec_revocation_after_quiesce_executes_exact_unpublished_source");
    suite.expect(run("late-revocation-after-exchange") &&
                     ::stat(executable.c_str(), &sourceAfter) == 0 &&
                     sourceBefore.st_dev == sourceAfter.st_dev && sourceBefore.st_ino == sourceAfter.st_ino,
                 "worker_exec_revocation_after_exchange_restores_and_executes_exact_source");
    suite.expect(std::distance(std::filesystem::directory_iterator(scratch),
                              std::filesystem::directory_iterator()) == 1,
                 "worker_exec_rollback_removes_only_the_rejected_successor_stage");
    suite.expect(run("unsealed"), "worker_exec_unsealed_descriptor_is_rejected");
    suite.expect(run("pid"), "worker_exec_changed_process_pid_is_rejected");
    suite.expect(run("start"), "worker_exec_changed_process_starttime_is_rejected");
    suite.expect(run("boot"), "worker_exec_changed_kernel_boot_id_is_rejected");
    suite.expect(run("archive"), "worker_exec_wrong_installed_archive_is_rejected");
    suite.expect(run("binary"), "worker_exec_wrong_proc_self_exe_is_rejected");
    suite.expect(run("cleanup-record"), "worker_exec_v5_unowned_predecessor_record_is_rejected");
    suite.expect(run("future-version"), "worker_exec_future_carrier_version_is_rejected");
  }
  error.clear();
  std::filesystem::remove_all(scratch, error);
  suite.expect(!error, "worker_exec_fixture_files_removed");

  TestNeuron::WorkerExecSnapshot malformed;
  TestNeuron::WorkerExecSnapshot cleanupRecord;
  cleanupRecord.predecessorStageRoot.assign("/opt/prodigy.incoming.A1b2C3"_ctv);
  cleanupRecord.predecessorDevice = 12;
  cleanupRecord.predecessorInode = 34;
  String cleanupRecordBytes;
  TestNeuron::WorkerExecSnapshot decodedCleanupRecord;
  suite.expect(BitseryEngine::serialize(cleanupRecordBytes, cleanupRecord) &&
                   BitseryEngine::deserializeSafe(cleanupRecordBytes, decodedCleanupRecord) &&
                   decodedCleanupRecord.protocolVersion == TestNeuron::WorkerExecSnapshot::version &&
                   decodedCleanupRecord.predecessorStageRoot == cleanupRecord.predecessorStageRoot &&
                   decodedCleanupRecord.predecessorDevice == cleanupRecord.predecessorDevice &&
                   decodedCleanupRecord.predecessorInode == cleanupRecord.predecessorInode,
               "worker_exec_v5_predecessor_record_round_trips");
  TestNeuron::WorkerExecSnapshot legacyRecord;
  legacyRecord.protocolVersion = TestNeuron::WorkerExecSnapshot::legacyVersion;
  String legacyRecordBytes;
  TestNeuron::WorkerExecSnapshot decodedLegacyRecord;
  suite.expect(BitseryEngine::serialize(legacyRecordBytes, legacyRecord) &&
                   BitseryEngine::deserializeSafe(legacyRecordBytes, decodedLegacyRecord) &&
                   decodedLegacyRecord.protocolVersion == TestNeuron::WorkerExecSnapshot::legacyVersion &&
                   decodedLegacyRecord.predecessorStageRoot.empty() &&
                   decodedLegacyRecord.predecessorDevice == 0 && decodedLegacyRecord.predecessorInode == 0,
               "worker_exec_v4_carrier_remains_cleanup_record_free");
  TestNeuron::WorkerExecEndpointProof row;
  row.endpoint.containerUUID = 0x7310;
  row.endpoint.containerID = 0x12000403;
  row.endpoint.containerPort = 443;
  row.endpoint.externalPort = 444;
  row.endpoint.protocol = IPPROTO_TCP;
  row.endpoint.ownerGeneration = 1;
  row.endpoint.mapIDs = { 1, 2, 3, 4, 5, 6 };
  row.endpoint.revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  row.process.pid = 44;
  row.process.startTime = row.process.netnsDevice = row.process.netnsInode = 1;
  row.process.cgroupLeaf = "/containers.slice/test.slice/leaf"_ctv;
  row.cgroupDevice = row.cgroupInode = row.deploymentID = 1;
  row.containerArtifactSHA256 = row.endpoint.revision;
  malformed.endpoints.push_back(row);
  suite.expect(TestNeuron::workerExecSnapshotRowsValid(malformed), "worker_exec_canonical_endpoint");
  malformed.endpoints.push_back(row);
  suite.expect(!TestNeuron::workerExecSnapshotRowsValid(malformed), "worker_exec_duplicate_endpoint_rejected");
  malformed.endpoints.back().endpoint.containerUUID++;
  suite.expect(!TestNeuron::workerExecSnapshotRowsValid(malformed), "worker_exec_same_container_id_cannot_name_two_owners");

  ProdigyWorkerBundleTransitionBinding retiredBinding = {};
  retiredBinding.operationID = 0x7191;
  retiredBinding.sourceBundleSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  retiredBinding.targetBundleSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  retiredBinding.clusterUUID = workerExecFixtureCluster;
  retiredBinding.masterUUID = 0x7192;
  retiredBinding.masterBootNs = 1;
  retiredBinding.authorityGeneration = 1;
  TestNeuron retirement;
  suite.expect(retirement.recordWorkerCarrierRetirementForTest(retiredBinding, 9, true) &&
      retirement.workerCarrierRetirementTombstoneMatchesForTest(retiredBinding, 9) &&
      !retirement.workerCarrierRetirementTombstoneMatchesForTest(retiredBinding, 10),
      "worker_carrier_retirement_tombstone_replies_to_lost_receipt_retry_only");
  auto mismatchedRetirementBinding = retiredBinding;
  ++mismatchedRetirementBinding.operationID;
  suite.expect(!retirement.workerCarrierRetirementTombstoneMatchesForTest(mismatchedRetirementBinding, 9),
      "worker_carrier_retirement_tombstone_rejects_mismatched_duplicate");
  suite.expect(retirement.retiredReceiptCannotAdoptEndpointsForTest(retiredBinding),
      "worker_retired_rows_only_verify_matching_existing_owners_and_require_authenticated_stream");
  suite.expect(retirement.pendingRetainedApplicationControlBlocksRetirementForTest(retiredBinding),
      "worker_retirement_requires_live_restored_application_control_receive");
  suite.expect(retirement.rejectPreparedWorkerBeforeQuiescenceForTest(retiredBinding),
      "worker_preparation_refusal_preserves_incumbent_and_exact_refusal_for_authenticated_retry");

  ProdigyWorkerBundleTransitionBinding faultBinding = {};
  faultBinding.operationID = 0x7121;
  faultBinding.sourceBundleSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  faultBinding.targetBundleSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  TestNeuron::WorkerExecFault fault = TestNeuron::WorkerExecFault::none;
  const String exactFault = "v1|late-revocation|0x7123|0x7122|7|0x7121|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv;
  suite.expect(TestNeuron::parseWorkerExecFaultDescriptor(exactFault, 0x7123, 0x7122, 7, faultBinding, fault) &&
                   fault == TestNeuron::WorkerExecFault::lateRevocation,
               "worker_exec_fault_descriptor_binds_exact_transition");
  suite.expect(!TestNeuron::parseWorkerExecFaultDescriptor(
                   "v1|target-exec-failed|0x7123|0x7122|8|0x7121|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv,
                   0x7123, 0x7122, 7, faultBinding, fault),
               "worker_exec_fault_descriptor_rejects_wrong_machine_index");
  suite.expect(!TestNeuron::parseWorkerExecFaultDescriptor(
                   "v1|late-revocation|0x7123|0x7122|7|0x7120|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv,
                   0x7123, 0x7122, 7, faultBinding, fault),
               "worker_exec_fault_descriptor_rejects_wrong_operation");
  std::string faultPathTemplate = prodigyTestScratchTemplate("prodigy-worker-exec-fault.XXXXXX");
  char *faultPath = faultPathTemplate.data();
  const int faultFD = ::mkstemp(faultPath);
  const bool faultPrepared = faultFD >= 0 && ::fchmod(faultFD, 0600) == 0 &&
      ::write(faultFD, exactFault.data(), exactFault.size()) == ssize_t(exactFault.size()) && ::close(faultFD) == 0;
  const auto consumedFault = faultPrepared ? TestNeuron::takeWorkerExecFaultDescriptor(
      faultPath, 0x7123, 0x7122, 7, faultBinding) : TestNeuron::WorkerExecFault::none;
  suite.expect(consumedFault == TestNeuron::WorkerExecFault::lateRevocation &&
                   TestNeuron::takeWorkerExecFaultDescriptor(faultPath, 0x7123, 0x7122, 7, faultBinding) ==
                       TestNeuron::WorkerExecFault::none && ::access(faultPath, F_OK) != 0,
               "worker_exec_fault_descriptor_is_one_shot");
  if (faultFD >= 0) ::unlink(faultPath);

}

static void testPostExecDigestFault(TestSuite& suite)
{
  // Post-exec bundle digest mismatch: active only for this cluster and
  // machine while it runs the named target, and never consumed by a read.
  const String sourceBundle = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  const String targetBundle = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  const String digestFault = "v1|post-exec-digest-mismatch|0x7123|2|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv;
  String reported;
  suite.expect(TestNeuron::postExecDigestFaultDescriptorActive(digestFault, 0x7123, 2, targetBundle, reported) &&
                   reported == sourceBundle,
               "post_exec_digest_fault_reports_source_digest_while_running_target");
  suite.expect(!TestNeuron::postExecDigestFaultDescriptorActive(digestFault, 0x7123, 2, sourceBundle, reported) &&
                   reported.empty(),
               "post_exec_digest_fault_is_inert_before_the_machine_runs_the_target");
  suite.expect(!TestNeuron::postExecDigestFaultDescriptorActive(digestFault, 0x7123, 3, targetBundle, reported) &&
                   !TestNeuron::postExecDigestFaultDescriptorActive(digestFault, 0x7124, 2, targetBundle, reported),
               "post_exec_digest_fault_binds_exact_cluster_and_machine");
  suite.expect(!TestNeuron::postExecDigestFaultDescriptorActive(
                   "v1|post-exec-digest-mismatch|0x7123|2|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv,
                   0x7123, 2, targetBundle, reported) &&
                   !TestNeuron::postExecDigestFaultDescriptorActive(
                       "v1|late-revocation|0x7123|2|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv,
                       0x7123, 2, targetBundle, reported) &&
                   !TestNeuron::postExecDigestFaultDescriptorActive(
                       "v1|post-exec-digest-mismatch|0x7123|2|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv,
                       0x7123, 2, targetBundle, reported) &&
                   !TestNeuron::postExecDigestFaultDescriptorActive(
                       "v1|post-exec-digest-mismatch|0x7123|2|aaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"_ctv,
                       0x7123, 2, targetBundle, reported),
               "post_exec_digest_fault_rejects_malformed_or_degenerate_descriptors");
  std::string digestFaultPathTemplate = prodigyTestScratchTemplate("prodigy-post-exec-digest-fault.XXXXXX");
  char *digestFaultPath = digestFaultPathTemplate.data();
  const int digestFaultFD = ::mkstemp(digestFaultPath);
  const bool digestFaultPrepared = digestFaultFD >= 0 && ::fchmod(digestFaultFD, 0600) == 0 &&
      ::write(digestFaultFD, digestFault.data(), digestFault.size()) == ssize_t(digestFault.size()) &&
      ::close(digestFaultFD) == 0;
  String firstRead, secondRead;
  suite.expect(digestFaultPrepared && TestNeuron::readPostExecDigestFaultDescriptor(digestFaultPath, firstRead) &&
                   TestNeuron::readPostExecDigestFaultDescriptor(digestFaultPath, secondRead) &&
                   firstRead == digestFault && secondRead == digestFault && ::access(digestFaultPath, F_OK) == 0,
               "post_exec_digest_fault_persists_until_mothership_clears_it");
  if (digestFaultFD >= 0) ::unlink(digestFaultPath);
  suite.expect(!TestNeuron::readPostExecDigestFaultDescriptor(digestFaultPath, firstRead) && firstRead.empty(),
               "post_exec_digest_fault_cleared_descriptor_is_inactive");
}

// Runs only under prodigy_container_storage_btrfs_fixture.sh --containers,
// which mounts a disposable Btrfs image in a private mount namespace and
// names it in PRODIGY_TEST_BTRFS_CONTAINERS_ROOT: either the image's top
// level (a native Btrfs root) or a child subvolume (the test-cluster layout).
// main() points the process's containers and store roots there, so the test
// never names the host's /containers. Every step drives the Neuron's own
// owners.
static std::string btrfsContainersRoot = {};

static std::string btrfsPath(const char *relative)
{
  return relative[0] ? btrfsContainersRoot + "/" + relative : btrfsContainersRoot;
}

static String btrfsString(const char *relative)
{
  String path = {};
  path.assign(btrfsPath(relative).c_str());
  return path;
}

struct BtrfsImage {
  uint64_t id = 0, parent = 0, limit = 0, used = 0;
  bool writable = false;
};

static bool readBtrfsImage(const char *path, BtrfsImage& image)
{
  image = {};
  ProdigyBundleArtifactFD root, pool;
  root = ::open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  pool = ::open(btrfsPath("").c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct btrfs_ioctl_get_subvol_info_args volume = {};
  struct btrfs_qgroup_limit_item limit = {};
  struct btrfs_qgroup_info_item info = {};
  uint64_t flags = 0;
  if (root < 0 || pool < 0 || ::ioctl(root, BTRFS_IOC_GET_SUBVOL_INFO, &volume) ||
      ::ioctl(root, BTRFS_IOC_SUBVOL_GETFLAGS, &flags) ||
      ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_LIMIT_KEY, volume.treeid, limit) ||
      ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, volume.treeid, info)) return false;
  image.id = volume.treeid;
  image.parent = volume.parent_id;
  image.limit = (le64toh(limit.flags) & BTRFS_QGROUP_LIMIT_MAX_RFER) ? le64toh(limit.max_rfer) : 0;
  image.used = le64toh(info.rfer);
  image.writable = !(flags & BTRFS_SUBVOL_RDONLY);
  return true;
}

static bool pathAbsent(const char *path)
{
  struct stat info = {};
  return ::lstat(path, &info) != 0 && errno == ENOENT;
}

// No receive directory or ownership intent survives a finished receive.
static bool receiveStoreClean(void)
{
  ProdigyBundleArtifactFD store;
  store = ::open(btrfsPath("store").c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  char intent[64];
  if (store < 0 || ::fgetxattr(store, ProdigyReceive::attribute, intent, sizeof(intent)) >= 0 || errno != ENODATA)
    return false;
  for (const auto& entry : std::filesystem::directory_iterator(btrfsPath("store").c_str()))
    if (entry.path().filename().string().starts_with(ProdigyReceive::prefix)) return false;
  return true;
}

static bool destroySubvolume(String path)
{
  const std::filesystem::path target(path.c_str());
  ProdigyBundleArtifactFD parent;
  parent = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  struct btrfs_ioctl_vol_args args = {};
  std::strncpy(args.name, target.filename().c_str(), sizeof(args.name) - 1);
  return parent >= 0 && ::ioctl(parent, BTRFS_IOC_SNAP_DESTROY, &args) == 0;
}

static bool quotaControl(uint64_t command)
{
  ProdigyBundleArtifactFD root;
  root = ::open(btrfsPath("").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  struct btrfs_ioctl_quota_ctl_args control = {};
  control.cmd = command;
  return root >= 0 && ::ioctl(root, BTRFS_IOC_QUOTA_CTL, &control) == 0;
}

static ProdigyBtrfs::QuotaMode containerQuotaMode(void)
{
  ProdigyBundleArtifactFD root;
  root = ::open(btrfsPath("").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  return root < 0 ? ProdigyBtrfs::QuotaMode::unknown : ProdigyBtrfs::readQuotaMode(root);
}

static void seedImageContainer(Container& container, uint128_t uuid, const char *name, uint16_t version, uint32_t filesystemMB)
{
  container.plan.uuid = uuid;
  container.plan.config.applicationID = 62'990;
  container.plan.config.versionID = version;
  container.plan.config.filesystemMB = filesystemMB;
  container.name.assign(name);
  container.userID = 4242;
}

// Measures how long each Ring-side storage step blocks its calling thread on
// a real loop-mounted grant while a member writes continuously into it. Opt-in
// (PRODIGY_TEST_STORAGE_STALL_MB=1024,8192 and PRODIGY_TEST_STORAGE_STALL_MOUNT,
// a non-CoW directory off /containers): it allocates whole grants.
// A restart that awaits the artifact worker defers Brain lifecycle frames for
// its UUID; they run in arrival order once it settles, as if they had arrived
// then. Before, the restart ran to completion on Ring and none could arrive.
static void testFramesDeferredBehindRestart(TestSuite& suite)
{
  TestNeuron neuron = {};
  neuron.replaceBrainWithoutClosing();
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  const uint128_t restarting = uint128_t(0xDEF0001), other = uint128_t(0xDEF0002);
  auto sendKillFrame = [&](uint128_t uuid) {
    String frame = {};
    Message::construct(frame, NeuronTopic::killContainer, uuid);
    neuron.neuronHandler(reinterpret_cast<Message *>(frame.data()));
  };
  neuron.deferFramesBehindRestart(restarting);
  ContainerPlan plan = {};
  plan.uuid = restarting;
  suite.expect(neuron.beginPendingContainerLaunch(plan) == 0,
               "restart_in_flight_owns_its_uuid_against_a_second_launch");
  sendKillFrame(restarting);
  sendKillFrame(other);
  suite.expect(neuron.killAcknowledgements == 1 && neuron.lastKillAcknowledgement == other,
               "restart_defers_a_kill_for_its_container_and_serves_another_meanwhile");
  sendKillFrame(restarting);
  neuron.replayFramesBehindRestart(restarting);
  suite.expect(neuron.killAcknowledgements == 3 && neuron.lastKillAcknowledgement == restarting &&
                   !neuron.containerRestartInFlight(restarting),
               "restart_settled_replays_its_deferred_frames_in_order");
  neuron.deferFramesBehindRestart(restarting);
  sendKillFrame(restarting);
  neuron.replaceBrainWithoutClosing();
  neuron.replayFramesBehindRestart(restarting);
  suite.expect(neuron.killAcknowledgements == 3, "restart_drops_frames_deferred_from_a_replaced_brain_stream");
  thisNeuron = previousNeuron;
}

// Ticks every 5 ms while `done` is false and records the longest gap
// between ticks: how long the Ring went without serving anything.
static double runRingMeasuringGaps(ArtifactRing& ring, const std::function<bool()>& done, uint64_t guardMs = 1500)
{
  double worstGapMs = 0;
  auto last = std::chrono::steady_clock::now();
  runRingUntil(ring, [&] {
    const auto now = std::chrono::steady_clock::now();
    worstGapMs = std::max(worstGapMs, std::chrono::duration<double, std::milli>(now - last).count());
    last = now;
    return done();
  }, guardMs);
  return worstGapMs;
}

static double millisecondsSince(std::chrono::steady_clock::time_point began)
{
  return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - began).count();
}

// N9: a cloned child that never writes its startup handshake byte must not
// hold the Neuron's Ring. The start waits for the byte on a Ring poll bounded
// by a Ring timer, so the Ring keeps serving (here its 5 ms tick, standing in
// for another container) and the start fails when the timer fires.
static void testStartupHandshakeWaitsOnTheRing(TestSuite& suite)
{
  ArtifactRing ring = {};
  int pair[2] = {-1, -1};
  if (!suite.require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0, "startup_handshake_socketpair")) return;

  bool settled = false;
  ProdigyRingReadableWait::Outcome outcome = ProdigyRingReadableWait::Outcome::readable;
  auto waitFor = [&](uint64_t timeoutMs) -> void {
    outcome = co_await ContainerManager::awaitStartupReadable(pair[1], timeoutMs);
    settled = true;
  };
  auto began = std::chrono::steady_clock::now();
  waitFor(300);
  const double callMs = millisecondsSince(began);
  const double gapMs = runRingMeasuringGaps(ring, [&] { return settled && ProdigyRingReadableWait::live() == 0; }, 5000);
  const double totalMs = millisecondsSince(began);
  std::fprintf(stderr, "STARTUP_HANDSHAKE silent-writer ring callMs=%.2f worstRingGapMs=%.1f totalMs=%.1f outcome=%d\n",
               callMs, gapMs, totalMs, int(outcome));
  suite.expect(settled && outcome == ProdigyRingReadableWait::Outcome::timedOut && totalMs >= 250 && !ring.timedOut,
               "startup_handshake_silent_writer_fails_at_the_ring_timer");
  suite.expect(callMs < 5 && gapMs < 50, "startup_handshake_silent_writer_keeps_the_ring_serving");

  settled = false;
  began = std::chrono::steady_clock::now();
  waitFor(5000);
  const uint8_t byte = 1;
  suite.expect(write(pair[0], &byte, 1) == 1, "startup_handshake_writer_writes");
  runRingUntil(ring, [&] { return settled && ProdigyRingReadableWait::live() == 0; }, 5000);
  uint8_t received = 0;
  suite.expect(settled && outcome == ProdigyRingReadableWait::Outcome::readable && millisecondsSince(began) < 1000 &&
                   recv(pair[1], &received, 1, MSG_DONTWAIT) == 1 && received == 1,
               "startup_handshake_byte_resumes_the_start_at_once");

  close(pair[0]);
  close(pair[1]);
}

// N10: a start that fails after clone hands its child to the Ring's reaper
// and does not wait for it on the caller's thread. The child here dies slowly
// (it has touched 512 MiB, which the kernel must free on exit).
static pid_t forkSlowDyingChild(void)
{
  int ready[2] = {-1, -1};
  if (pipe2(ready, O_CLOEXEC) != 0) return -1;
  const pid_t child = fork();
  if (child == 0)
  {
    const size_t bytes = size_t(512) << 20;
    char *memory = static_cast<char *>(std::malloc(bytes));
    if (memory) for (size_t offset = 0; offset < bytes; offset += 4096) memory[offset] = 1;
    (void)!write(ready[1], "r", 1);
    for (;;) pause();
  }
  close(ready[1]);
  char byte = 0;
  const bool started = child > 1 && read(ready[0], &byte, 1) == 1;
  close(ready[0]);
  return started ? child : -1;
}

static void testFailedStartChildIsReapedOnTheRing(TestSuite& suite)
{
  ArtifactRing ring = {};
  const pid_t legacyChild = forkSlowDyingChild();
  if (!suite.require(legacyChild > 1, "failed_start_legacy_child_started")) return;
  auto began = std::chrono::steady_clock::now();
  (void)prodigyTestKill(legacyChild, SIGKILL);
  (void)waitpid(legacyChild, nullptr, 0);
  std::fprintf(stderr, "FAILED_START_CHILD base-mechanism kill+waitpid callMs=%.2f\n", millisecondsSince(began));

  const pid_t child = forkSlowDyingChild();
  if (!suite.require(child > 1, "failed_start_child_started")) return;
  int pidfd = int(syscall(SYS_pidfd_open, child, 0));
  began = std::chrono::steady_clock::now();
  errno = ETIMEDOUT;
  ContainerManager::abandonStartupChild(child, pidfd);
  const double callMs = millisecondsSince(began);
  const int preservedErrno = errno;
  std::fprintf(stderr, "FAILED_START_CHILD ring handoff callMs=%.3f\n", callMs);
  suite.expect(callMs < 5 && pidfd == -1 && preservedErrno == ETIMEDOUT && ProdigyKilledChildReaper::live() == 1,
               "failed_start_hands_its_child_to_the_reaper_without_waiting");
  runRingUntil(ring, [&] { return ProdigyKilledChildReaper::live() == 0; }, 5000);
  siginfo_t info = {};
  suite.expect(!ring.timedOut && ::waitid(P_PID, id_t(child), &info, WEXITED | WNOHANG) == -1 && errno == ECHILD,
               "failed_start_child_is_reaped_on_the_ring");
}

// A container deleted while its start is suspended: the start closes every
// descriptor it still owns, the startup failure channel's read end included,
// and hands its child to the reaper. All three suspension points take this
// path (see startContainerProcessAsync).
static void testDeletedContainerStartClosesItsDescriptors(TestSuite& suite)
{
  ArtifactRing ring = {};
  int sync[2] = {-1, -1};
  int failureChannel[2] = {-1, -1};
  int neuronPair[2] = {-1, -1};
  if (!suite.require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sync) == 0 &&
                         socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, failureChannel) == 0 &&
                         socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, neuronPair) == 0,
                     "deleted_start_descriptors_created")) return;
  const pid_t child = fork();
  if (child == 0)
  {
    for (;;) pause();
  }
  if (!suite.require(child > 1, "deleted_start_child_started")) return;
  ContainerManager::abandonStartOfDeletedContainer(child, {sync[1], neuronPair[0], failureChannel[0]});
  const int abandonErrno = errno;
  auto closed = [](int fd) { return fcntl(fd, F_GETFD) == -1 && errno == EBADF; };
  suite.expect(closed(sync[1]) && closed(neuronPair[0]) && closed(failureChannel[0]) && abandonErrno == ECANCELED,
               "deleted_container_start_closes_its_startup_failure_channel_and_pair_halves");
  runRingUntil(ring, [&] { return ProdigyKilledChildReaper::live() == 0; }, 5000);
  siginfo_t info = {};
  suite.expect(!ring.timedOut && ::waitid(P_PID, id_t(child), &info, WEXITED | WNOHANG) == -1 && errno == ECHILD,
               "deleted_container_start_child_is_reaped_on_the_ring");
  close(sync[0]);
  close(failureChannel[1]);
  close(neuronPair[1]);
}

// N12: the host netkit peer's udev wait (udevadm wait --timeout=5) runs on
// the command owner and the Ring keeps serving. The synchronous helper the
// base start used (runExternalCommand, still the owner of other commands) is
// measured on the same command for comparison.
static void testNetkitUdevWaitRunsOnTheRing(TestSuite& suite)
{
  ArtifactRing ring = {};
  std::vector<char *> argv = {const_cast<char *>("sh"), const_cast<char *>("-c"), const_cast<char *>("sleep 1"), nullptr};
  auto began = std::chrono::steady_clock::now();
  String legacyFailure = {};
  const bool legacy = ContainerManager::runExternalCommand("netkit_udev_initialization", "sh", argv, nullptr, &legacyFailure);
  std::fprintf(stderr, "NETKIT_UDEV base-mechanism runExternalCommand ok=%d callMs=%.1f\n", int(legacy), millisecondsSince(began));

  CoroutineStack stack = {};
  bool settled = false;
  bool waited = false;
  String failure = {};
  auto wait = [&]() -> void {
    waited = co_await Container::runNetkitUdevWait(&stack, "sleep 1"_ctv, &failure);
    settled = true;
  };
  began = std::chrono::steady_clock::now();
  wait();
  const double callMs = millisecondsSince(began);
  const double gapMs = runRingMeasuringGaps(ring, [&] { return settled; }, 5000);
  const double totalMs = millisecondsSince(began);
  std::fprintf(stderr, "NETKIT_UDEV ring ok=%d callMs=%.2f worstRingGapMs=%.1f totalMs=%.1f\n", int(waited), callMs, gapMs, totalMs);
  suite.expect(settled && waited && totalMs >= 900 && !ring.timedOut, "netkit_udev_wait_completes_on_the_ring");
  suite.expect(callMs < 10 && gapMs < 50, "netkit_udev_wait_keeps_the_ring_serving");
}

// N11 leak: a killed container's cgroup tree that empties only after the
// one-second removal window is still removed, by a late retry, unless its
// UUID is owned again; and the Neuron's start-up sweep removes every
// unpopulated, unowned container cgroup and nothing else.
static void testLateCgroupTreeRemovalAndStartupSweep(TestSuite& suite)
{
  ScopedArtifactStore store = {};
  ArtifactRing ring = {};
  const std::filesystem::path root = std::filesystem::absolute(std::filesystem::path(store.root.c_str()) / "containers.slice");
  std::filesystem::create_directories(root);
  String rootText = {};
  rootText.assign(root.c_str());
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(rootText);

  // reapContainerCgroupTree on a populated tree returns at once (N11).
  Container dying = {};
  dying.plan.uuid = uint128_t(31);
  dying.name.assignItoa(dying.plan.uuid);
  std::filesystem::create_directories(root / "31.slice" / "leaf");
  std::ofstream(root / "31.slice" / "leaf" / "still-populated") << "1";
  auto began = std::chrono::steady_clock::now();
  const bool removedNow = ContainerManager::reapContainerCgroupTree(&dying);
  const double reapMs = millisecondsSince(began);
  std::fprintf(stderr, "CGROUP_TREE reap populated callMs=%.2f\n", reapMs);
  suite.expect(removedNow == false && reapMs < 5 && ContainerCgroupTreeRemoval::live() == 1,
               "cgroup_tree_reap_returns_at_once_while_populated");
  // Still populated through the whole one-second window.
  runRingUntil(ring, [&] { return false; }, 1300);
  suite.expect(ContainerCgroupTreeRemoval::live() == 1 && std::filesystem::exists(root / "31.slice"),
               "cgroup_tree_removal_keeps_retrying_after_the_one_second_window");
  std::filesystem::remove(root / "31.slice" / "leaf" / "still-populated");
  std::filesystem::remove(root / "31.slice" / "cgroup.kill");
  ring.timedOut = false;
  runRingUntil(ring, [&] { return ContainerCgroupTreeRemoval::live() == 0; }, 8000);
  suite.expect(!ring.timedOut && !std::filesystem::exists(root / "31.slice"),
               "cgroup_tree_that_empties_late_is_removed_without_a_restart");

  // Start-up sweep: empty unowned removed; populated, owned and foreign kept.
  std::filesystem::create_directories(root / "41.slice" / "leaf");
  std::filesystem::create_directories(root / "41.slice" / "isolated.0" / "nested");
  std::filesystem::create_directories(root / "42.slice" / "leaf");
  std::ofstream(root / "42.slice" / "leaf" / "still-populated") << "1";
  std::filesystem::create_directories(root / "43.slice" / "leaf");
  std::filesystem::create_directories(root / "system.slice");
  std::filesystem::create_directories(root / "044.slice");
  const uint32_t removed = prodigyRemoveUnownedEmptyContainerCgroups(rootText, [](uint128_t uuid) { return uuid == uint128_t(43); });
  suite.expect(removed == 1 && !std::filesystem::exists(root / "41.slice") && std::filesystem::exists(root / "42.slice" / "leaf") &&
                   std::filesystem::exists(root / "43.slice" / "leaf") && std::filesystem::exists(root / "system.slice") &&
                   std::filesystem::exists(root / "044.slice"),
               "startup_cgroup_sweep_removes_only_unpopulated_unowned_container_cgroups");

  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
  std::filesystem::remove_all(root);
}

class StorageStepTask final {
public:
  bool completed = false;
  bool result = false;

  void start(std::function<ProdigyHostTask<bool>()> make)
  {
    result = co_await make();
    completed = true;
  }
};

static void measureStorageRingStalls(TestSuite& suite, ArtifactRing& ring)
{
  const char *sizes = std::getenv("PRODIGY_TEST_STORAGE_STALL_MB");
  const char *mount = std::getenv("PRODIGY_TEST_STORAGE_STALL_MOUNT");
  if (!sizes || !mount || !sizes[0] || !mount[0]) return;
  ::setenv("PRODIGY_DEV_MODE", "1", 1);
  ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", mount, 1);
  auto elapsedMs = [](auto started) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
  };
  uint128_t uuid = 0x5d5701;
  for (const char *cursor = sizes; *cursor;)
  {
    const uint32_t sizeMB = uint32_t(std::strtoul(cursor, const_cast<char **>(&cursor), 10));
    if (*cursor == ',') ++cursor;
    if (!sizeMB) break;
    Container live = {};
    live.plan.uuid = uuid++;
    live.plan.config.applicationID = 62'991;
    live.plan.config.versionID = 1;
    live.plan.config.storageMB = sizeMB;
    live.name.assignItoa(live.plan.uuid);
    String failure;
    auto started = std::chrono::steady_clock::now();
    const bool prepared = ContainerManager::prepareGrantedContainerStorage(&live, &failure);
    std::fprintf(stderr, "STORAGE_STALL sizeMB=%u step=launch-prepare ms=%.1f ok=%d failure=%s\n", sizeMB, elapsedMs(started), prepared,
                 failure.c_str());
    suite.expect(prepared, "storage_stall_grant_prepared");
    if (!prepared) continue;

    // A member writing as fast as it can, without fsync: one stream rewrites
    // a large file, one scatters small writes over another.
    std::atomic<bool> stop = false;
    std::atomic<uint64_t> written = 0;
    const uint64_t streamBytes = std::min<uint64_t>(uint64_t(sizeMB) << 18, 2ull << 30);
    const uint64_t scatterBytes = uint64_t(sizeMB) << 17;
    auto writer = [&](const char *leaf, uint64_t bytes, size_t chunk, bool scatter) {
      String path;
      path.snprintf<"{}/{}"_ctv>(live.storagePayloadPath, String(leaf));
      const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
      std::vector<char> block(chunk, 'w');
      uint64_t state = 0x9e3779b97f4a7c15ull, offset = 0;
      while (fd >= 0 && !stop.load(std::memory_order_relaxed))
      {
        if (scatter)
        {
          state ^= state << 13;
          state ^= state >> 7;
          state ^= state << 17;
          offset = (state % (bytes / chunk)) * chunk;
        }
        if (::pwrite(fd, block.data(), chunk, off_t(offset)) != ssize_t(chunk)) break;
        written.fetch_add(chunk, std::memory_order_relaxed);
        if (!scatter) offset = (offset + chunk) % bytes;
      }
      if (fd >= 0) ::close(fd);
    };
    std::thread stream(writer, "stream", streamBytes, size_t(1) << 20, false);
    std::thread scatter(writer, "scatter", scatterBytes, size_t(4096), true);
    struct timespec warm = {3, 0};
    (void)::nanosleep(&warm, nullptr);

    auto step = [&](const char *name, int repeats, const std::function<bool(String&)>& run) {
      double worst = 0;
      bool allOK = true;
      String lastFailure;
      for (int repeat = 0; repeat < repeats; ++repeat)
      {
        String stepFailure;
        const auto began = std::chrono::steady_clock::now();
        const bool ok = run(stepFailure);
        worst = std::max(worst, elapsedMs(began));
        allOK &= ok;
        if (!ok) lastFailure = stepFailure;
        struct timespec gap = {0, 500'000'000};
        (void)::nanosleep(&gap, nullptr);
      }
      std::fprintf(stderr, "STORAGE_STALL sizeMB=%u step=%s repeats=%d worstMs=%.1f ok=%d writtenMB=%llu failure=%s\n", sizeMB, name,
                   repeats, worst, allOK, (unsigned long long)(written.load() >> 20), lastFailure.c_str());
      // A healthy grant under a busy member is accepted by every step.
      suite.expect(allOK, "storage_stall_busy_grant_accepted_by_every_step");
    };
    step("adoption-hydrate", 5, [&](String& stepFailure) {
      Container observed = {};
      observed.plan = live.plan;
      observed.name = live.name;
      return ContainerManager::hydrateObservedContainerStorageBackend(&observed, &stepFailure);
    });
    step("warm-restart-verify", 5, [&](String& stepFailure) { return ContainerManager::verifyWarmRestartStorage(&live, &stepFailure); });
    // spinContainer's replacement reserve blocks in this verification, and
    // in a resize when the successor grows.
    step("spin-replacement-verify", 5, [&](String& stepFailure) {
      return ContainerManager::verifyMountedStorage(live.storageRootPath, live.storageLoopDevices, &stepFailure);
    });
    step("resize-grow", 2, [&](String& stepFailure) {
      const uint32_t target = live.plan.config.storageMB + 1024;
      const bool grown = ContainerManager::resizeContainerStorage(&live, target, &stepFailure);
      if (grown) live.plan.config.storageMB = target;
      return grown;
    });
    // The same callers as Neuron runs them now: each returns to Ring at
    // once and the step completes on the artifact worker while Ring keeps
    // serving its 5 ms tick. callMs is how long the caller held Ring.
    auto onRing = [&](const char *name, const std::function<void()>& begin, const std::function<bool()>& done,
                      const std::function<bool()>& accepted) {
      const auto began = std::chrono::steady_clock::now();
      begin();
      const double callMs = elapsedMs(began);
      ring.timedOut = false;
      const double gapMs = runRingMeasuringGaps(ring, done);
      const double totalMs = elapsedMs(began);
      const bool ok = !ring.timedOut && accepted();
      std::fprintf(stderr, "STORAGE_STALL sizeMB=%u step=%s callMs=%.1f worstRingGapMs=%.1f totalMs=%.1f ok=%d\n", sizeMB, name,
                   callMs, gapMs, totalMs, ok);
      suite.expect(ok, "storage_stall_async_step_accepts_a_busy_grant");
      suite.expect(callMs < 10 && gapMs < 50, "storage_stall_async_step_keeps_ring_serving");
    };
    auto observed = std::make_unique<Container>();
    observed->plan = live.plan;
    observed->name = live.name;
    onRing("adoption-hydrate-async", [&] { ContainerManager::hydrateObservedContainerStorageBackendAsync(observed.get()); },
           [&] { return !observed->storageTurnHeld; }, [&] { return observed->storageRootPath.size() > 0; });
    StorageStepTask verify;
    onRing("warm-restart-verify-async",
           [&] { verify.start([&] { return ContainerManager::verifyWarmRestartStorageOnWorker(&live, nullptr); }); },
           [&] { return verify.completed; }, [&] { return verify.result; });
    StorageStepTask grow;
    const uint32_t grownMB = live.plan.config.storageMB + 1024;
    onRing("inplace-grow-async",
           [&] {
             grow.start([&] {
               return ContainerManager::runStorageStepOnWorker(
                   [&](String *stepFailure) { return ContainerManager::resizeContainerStorage(&live, grownMB, stepFailure); }, nullptr);
             });
           },
           [&] { return grow.completed; }, [&] { return grow.result; });
    if (grow.result) live.plan.config.storageMB = grownMB;
    stop = true;
    stream.join();
    scatter.join();
    String payloadPath = live.storagePayloadPath;
    onRing("teardown-async", [&] { ContainerManager::teardownContainerStorage(&live); },
           [&] { return !live.storageTurnHeld; },
           [&] { struct stat gone = {}; return ::lstat(payloadPath.c_str(), &gone) != 0 && errno == ENOENT; });
  }
  ::unsetenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
  ::unsetenv("PRODIGY_DEV_MODE");
}

static void testBtrfsImageInstall(TestSuite& suite)
{
  struct statfs fs = {};
  String blob;
  if (!suite.require(::statfs(btrfsPath("").c_str(), &fs) == 0 && fs.f_type == BTRFS_SUPER_MAGIC && loadFixture(blob),
                     "btrfs_install_fixture_mounted_and_artifact_loaded")) return;

  String failure;
  // The installer refuses traditional qgroups (also while their rescan
  // leaves the status unclassified) and never converts them.
  {
    const bool enabled = quotaControl(BTRFS_QUOTA_CTL_ENABLE);
    const ProdigyBtrfs::QuotaMode before = containerQuotaMode();
    const bool refused = !ContainerManager::prepareContainerStorageRoot(failure) && failure.size();
    const ProdigyBtrfs::QuotaMode after = containerQuotaMode();
    std::fprintf(stderr, "btrfs-install traditional before=%d after=%d failure=%s\n", int(before), int(after), failure.c_str());
    suite.expect(enabled && refused && before != ProdigyBtrfs::QuotaMode::disabled && before != ProdigyBtrfs::QuotaMode::simple &&
                     after != ProdigyBtrfs::QuotaMode::disabled && after != ProdigyBtrfs::QuotaMode::simple,
                 "btrfs_install_refuses_traditional_qgroups");
  }
  // Neuron itself only observes: no quota mode, no admission.
  suite.expect(quotaControl(BTRFS_QUOTA_CTL_DISABLE) && containerQuotaMode() == ProdigyBtrfs::QuotaMode::disabled &&
                   !ContainerManager::bootContainerStorage() &&
                   containerQuotaMode() == ProdigyBtrfs::QuotaMode::disabled,
               "btrfs_install_neuron_never_enables_quotas");
  failure.clear();
  struct stat containers = {};
  suite.expect(ContainerManager::prepareContainerStorageRoot(failure) &&
                   containerQuotaMode() == ProdigyBtrfs::QuotaMode::simple &&
                   std::filesystem::is_directory(btrfsPath("store").c_str()) && ContainerManager::bootContainerStorage() &&
                   ::stat(btrfsPath("").c_str(), &containers) == 0 &&
                   ContainerManager::containerQuotaRootSample(uint64_t(fs.f_blocks) * fs.f_bsize >> 20, containers.st_dev) &&
                   !ContainerManager::containerQuotaRootSample(uint64_t(fs.f_blocks) * fs.f_bsize >> 20, containers.st_dev + 1),
               "btrfs_install_installer_sets_simple_quotas_and_neuron_reports_them");

  ArtifactRing ring = {};
  TestNeuron neuron = {};
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &neuron;
  if (!suite.require(neuron.startForArtifactTest(btrfsString("store")), "btrfs_install_worker_started"))
  {
    thisNeuron = savedNeuron;
    return;
  }
  const String imagePath = btrfsString("store/btrfs-install-fixture.zst");
  suite.expect(Filesystem::openWriteAtClose(-1, imagePath, blob) >= 0, "btrfs_install_artifact_staged");

  constexpr uint128_t member = 0x5d0001;
  constexpr uint32_t grantMB = 192;
  const uint64_t grant = uint64_t(grantMB) << 20;

  // A stream larger than its grant is cut off before it can write more.
  {
    Container small = {};
    seedImageContainer(small, 0x5d00ff, "5d00ff", 1, 1);
    failure.clear();
    suite.expect(!ContainerManager::materializeContainerArtifact(&small, imagePath, &failure) &&
                     std::string_view(failure.c_str()).find("exceeds its filesystemMB grant") != std::string_view::npos &&
                     pathAbsent(btrfsPath("5d00ff").c_str()) && receiveStoreClean(),
                 "btrfs_install_byte_cap_stops_oversized_stream");
  }

  // The ordinary install: one writable subvolume with its exact quota.
  Container live = {};
  seedImageContainer(live, member, "6094849", 1, grantMB);
  failure.clear();
  const bool installed = ContainerManager::materializeContainerArtifact(&live, imagePath, &failure);
  BtrfsImage liveImage;
  ProdigyBundleArtifactFD pool;
  pool = ::open(btrfsPath("").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (!installed) std::fprintf(stderr, "btrfs install failure: %s\n", failure.c_str());
  suite.expect(installed && live.artifactRootPath.equal(btrfsString("6094849")) &&
                   readBtrfsImage(btrfsPath("6094849").c_str(), liveImage) && liveImage.writable &&
                   liveImage.limit == grant && liveImage.used > 0 && liveImage.used <= grant &&
                   liveImage.parent == ProdigyStorageOwnership::subvolumeID(pool) &&
                   ContainerManager::enforceArtifactQuota(live.artifactRootPath, grantMB, false, nullptr) &&
                   !ContainerManager::enforceArtifactQuota(live.artifactRootPath, grantMB + 1, false, nullptr) &&
                   receiveStoreClean(),
               "btrfs_install_receives_writable_subvolume_with_exact_quota");

  // The quota is enforced: the image cannot write past its grant.
  {
    String fill;
    fill.assign(btrfsString("6094849/rootfs/fill"));
    const int fd = ::open(fill.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    std::vector<char> chunk(1 << 20, 'x');
    int error = 0;
    // A short write at the limit is followed by the write that fails.
    for (uint64_t written = 0; fd >= 0 && written <= grant + chunk.size();)
    {
      const ssize_t wrote = ::write(fd, chunk.data(), chunk.size());
      if (wrote < 0 || ::fsync(fd))
      {
        error = errno;
        break;
      }
      written += uint64_t(wrote);
    }
    if (fd >= 0) ::close(fd);
    ::unlink(fill.c_str());
    std::fprintf(stderr, "btrfs-install fill errno=%d\n", error);
    suite.expect(error == EDQUOT, "btrfs_install_quota_stops_writes_past_grant");
  }

  // A failed finish() is retired by this same process without a restart.
  {
    ProdigyBundleArtifactFD store;
    store = ::open(btrfsPath("store").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ProdigyReceive::Intent intent;
    failure.clear();
    bool begun = store >= 0 && !::flock(store, LOCK_EX | LOCK_NB) && ProdigyReceive::begin(store, intent, &failure);
    String workspace;
    workspace.assign(btrfsString("store/"));
    workspace.append(String(intent.name().c_str()));
    workspace.append("/workspace"_ctv);
    ProdigyBundleArtifactFD work;
    work = ::open(workspace.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct btrfs_ioctl_vol_args_v2 create = {};
    std::strcpy(create.name, "interrupted");
    begun = begun && work >= 0 && ::ioctl(work, BTRFS_IOC_SUBVOL_CREATE_V2, &create) == 0;
    suite.expect(begun && !receiveStoreClean() && ProdigyReceive::recover(store, &failure) && receiveStoreClean(),
                 "btrfs_install_own_unfinished_receive_recovers_without_restart");
  }

  // A receive interrupted by its creator's death is retired by the next one.
  {
    const pid_t child = ::fork();
    if (child == 0)
    {
      ProdigyBundleArtifactFD store;
      store = ::open(btrfsPath("store").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      ProdigyReceive::Intent intent;
      if (store < 0) _exit(2);
      if (::flock(store, LOCK_EX | LOCK_NB)) _exit(3);
      String reason;
      if (!ProdigyReceive::begin(store, intent, &reason))
      {
        std::fprintf(stderr, "btrfs-install child begin failed: %s errno=%d\n", reason.c_str(), errno);
        _exit(4);
      }
      String workspace;
      workspace.assign(btrfsString("store/"));
      workspace.append(String(intent.name().c_str()));
      workspace.append("/workspace"_ctv);
      const int work = ::open(workspace.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      struct btrfs_ioctl_vol_args_v2 create = {};
      std::strcpy(create.name, "abandoned");
      if (work < 0) _exit(5);
      if (::ioctl(work, BTRFS_IOC_SUBVOL_CREATE_V2, &create) == 0) _exit(0);
      std::fprintf(stderr, "btrfs-install child create errno=%d\n", errno);
      _exit(6);
    }
    int status = -1;
    const bool died = child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
    Container next = {};
    seedImageContainer(next, 0x5d0002, "6094850", 1, grantMB);
    failure.clear();
    const bool leftover = !receiveStoreClean();
    const bool reinstalled = ContainerManager::materializeContainerArtifact(&next, imagePath, &failure);
    std::fprintf(stderr, "btrfs-install dead-creator died=%d status=%d leftover=%d reinstalled=%d failure=%s\n",
                 died, status, leftover, reinstalled, failure.c_str());
    suite.expect(died && leftover && reinstalled &&
                     receiveStoreClean() && !pathAbsent(btrfsPath("6094850").c_str()),
                 "btrfs_install_retires_dead_creators_receive");
    (void)destroySubvolume(btrfsString("6094850"));
  }

  // Stage the next version beside the live root, as an in-place update does.
  String livePath, stagingName, stagingPath;
  ContainerManager::containerInPlaceArtifactPaths(member, livePath, stagingName, stagingPath);
  auto stage = [&](uint16_t version) {
    Container staged = {};
    seedImageContainer(staged, member, stagingName.c_str(), version, grantMB);
    failure.clear();
    const bool published = ContainerManager::materializeContainerArtifact(&staged, imagePath, &failure);
    // A refused stage names its own cause instead of only failing the step.
    if (!published) std::fprintf(stderr, "btrfs-inplace stage version=%u failure: %s\n", unsigned(version), failure.c_str());
    return published;
  };
  auto runWorker = [&](const std::function<bool()>& done) {
    ring.timedOut = false;
    runRingUntil(ring, done);
    // The observed effect (a destroyed stage) lands before the worker job
    // that made it has synced and dropped the store lock. The product takes
    // that lock only on this one FIFO worker; the test stages on its own
    // thread, so it first waits for a later no-op job to complete.
    auto drained = std::make_shared<bool>(false);
    ProdigyArtifactIO *io = neuron.containerArtifactIO();
    if (io && io->submitFinal(0, [] {}, [drained] { *drained = true; }, [drained](std::exception_ptr) { *drained = true; }))
      runRingUntil(ring, [&] { return *drained; });
    const bool finished = !ring.timedOut && *drained && done();
    if (!finished) std::fprintf(stderr, "btrfs-inplace worker timedOut=%d retirements=%zu\n", int(ring.timedOut),
                                size_t(ContainerManager::inPlaceRetirements.size()));
    return finished;
  };
  auto adopted = [&](uint64_t expected, String& reason) {
    const bool adopt = ContainerManager::resolveContainerInPlaceStaging(member, expected, false, [](int) { return false; }, reason) ==
                       ContainerManager::InPlaceRecovery::adopt;
    if (!adopt) std::fprintf(stderr, "btrfs-inplace recovery not adopted (expected only for the held pair): %s\n", reason.c_str());
    return adopt;
  };
  ApplicationConfig v1 = {}, v2 = {};
  v1.applicationID = v2.applicationID = 62'990;
  v1.versionID = 1;
  v2.versionID = 2;
  String reason;

  // Published stage, no journal, creator gone: destroyed by ID on the worker.
  BtrfsImage stagedImage;
  suite.expect(stage(2) && readBtrfsImage(stagingPath.c_str(), stagedImage) && stagedImage.limit == grant &&
                   adopted(v1.deploymentID(), reason) &&
                   runWorker([&] { return pathAbsent(stagingPath.c_str()); }) &&
                   readBtrfsImage(livePath.c_str(), liveImage) && liveImage.limit == grant,
               "btrfs_inplace_journal_less_stage_destroyed_and_live_kept");

  // Journal written, crash before the exchange: the old root stays live.
  ContainerInPlaceArtifactJournal journal = {};
  bool retain = false;
  suite.expect(stage(2) && ContainerManager::containerArtifactRootIdentity(livePath, journal.liveRoot) &&
                   ContainerManager::containerArtifactRootIdentity(stagingPath, journal.stagedRoot) &&
                   (journal.liveDeploymentID = v1.deploymentID(), journal.stagedDeploymentID = v2.deploymentID(), true) &&
                   ContainerManager::writeContainerInPlaceJournal(member, journal, retain, failure) &&
                   adopted(v1.deploymentID(), reason) &&
                   runWorker([&] { return ContainerManager::inPlaceRetirements.empty(); }) &&
                   pathAbsent(stagingPath.c_str()) && pathAbsent(ContainerManager::containerInPlaceJournalPath(member).c_str()) &&
                   ContainerManager::containerArtifactRootIdentity(livePath, liveImage.id) && liveImage.id == journal.liveRoot,
               "btrfs_inplace_unexchanged_journal_retires_stage");

  // Exchanged, crash before the old root retired: the new root stays live.
  suite.expect(stage(2) && ContainerManager::containerArtifactRootIdentity(livePath, journal.liveRoot) &&
                   ContainerManager::containerArtifactRootIdentity(stagingPath, journal.stagedRoot) &&
                   ContainerManager::writeContainerInPlaceJournal(member, journal, retain, failure) &&
                   ContainerManager::exchangeContainerArtifactRoots(stagingPath, livePath, failure) &&
                   adopted(v2.deploymentID(), reason) &&
                   runWorker([&] { return ContainerManager::inPlaceRetirements.empty(); }) &&
                   pathAbsent(stagingPath.c_str()) && pathAbsent(ContainerManager::containerInPlaceJournalPath(member).c_str()) &&
                   ContainerManager::containerArtifactRootIdentity(livePath, liveImage.id) && liveImage.id == journal.stagedRoot,
               "btrfs_inplace_exchanged_journal_retires_old_root");

  // An unverifiable pair is held for this member alone; nothing is touched.
  {
    suite.expect(stage(3) && Filesystem::openWriteAtClose(-1, ContainerManager::containerInPlaceJournalPath(member), "not a journal\n"_ctv) >= 0 &&
                     !adopted(v2.deploymentID(), reason) && ContainerManager::heldInPlaceRecoveries.contains(member) &&
                     !pathAbsent(stagingPath.c_str()) && !pathAbsent(livePath.c_str()),
                 "btrfs_inplace_unverified_pair_held_alone");
    ::unlink(ContainerManager::containerInPlaceJournalPath(member).c_str());
    (void)destroySubvolume(stagingPath);
    ContainerManager::heldInPlaceRecoveries.clear();
  }

  // Btrfs reports dirty pages as delalloc with no physical address, inside a
  // preallocated extent or over a hole alike. The measure writes back only the
  // delayed ranges inside the measured prefix, never the whole file (which
  // FIEMAP_FLAG_SYNC would): dirty pages past it stay delalloc. Fallocated
  // space then counts as backed, and a hole is still a hole. Btrfs records
  // the written range's address only when its ordered extent finishes, after
  // page writeback ends, so the case repeats until that window is crossed.
  constexpr int fiemapRounds = 24;
  int fiemapCounted = 0, fiemapBeyond = 0, fiemapHole = 0;
  for (int round = 0; round < fiemapRounds; ++round)
  {
    auto delallocAt = [](int fd, uint64_t offset) {
      alignas(struct fiemap) unsigned char buffer[sizeof(struct fiemap) + 16 * sizeof(struct fiemap_extent)] = {};
      auto *map = reinterpret_cast<struct fiemap *>(buffer);
      map->fm_start = offset;
      map->fm_length = 1 << 20;
      map->fm_extent_count = 16;
      if (::ioctl(fd, FS_IOC_FIEMAP, map)) return false;
      for (uint32_t index = 0; index < map->fm_mapped_extents; ++index)
        if (map->fm_extents[index].fe_flags & FIEMAP_EXTENT_DELALLOC) return true;
      return false;
    };
    auto nocow = [](const char *path) {
      const int fd = ::open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      int flags = 0;
      if (fd >= 0 && (::ioctl(fd, FS_IOC_GETFLAGS, &flags) || (flags |= FS_NOCOW_FL, ::ioctl(fd, FS_IOC_SETFLAGS, &flags))))
      {
        ::close(fd);
        return -1;
      }
      return fd;
    };
    constexpr uint64_t size = 8 << 20, prefix = 4 << 20, beyond = 6 << 20;
    std::vector<char> page(1 << 20, 'd');
    const int hole = nocow(btrfsPath("fiemap-hole").c_str());
    const int reserved = nocow(btrfsPath("fiemap-reserved").c_str());
    uint64_t holeBacked = 0, reservedBacked = 0;
    String holeFailure, reservedFailure;
    const bool prepared = hole >= 0 && reserved >= 0 && !::ftruncate(hole, size) && !::fallocate(reserved, 0, 0, size) &&
        ::pwrite(hole, page.data(), page.size(), 0) == ssize_t(page.size()) &&
        ::pwrite(reserved, page.data(), page.size(), 0) == ssize_t(page.size()) &&
        ::pwrite(reserved, page.data(), page.size(), beyond) == ssize_t(page.size());
    const bool dirty = prepared && delallocAt(hole, 0) && delallocAt(reserved, 0) && delallocAt(reserved, beyond);
    const bool holeMeasured = prepared && ContainerManager::measureStorageBacking(hole, size, holeBacked, &holeFailure);
    const bool reservedMeasured = prepared && ContainerManager::measureStorageBacking(reserved, prefix, reservedBacked, &reservedFailure);
    const bool beyondStillDirty = prepared && delallocAt(reserved, beyond);
    const bool counted = dirty && reservedMeasured && reservedBacked == prefix;
    const bool held = dirty && beyondStillDirty;
    const bool holed = holeMeasured && holeBacked == page.size();
    if (!counted || !held || !holed)
      std::fprintf(stderr, "btrfs-install fiemap round=%d prepared=%d dirty=%d beyond_dirty=%d hole=%d/%llu (%s) reserved=%d/%llu (%s)\n",
                   round, prepared, dirty, beyondStillDirty, holeMeasured, (unsigned long long)holeBacked, holeFailure.c_str(),
                   reservedMeasured, (unsigned long long)reservedBacked, reservedFailure.c_str());
    fiemapCounted += counted;
    fiemapBeyond += held;
    fiemapHole += holed;
    if (hole >= 0) ::close(hole);
    if (reserved >= 0) ::close(reserved);
    ::unlink(btrfsPath("fiemap-hole").c_str());
    ::unlink(btrfsPath("fiemap-reserved").c_str());
  }
  std::fprintf(stderr, "btrfs-install fiemap rounds=%d counted=%d beyond=%d hole=%d\n", fiemapRounds, fiemapCounted,
               fiemapBeyond, fiemapHole);
  suite.expect(fiemapCounted == fiemapRounds, "btrfs_storage_fiemap_counts_dirty_pages_in_fallocated_space");
  suite.expect(fiemapBeyond == fiemapRounds, "btrfs_storage_fiemap_never_flushes_outside_the_measured_prefix");
  suite.expect(fiemapHole == fiemapRounds, "btrfs_storage_fiemap_still_refuses_a_hole_under_dirty_pages");

  // A busy member keeps writing through its mounted loop while the Neuron
  // adopts it. The loop writes its backing through the page cache, so every
  // first write into the fallocated grant reads as a delayed range until
  // written back. Adoption opens the backing read-only, as verifyMountedStorage
  // does, and must accept the healthy file every time, in bounded time.
  {
    constexpr uint64_t size = 128ull << 20;
    constexpr int busyRounds = 32;
    constexpr int64_t boundMs = 3'000;
    // Under the fixture's private Btrfs mount, like the hole fixtures above;
    // never the machine's /containers.
    const std::string busyFile = btrfsPath("fiemap-busy");
    const char *busyPath = busyFile.c_str();
    const int writer = ::open(busyPath, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    int flags = 0;
    const bool prepared = writer >= 0 && !::ioctl(writer, FS_IOC_GETFLAGS, &flags) &&
        (flags |= FS_NOCOW_FL, !::ioctl(writer, FS_IOC_SETFLAGS, &flags)) && !::fallocate(writer, 0, 0, size) && !::fsync(writer);
    std::atomic<bool> stop = false;
    std::atomic<uint64_t> writes = 0;
    auto sequential = [&] {
      std::vector<char> block(64 << 10, 's');
      for (uint64_t offset = 0; !stop.load(std::memory_order_relaxed); offset = (offset + block.size()) % size)
        if (::pwrite(writer, block.data(), block.size(), off_t(offset)) == ssize_t(block.size())) writes.fetch_add(1, std::memory_order_relaxed);
    };
    auto scattered = [&] {
      std::vector<char> block(4096, 'r');
      for (uint64_t state = 0x9e3779b97f4a7c15ull; !stop.load(std::memory_order_relaxed);)
      {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if (::pwrite(writer, block.data(), block.size(), off_t((state % (size / block.size())) * block.size())) == ssize_t(block.size()))
          writes.fetch_add(1, std::memory_order_relaxed);
      }
    };
    int accepted = 0;
    int64_t worstMs = 0;
    String busyFailure;
    if (prepared)
    {
      std::thread first(sequential), second(scattered);
      for (int round = 0; round < busyRounds; ++round)
      {
        const int adopter = ::open(busyPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        uint64_t backed = 0;
        String failure;
        const auto started = std::chrono::steady_clock::now();
        const bool measured = adopter >= 0 && ContainerManager::measureStorageBacking(adopter, size, backed, &failure);
        const int64_t elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        if (adopter >= 0) ::close(adopter);
        worstMs = std::max(worstMs, elapsedMs);
        if (measured && backed == size) ++accepted;
        else if (busyFailure.size() == 0) busyFailure.snprintf<"round {itoa} backed {itoa}: {}"_ctv>(round, backed, failure);
      }
      stop = true;
      first.join();
      second.join();
    }
    if (writer >= 0) ::close(writer);
    ::unlink(busyPath);
    std::fprintf(stderr, "btrfs-install fiemap busy prepared=%d rounds=%d accepted=%d writes=%llu worstMs=%lld failure=%s\n",
                 prepared, busyRounds, accepted, (unsigned long long)writes.load(), (long long)worstMs, busyFailure.c_str());
    suite.expect(prepared && accepted == busyRounds, "btrfs_storage_fiemap_accepts_a_busy_backing");
    suite.expect(prepared && worstMs < boundMs, "btrfs_storage_fiemap_measures_a_busy_backing_in_bounded_time");
  }

  measureStorageRingStalls(suite, ring);

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  suite.expect(!ring.timedOut, "btrfs_install_worker_quiesced");
  thisNeuron = savedNeuron;
}

// Every external storage command and the image receive pipeline are bounded:
// a hung child is killed and reaped at its deadline. Stand-in zstd and btrfs
// programs on PATH stall or trickle the stream.
static void testBoundedStorageCommands(TestSuite& suite)
{
  auto elapsed = [](auto started) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
  };
  {
    std::vector<char *> argv = {(char *)"sleep", (char *)"30", nullptr};
    String failure;
    const auto started = std::chrono::steady_clock::now();
    const bool ran = ContainerManager::runExternalCommand("bounded_sleep", "sleep", argv, nullptr, &failure, -1, 200);
    const auto took = elapsed(started);
    int status = 0;
    const bool reaped = ::waitpid(-1, &status, WNOHANG) <= 0;
    std::fprintf(stderr, "bounded command ran=%d took=%lldms failure=%s\n", ran, (long long)took, failure.c_str());
    suite.expect(!ran && took >= 200 && took < 5'000 && reaped && failure.size(),
                 "external_storage_command_is_killed_and_reaped_at_its_deadline");
  }

  std::string directoryTemplate = prodigyTestScratchTemplate("prodigy-receive-bounds-XXXXXX");
  char *directory = directoryTemplate.data();
  if (!suite.require(::mkdtemp(directory) != nullptr, "receive_bounds_tempdir")) return;
  const std::string bin = directory;
  auto script = [&](const char *name, const char *body) {
    const std::string path = bin + "/" + name;
    std::ofstream(path) << "#!/bin/sh\n" << body << "\n";
    return ::chmod(path.c_str(), 0700) == 0;
  };
  const char *savedPath = std::getenv("PATH");
  const std::string originalPath = savedPath ? savedPath : "/usr/bin:/bin";
  ::setenv("PATH", (bin + ":" + originalPath).c_str(), 1);
  auto receive = [&](const char *zstd, int64_t idleMs, int64_t overallMs, String& failure, long long& took) {
    const int payload = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    const int store = ::open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    String workspace;
    workspace.assign(directory);
    const bool ready = payload >= 0 && store >= 0 && script("zstd", zstd) && script("btrfs", "exec cat >/dev/null");
    const auto started = std::chrono::steady_clock::now();
    const bool received = ready &&
        ContainerManager::receiveCappedImageStream(payload, workspace, 1 << 20, store, &failure, idleMs, overallMs);
    took = elapsed(started);
    if (payload >= 0) ::close(payload);
    if (store >= 0) ::close(store);
    return ready && !received;
  };
  {
    String failure;
    long long took = 0;
    const bool refused = receive("exec sleep 30", 300, 60'000, failure, took);
    std::fprintf(stderr, "receive idle refused=%d took=%lldms failure=%s\n", refused, took, failure.c_str());
    suite.expect(refused && took >= 300 && took < 5'000 && failure.equal("image receive exceeded its time bound"_ctv),
                 "image_receive_idle_timeout_kills_a_stalled_stream");
  }
  {
    String failure;
    long long took = 0;
    const bool refused = receive("while :; do printf x; sleep 0.05; done", 5'000, 400, failure, took);
    std::fprintf(stderr, "receive overall refused=%d took=%lldms failure=%s\n", refused, took, failure.c_str());
    suite.expect(refused && took >= 400 && took < 5'000 && failure.equal("image receive exceeded its time bound"_ctv),
                 "image_receive_overall_timeout_stops_a_trickling_stream");
  }
  ::setenv("PATH", originalPath.c_str(), 1);
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);
}

int main()
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "btrfs-image-install",
        "container-artifact-verification-async",
        "container-materialization-async",
        "container-start-ring",
        "hardware-inventory-retry",
        "isolated-core-defrag-live",
        "post-exec-digest-fault",
        "storage-telemetry",
        "worker-exec-carrier"}) == false) return 2;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "isolated-core-defrag-live") == 0)
  {
    TestSuite suite = {};
    return testIsolatedCoreDefragLive(suite);
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "container-start-ring") == 0)
  {
    TestSuite suite = {};
    testStartupHandshakeWaitsOnTheRing(suite);
    testFailedStartChildIsReapedOnTheRing(suite);
    testDeletedContainerStartClosesItsDescriptors(suite);
    testNetkitUdevWaitRunsOnTheRing(suite);
    testLateCgroupTreeRemovalAndStartupSweep(suite);
    std::fprintf(stderr, "CONTAINER_START_RING passed=%d failed=%d\n", suite.passed, suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *mode = std::getenv(workerExecFixtureMode)) return verifyWorkerExecSuccessor(mode);
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "worker-exec-carrier") == 0)
  {
    TestSuite suite = {};
    testWorkerExecCarrier(suite);
    std::fprintf(stderr, "WORKER_EXEC_CARRIER failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "btrfs-image-install") == 0)
  {
    const char *root = std::getenv("PRODIGY_TEST_BTRFS_CONTAINERS_ROOT");
    const int fixture = root ? prodigyTestOpenBtrfsFixture(root) : -1;
    if (fixture < 0)
    {
      std::fprintf(stderr, "BTRFS_IMAGE_INSTALL needs PRODIGY_TEST_BTRFS_CONTAINERS_ROOT naming the fixture's private mount\n");
      return EXIT_FAILURE;
    }
    ::close(fixture);
    btrfsContainersRoot = root;
    ScopedContainersRoot containersRoot(btrfsString(""));
    ScopedContainerStoreRoot storeRoots(btrfsString("store"), btrfsString("system-store"));
    if (ContainerStoreTestRoot::requireIsolated("btrfs image install") == false) return EXIT_FAILURE;
    TestSuite suite = {};
    testBtrfsImageInstall(suite);
    std::fprintf(stderr, "BTRFS_IMAGE_INSTALL passed=%d failed=%d\n", suite.passed, suite.failed);
    return suite.failed == 0 && suite.passed ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "post-exec-digest-fault") == 0)
  {
    TestSuite suite = {};
    testPostExecDigestFault(suite);
    std::fprintf(stderr, "POST_EXEC_DIGEST_FAULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && strcmp(only, "hardware-inventory-retry") == 0)
  {
    TestSuite suite = {};
    testNeuronDeferredHardwareInventoryRetryPacing(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && strcmp(only, "container-materialization-async") == 0)
  {
    TestSuite suite = {};
    testContainerMaterializationYieldsRingAndFencesRetirement(suite);
    std::printf("CONTAINER_MATERIALIZATION_ASYNC_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && strcmp(only, "container-artifact-verification-async") == 0)
  {
    TestSuite suite = {};
    testContainerArtifactVerificationYieldsAndFencesLaunch(suite);
    std::printf("CONTAINER_ARTIFACT_VERIFICATION_ASYNC_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && strcmp(only, "storage-telemetry") == 0)
  {
    TestSuite suite = {};
    testStorageTelemetryAsyncFairnessAndSessionFence(suite);
    std::printf("STORAGE_TELEMETRY_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  TestSuite suite = {};
  testBoundedStorageCommands(suite);
  testFramesDeferredBehindRestart(suite);
  {
    NeuronContainerBootstrap bootstrap = {};
    auto& plan = bootstrap.plan;
    plan.uuid = uint128_t(0xA5510007);
    plan.fragment = 1;
    plan.config.applicationID = 62'901;
    plan.config.versionID = 2;
    const auto expected = plan.config.deploymentID();
    const ContainerInPlaceArtifactJournal journal {expected - 1, expected, 256, 257};
    auto& active = ContainerManager::inPlaceRetirements;
    if (!active.empty() || !journal.valid()) return EXIT_FAILURE;
    auto job = std::make_shared<ContainerManager::InPlaceRetirement>(plan.uuid, journal);
    job->expected = expected;
    active.insert_or_assign(plan.uuid, job);
    // A replacement control holds the same member until the worker finishes,
    // without rejecting the rest of the upload.
    for (unsigned attempt = 0; attempt < 2; ++attempt)
    {
      TestNeuron control = {};
      suite.expect(control.holdsPendingRetirement(bootstrap) && ContainerManager::containerInPlaceRetirement(plan.uuid) == job &&
                       job->journal == journal && job->expected == expected &&
                       ContainerManager::containerInPlaceRetirementPending(plan.uuid),
                   "neuron_state_upload_pending_retirement_holds_only_that_member");
    }
    active.clear();
    ContainerManager::heldInPlaceRecoveries.clear();
  }
  testNeuronDeferredHardwareInventoryRetryPacing(suite);
  testFailedContainerArtifactGCRunsOnWorker(suite);
  testCgroupTreeRemovalRetriesOnTheRing(suite);
  testStartupHandshakeWaitsOnTheRing(suite);
  testFailedStartChildIsReapedOnTheRing(suite);
  testDeletedContainerStartClosesItsDescriptors(suite);
  testNetkitUdevWaitRunsOnTheRing(suite);
  testLateCgroupTreeRemovalAndStartupSweep(suite);
  String fixture = {};
  bool hasArtifactFixture = false;
  ScopedArtifactStore store = {};
  suite.expect(
      SwitchboardRingTestAccess::retainedAdditionalIngressWitnessMatches(
          10713, 10713, 12, BPF_PROG_TYPE_XDP, "bal_ingress", 0x5a),
      "neuron_retained_additional_ingress_accepts_exact_preexec_primary_xdp");
  suite.expect(
      SwitchboardRingTestAccess::retainedAdditionalIngressWitnessMatches(
          10713, 10923, 12, BPF_PROG_TYPE_XDP, "bal_ingress", 0x5a) == false,
      "neuron_retained_additional_ingress_rejects_reconnected_or_replaced_xdp");
  suite.expect(
      SwitchboardRingTestAccess::retainedAdditionalIngressWitnessMatches(
          10713, 10713, 12, BPF_PROG_TYPE_XDP, "foreign_xdp", 0x5a) == false,
      "neuron_retained_additional_ingress_rejects_unknown_xdp");
  suite.expect(
      SwitchboardRingTestAccess::retainedAdditionalIngressMatchesCurrentFamily(10713, 10923, 12, 0x5a, 0x5a),
      "neuron_retained_additional_ingress_accepts_orphaned_prior_family_after_exec");
  suite.expect(
      SwitchboardRingTestAccess::retainedAdditionalIngressMatchesCurrentFamily(10713, 10923, 12, 0x5a, 0x6b) == false,
      "neuron_retained_additional_ingress_rejects_foreign_compiled_family");
  {
    ArtifactRing lazySwitchboardRing = {};
    TestNeuron lazySwitchboardNeuron = {};
    lazySwitchboardNeuron.assignFragmentForLazySwitchboardTest(9, 4, 5, 6);
    Switchboard *lazySwitchboard = lazySwitchboardNeuron.createLazySwitchboardForTest();
    const local_container_subnet6& seeded = SwitchboardRingTestAccess::subnet(*lazySwitchboard);
    suite.expect(lazySwitchboard != nullptr && seeded.dpfx == 9 && seeded.mpfx[0] == 4 &&
                     seeded.mpfx[1] == 5 && seeded.mpfx[2] == 6,
                 "neuron_lazy_switchboard_receives_existing_fragment_before_optional_ingress");
    BPFProgram retainedRouter = {};
    EthDevice selectedIngress = {};
    SwitchboardRingTestAccess::setBoundaryConsumer(*lazySwitchboard, &retainedRouter, &selectedIngress);
    lazySwitchboard->resetState();
    suite.expect(lazySwitchboard->boundaryRouterProgram() == &retainedRouter,
                 "switchboard_reset_preserves_router_used_by_selected_ingress");
    SwitchboardRingTestAccess::setBoundaryConsumer(*lazySwitchboard, &retainedRouter, nullptr);
    lazySwitchboard->resetState();
    suite.expect(lazySwitchboard->boundaryRouterProgram() == nullptr,
                 "switchboard_reset_releases_router_without_remaining_consumers");
    SwitchboardRingTestAccess::setBoundaryConsumer(*lazySwitchboard, &retainedRouter, &selectedIngress);
    lazySwitchboardNeuron.detachAdditionalIngressForShutdown();
    suite.expect(SwitchboardRingTestAccess::hasAdditionalIngress(*lazySwitchboard) == false,
                 "neuron_shutdown_detaches_additional_ingress_before_guardian_exit");
    lazySwitchboardNeuron.detachAdditionalIngressForShutdown();
    suite.expect(SwitchboardRingTestAccess::hasAdditionalIngress(*lazySwitchboard) == false,
                 "neuron_shutdown_additional_ingress_detach_is_idempotent");
  }
  hasArtifactFixture = loadFixture(fixture);
  if (!hasArtifactFixture)
  {
    suite.expect(false, "neuron_artifact_fixture_requires_PRODIGY_TEST_APP_ARTIFACT");
  }
  suite.expect(store.root.size() > 0, "neuron_artifact_private_store_created");

  {
    TestNeuron restoreNeuron = {};
    auto first = std::make_unique<Container>();
    first->plan.uuid = uint128_t(0xA5510001);
    first->plan.fragment = 1;
    suite.expect(restoreNeuron.beginStateUploadRestoreForTest(std::move(first), 7) &&
                     restoreNeuron.restoreSubmissions == 1 &&
                     restoreNeuron.pendingStateUploadRestoreForTest(uint128_t(0xA5510001)),
                 "neuron_state_upload_restore_admission_retains_uuid_until_async_completion");

    auto duplicate = std::make_unique<Container>();
    duplicate->plan.uuid = uint128_t(0xA5510001);
    duplicate->plan.fragment = 1;
    suite.expect(restoreNeuron.beginStateUploadRestoreForTest(std::move(duplicate), 7) == false &&
                     restoreNeuron.restoreSubmissions == 1,
                 "neuron_state_upload_restore_duplicate_uuid_does_not_start_second_operation");

    suite.expect(bool(restoreNeuron.pendingRestoreCompletion),
                 "neuron_state_upload_restore_test_completion_is_held");
    restoreNeuron.pendingRestoreCompletion(true);
    suite.expect(restoreNeuron.pendingStateUploadRestoreForTest(uint128_t(0xA5510001)),
                 "neuron_state_upload_restore_stale_completion_preserves_retained_candidate");
  }
  {
    // A successful retry reaches the normal publication tail, which queues
    // retained-process observation on Ring even though this test does not run
    // the queued I/O.
    ArtifactRing restoreRing = {};
    TestNeuron failedRestore = {};
    failedRestore.replaceBrainWithoutClosing();
    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = uint128_t(0xA5510005);
    candidate->plan.fragment = 1;
    candidate->plan.restartOnFailure = true;
    // Keep this synthetic candidate outside process supervision: no real PID
    // can be observed if the publication path later acquires a pidfd seam.
    candidate->pid = -1;
    candidate->retainedPidfdWaitabilityFailed = true;
    ContainerPlan replay = candidate->plan;
    suite.expect(failedRestore.beginStateUploadRestoreForTest(std::move(candidate), 11) &&
                     bool(failedRestore.pendingRestoreCompletion),
                 "neuron_state_upload_restore_failure_admits_retained_candidate");
    auto failed = std::exchange(failedRestore.pendingRestoreCompletion, {});
    failed(false);
    suite.expect(failedRestore.restoreSubmissions == 1 && !failedRestore.restoreBarrierPendingForTest() &&
                     failedRestore.publishedContainers == 0 &&
                     failedRestore.retainedCandidatePreservedForTest(replay.uuid, -1),
                 "neuron_state_upload_restore_failure_preserves_live_process_and_launch_fence");
    suite.expect(failedRestore.admitRestoreReplayForTest(replay) &&
                     failedRestore.restoreSubmissions == 2 && failedRestore.restoreBarrierPendingForTest(),
                 "neuron_state_upload_restore_failure_retries_only_after_matching_authoritative_upload");
    auto succeeded = std::exchange(failedRestore.pendingRestoreCompletion, {});
    succeeded(true);
    suite.expect(failedRestore.publishedContainers == 1 &&
                     !failedRestore.pendingStateUploadRestoreForTest(replay.uuid),
                 "neuron_state_upload_restore_successful_retry_publishes_once");
    // The publication tail can leave Ring operations holding the raw wrapper.
    // Keep test ownership through Ring teardown, then release it explicitly.
    restoreRing.shutdownRing();
    failedRestore.releasePublishedContainersAfterRingShutdownForTest();
  }
  {
    TestNeuron replacementNeuron = {};
    replacementNeuron.replaceBrainWithoutClosing();
    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = uint128_t(0xA5510003);
    candidate->plan.fragment = 1;
    ContainerPlan replay = candidate->plan;
    suite.expect(replacementNeuron.beginStateUploadRestoreForTest(std::move(candidate), 9),
                 "neuron_state_upload_restore_replacement_admits_candidate");
    replacementNeuron.replaceBrainWithoutClosing();
    suite.expect(replacementNeuron.admitRestoreReplayForTest(replay),
                 "neuron_state_upload_restore_replacement_admits_exact_authoritative_plan");
    auto obsolete = std::exchange(replacementNeuron.pendingRestoreCompletion, {});
    obsolete(true);
    suite.expect(replacementNeuron.restoreSubmissions == 2 && bool(replacementNeuron.pendingRestoreCompletion) &&
                     replacementNeuron.restoreBarrierPendingForTest(),
                 "neuron_state_upload_restore_replacement_retries_without_releasing_reply_barrier");
    // A second replacement without a new state-upload request cannot silently
    // adopt the old request. It settles without publication or another retry.
    replacementNeuron.replaceBrainWithoutClosing();
    auto unrequested = std::exchange(replacementNeuron.pendingRestoreCompletion, {});
    unrequested(true);
    suite.expect(replacementNeuron.restoreSubmissions == 2 && !replacementNeuron.restoreBarrierPendingForTest() &&
                     replacementNeuron.pendingStateUploadRestoreForTest(replay.uuid),
                 "neuron_state_upload_restore_replacement_without_upload_cannot_authorize_retry");
    ContainerPlan divergent = replay;
    divergent.fragment += 1;
    suite.expect(!replacementNeuron.admitRestoreReplayForTest(divergent) && replacementNeuron.restoreSubmissions == 2,
                 "neuron_state_upload_restore_divergent_plan_cannot_resume_retained_candidate");
    suite.expect(replacementNeuron.admitRestoreReplayForTest(replay) && replacementNeuron.restoreSubmissions == 3 &&
                     replacementNeuron.restoreBarrierPendingForTest(),
                 "neuron_state_upload_restore_settled_candidate_resumes_only_after_matching_upload");
  }
  {
    ScopedArtifactStore leaf;
    ProdigyBundleArtifactFD cgroup, root, pidfd, exited;
    cgroup = ::open(leaf.root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    pid_t pid = -1;
    suite.expect(TestNeuron::readStateUploadProcess(-1, ENOENT, pid) && pid == -1 &&
                     !TestNeuron::readStateUploadProcess(-1, EACCES, pid) && cgroup >= 0 &&
                     !TestNeuron::readStateUploadProcess(cgroup, 0, pid),
                 "neuron_restore_requires_confirmed_absence_or_readable_leaf");
    if (cgroup >= 0)
    {
      const auto procs = std::filesystem::path(leaf.root.c_str()) / "cgroup.procs";
      std::ofstream(procs) << "";
      suite.expect(TestNeuron::readStateUploadProcess(cgroup, 0, pid) && pid == -1,
                   "neuron_restore_empty_leaf_proves_absence");
      std::ofstream(procs) << "123";
      suite.expect(!TestNeuron::readStateUploadProcess(cgroup, 0, pid),
                   "neuron_restore_incomplete_pid_is_not_absence");
      std::ofstream(procs) << ::getpid() << '\n';
      root = ::open("/", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
      pidfd = int(::syscall(SYS_pidfd_open, ::getpid(), 0));
      exited = ::eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
      suite.expect(TestNeuron::stateUploadProcessUsesRoot(root, cgroup, ::getpid(), pidfd) &&
                       !TestNeuron::stateUploadProcessUsesRoot(cgroup, cgroup, ::getpid(), pidfd) &&
                       exited >= 0 && !TestNeuron::stateUploadProcessUsesRoot(root, cgroup, ::getpid(), exited),
                   "neuron_restore_requires_live_pinned_process_on_expected_root");
      std::ofstream(procs) << ::getpid() << "\n1\n";
      suite.expect(TestNeuron::readStateUploadProcess(cgroup, 0, pid) && pid == ::getpid() &&
                       !TestNeuron::stateUploadProcessUsesRoot(root, cgroup, pid, pidfd),
                   "neuron_restore_journal_requires_sole_member");
      std::ofstream(procs) << ::getpid() + 1 << '\n';
      suite.expect(!TestNeuron::stateUploadProcessUsesRoot(root, cgroup, pid, pidfd),
                   "neuron_restore_rechecks_member_after_pidfd_open");
    }
  }
  {
    TestNeuron rejected = {};
    rejected.replaceBrainWithoutClosing();
    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = uint128_t(0xA5510008);
    candidate->plan.fragment = 1;
    ContainerPlan replay = candidate->plan;
    suite.expect(rejected.beginStateUploadRestoreForTest(std::move(candidate), 12) &&
                     rejected.admitRestoreReplayForTest(replay) && rejected.rejectRestoreForTest(),
                 "neuron_restore_rejected_batch_revokes_same_stream_reply");
    auto completion = std::exchange(rejected.pendingRestoreCompletion, {});
    if (completion) completion(true);
    suite.expect(rejected.publishedContainers == 0 && !rejected.restoreBarrierPendingForTest() &&
                     rejected.restoreSubmissions == 1 && rejected.retainedCandidatePreservedForTest(replay.uuid, -1),
                 "neuron_restore_rejected_batch_preserves_owner_on_late_completion");
    rejected.replaceBrainWithoutClosing();
    suite.expect(rejected.admitRestoreReplayForTest(replay) && rejected.restoreSubmissions == 2,
                 "neuron_restore_rejected_batch_resumes_on_authoritative_retry");
  }
  {
    TestNeuron retiredIdentity = {};
    retiredIdentity.replaceBrainWithoutClosing();
    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = uint128_t(0xA5510004);
    candidate->plan.fragment = 1;
    suite.expect(retiredIdentity.beginStateUploadRestoreForTest(std::move(candidate), 10),
                 "neuron_state_upload_restore_identity_fence_admits_candidate");
    retiredIdentity.fenceCurrentRestoreControlForTest();
    // Keep the exact pointer and numeric socket generation visible, as they
    // could be after allocator reuse. The retirement fence must still win.
    auto completion = std::exchange(retiredIdentity.pendingRestoreCompletion, {});
    completion(true);
    suite.expect(retiredIdentity.restoreSubmissions == 1 && !retiredIdentity.restoreBarrierPendingForTest() &&
                     retiredIdentity.pendingStateUploadRestoreForTest(uint128_t(0xA5510004)),
                 "neuron_state_upload_restore_retired_control_identity_cannot_authorize_completion");
  }
  {
    ArtifactRing restoreKillRing = {};
    TestNeuron restoreKillNeuron = {};
    restoreKillNeuron.replaceBrainWithoutClosing();
    NeuronBase *previousNeuron = thisNeuron;
    thisNeuron = &restoreKillNeuron;

    const uint128_t containerUUID = uint128_t(0xA5510006);
    pid_t child = fork();
    if (child == 0)
    {
      for (;;) pause();
    }

    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = containerUUID;
    candidate->plan.fragment = 1;
    candidate->plan.config.applicationID = 62'901;
    candidate->plan.config.versionID = 1;
    candidate->plan.config.cpuMode = ApplicationCPUMode::shared;
    candidate->plan.config.nLogicalCores = 1;
    candidate->plan.config.sharedCPUMillis = 1'000;
    candidate->plan.restartOnFailure = true;
    candidate->name.assignItoa(containerUUID);
    candidate->pid = child;
    candidate->pidfd = child > 0 ? int(syscall(SYS_pidfd_open, child, 0)) : -1;
    ContainerPlan replay = candidate->plan;
    ContainerRegistry::retain(candidate->plan.config.deploymentID());

    suite.expect(child > 0 && candidate->pidfd >= 0 &&
                     restoreKillNeuron.beginStateUploadRestoreForTest(std::move(candidate), 12),
                 "neuron_state_upload_restore_kill_admits_live_retained_candidate");
    auto obsoleteCompletion = std::exchange(restoreKillNeuron.pendingRestoreCompletion, {});
    String killFrame = {};
    Message::construct(killFrame, NeuronTopic::killContainer, containerUUID);
    restoreKillNeuron.neuronHandler(reinterpret_cast<Message *>(killFrame.data()));
    if (obsoleteCompletion) obsoleteCompletion(true);
    runRingUntil(restoreKillRing, [&] { return restoreKillNeuron.killAcknowledgements == 1; });

    errno = 0;
    const bool childGone = child > 0 && prodigyTestKill(child, 0) != 0 && errno == ESRCH;
    suite.expect(restoreKillRing.timedOut == false && childGone &&
                     restoreKillNeuron.killAcknowledgements == 1 &&
                     restoreKillNeuron.lastKillAcknowledgement == containerUUID,
                 "neuron_state_upload_restore_kill_acks_only_after_exact_process_exit");
    suite.expect(!restoreKillNeuron.pendingStateUploadRestoreForTest(containerUUID) &&
                     !restoreKillNeuron.stateUploadRestoreOperationExistsForTest(containerUUID) &&
                     !restoreKillNeuron.containers.contains(containerUUID) &&
                     restoreKillNeuron.publishedContainers == 0,
                 "neuron_state_upload_restore_kill_retires_unpublished_owner_without_publication");

    restoreKillNeuron.replaceBrainWithoutClosing();
    suite.expect(!restoreKillNeuron.pendingStateUploadRestoreForTest(replay.uuid) &&
                     !restoreKillNeuron.stateUploadRestoreOperationExistsForTest(replay.uuid),
                 "neuron_state_upload_restore_kill_cannot_reappear_after_control_replacement");
    if (!childGone && child > 0)
    {
      prodigyTestKill(child, SIGKILL);
      (void)waitpid(child, nullptr, 0);
    }
    thisNeuron = previousNeuron;
  }
  {
    TestNeuron noPidfdRestoreKillNeuron = {};
    noPidfdRestoreKillNeuron.replaceBrainWithoutClosing();

    const uint128_t containerUUID = uint128_t(0xA5510007);
    pid_t child = fork();
    if (child == 0)
    {
      for (;;) pause();
    }

    auto candidate = std::make_unique<Container>();
    candidate->plan.uuid = containerUUID;
    candidate->plan.fragment = 1;
    candidate->plan.config.applicationID = 62'902;
    candidate->plan.config.versionID = 1;
    candidate->plan.config.cpuMode = ApplicationCPUMode::shared;
    candidate->plan.config.nLogicalCores = 1;
    candidate->plan.config.sharedCPUMillis = 1'000;
    candidate->plan.restartOnFailure = true;
    candidate->name.assignItoa(containerUUID);
    candidate->pid = child;
    candidate->pidfd = -1;

    suite.expect(child > 0 &&
                     noPidfdRestoreKillNeuron.beginStateUploadRestoreForTest(std::move(candidate), 13),
                 "neuron_state_upload_restore_no_pidfd_admits_live_retained_candidate");
    auto obsoleteCompletion = std::exchange(noPidfdRestoreKillNeuron.pendingRestoreCompletion, {});
    String killFrame = {};
    Message::construct(killFrame, NeuronTopic::killContainer, containerUUID);
    noPidfdRestoreKillNeuron.neuronHandler(reinterpret_cast<Message *>(killFrame.data()));
    if (obsoleteCompletion) obsoleteCompletion(true);

    const bool childStillAlive = child > 0 && prodigyTestKill(child, 0) == 0;
    suite.expect(childStillAlive && noPidfdRestoreKillNeuron.killAcknowledgements == 0 &&
                     noPidfdRestoreKillNeuron.stateUploadRestoreOperationExistsForTest(containerUUID) &&
                     noPidfdRestoreKillNeuron.isContainerLaunchRetired(containerUUID) &&
                     noPidfdRestoreKillNeuron.publishedContainers == 0,
                 "neuron_state_upload_restore_no_pidfd_fails_closed_without_signalling_or_acknowledging");

    noPidfdRestoreKillNeuron.replaceBrainWithoutClosing();
    // The process is still alive and cannot be proven or signalled, so its
    // terminal cleanup is still in progress. Control replacement rebinds that
    // pending claim to the new generation for the existing cleanup only (the
    // replacement Brain still sees the live process in inventory), while the
    // terminal fence keeps the UUID from ever launching again.
    const auto reboundGeneration =
        noPidfdRestoreKillNeuron.pendingContainerLaunchGenerations.find(containerUUID);
    suite.expect(child > 0 && prodigyTestKill(child, 0) == 0 &&
                     noPidfdRestoreKillNeuron.killAcknowledgements == 0 &&
                     noPidfdRestoreKillNeuron.stateUploadRestoreOperationExistsForTest(containerUUID) &&
                     noPidfdRestoreKillNeuron.isContainerLaunchRetired(containerUUID) &&
                     noPidfdRestoreKillNeuron.isPendingContainerLaunch(containerUUID) &&
                     reboundGeneration != noPidfdRestoreKillNeuron.pendingContainerLaunchGenerations.end() &&
                     reboundGeneration->second == noPidfdRestoreKillNeuron.containerLaunchControlGeneration &&
                     !noPidfdRestoreKillNeuron.pendingContainerLaunchIsCurrent(
                         containerUUID, noPidfdRestoreKillNeuron.containerLaunchControlGeneration) &&
                     noPidfdRestoreKillNeuron.publishedContainers == 0,
                 "neuron_state_upload_restore_no_pidfd_remains_fenced_across_control_replacement");

    if (child > 0)
    {
      prodigyTestKill(child, SIGKILL);
      (void)waitpid(child, nullptr, 0);
    }
  }
  {
    std::function<void(bool)> lateCompletion = {};
    {
      TestNeuron shutdownNeuron = {};
      auto candidate = std::make_unique<Container>();
      candidate->plan.uuid = uint128_t(0xA5510002);
      candidate->plan.fragment = 1;
      suite.expect(shutdownNeuron.beginStateUploadRestoreForTest(std::move(candidate), 8),
                   "neuron_state_upload_restore_shutdown_admits_owned_runner");
      lateCompletion = shutdownNeuron.pendingRestoreCompletion;
    }
    // The destroyed runner has detached its HostCompletion. A terminal
    // callback after Neuron destruction must be inert.
    if (lateCompletion) lateCompletion(true);
    suite.expect(bool(lateCompletion), "neuron_state_upload_restore_shutdown_late_completion_is_inert");
  }
  if (store.root.size() == 0) return EXIT_FAILURE;

  ArtifactRing ring = {};
  TestNeuron neuron = {};
  const bool started = neuron.startForArtifactTest(store.root);
  suite.expect(started, "neuron_artifact_starts_worker_and_control_stream");
  if (started)
  {
    LegacySwitchboardWormholeOperation legacy = {};
    legacy.containerID = 0x00a1b2c3;
    legacy.status = SwitchboardWormholeOperationStatus::applied;
    legacy.revision.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
    legacy.desired.assign("requested-wormhole-state"_ctv);
    SwitchboardWormholeOperation current = {};
    current.containerID = legacy.containerID;
    current.status = legacy.status;
    current.revision = legacy.revision;
    current.desired = legacy.desired;
    String legacyBytes = {}, currentBytes = {};
    LegacySwitchboardWormholeOperation legacyFromCurrent = {};
    SwitchboardWormholeOperation currentFromLegacy = {};
    suite.expect(BitseryEngine::serialize(legacyBytes, legacy) &&
                     BitseryEngine::serialize(currentBytes, current) &&
                     legacyBytes.equals(currentBytes) &&
                     BitseryEngine::deserializeSafe(currentBytes, legacyFromCurrent) &&
                     BitseryEngine::deserializeSafe(legacyBytes, currentFromLegacy) &&
                     legacyFromCurrent.containerID == legacy.containerID &&
                     legacyFromCurrent.status == legacy.status &&
                     legacyFromCurrent.revision.equals(legacy.revision) &&
                     legacyFromCurrent.desired.equals(legacy.desired) &&
                     currentFromLegacy.containerID == current.containerID &&
                     currentFromLegacy.status == current.status &&
                     currentFromLegacy.revision.equals(current.revision) &&
                     currentFromLegacy.desired.equals(current.desired),
                 "neuron_wormhole_operation_preserves_legacy_bidirectional_wire_layout");

    auto operation = [] {
      SwitchboardWormholeOperation value = {};
      value.containerID = 0x00a1b2c3;
      value.status = SwitchboardWormholeOperationStatus::applied;
      value.revision.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
      value.desired.assign("requested-wormhole-state"_ctv);
      return value;
    };
    auto isExactReply = [&](SwitchboardWormholeOperationStatus expectedStatus) {
      SwitchboardWormholeOperation reply = {};
      return neuron.readWormholeOperationReply(reply) && reply.containerID == 0x00a1b2c3 &&
             reply.status == expectedStatus &&
             reply.revision.equal("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv) &&
             reply.desired.size() == 0;
    };

    neuron.prepareBrainReplyBuffer();
    auto heldSuccess = neuron.prepareWormholeOperationReply(operation());
    suite.expect(neuron.replyBufferEmpty(), "neuron_wormhole_reply_pending_callback_appends_no_reply_before_receipt");
    heldSuccess(true);
    suite.expect(isExactReply(SwitchboardWormholeOperationStatus::applied),
                 "neuron_wormhole_reply_success_sends_one_applied_exact_id_revision_empty_desired");

    neuron.prepareBrainReplyBuffer();
    auto heldFailure = neuron.prepareWormholeOperationReply(operation());
    heldFailure(false);
    suite.expect(isExactReply(SwitchboardWormholeOperationStatus::rollbackFailed),
                 "neuron_wormhole_reply_failure_sends_rollback_failed_not_applied");

    neuron.prepareBrainReplyBuffer();
    auto replaced = neuron.prepareWormholeOperationReply(operation());
    neuron.replaceBrainWithoutClosing();
    neuron.prepareBrainReplyBuffer();
    replaced(true);
    suite.expect(neuron.replyBufferEmpty(), "neuron_wormhole_reply_replaced_brain_suppresses_late_append");

    neuron.prepareBrainReplyBuffer();
    auto changedGeneration = neuron.prepareWormholeOperationReply(operation());
    neuron.advanceBrainGenerationForReplyTest();
    changedGeneration(true);
    suite.expect(neuron.replyBufferEmpty(), "neuron_wormhole_reply_generation_change_suppresses_late_append");

    neuron.prepareBrainReplyBuffer();
    auto inactive = neuron.prepareWormholeOperationReply(operation());
    neuron.deactivateBrainForReplyTest();
    inactive(true);
    suite.expect(neuron.replyBufferEmpty(), "neuron_wormhole_reply_inactive_stream_suppresses_late_append");
    neuron.reactivateBrainForReplyTest();

    neuron.prepareBrainReplyBuffer();
    auto expiredLifetime = neuron.prepareWormholeOperationReply(operation());
    neuron.expireReplyLifetimeForTest();
    expiredLifetime(true);
    suite.expect(neuron.replyBufferEmpty(), "neuron_wormhole_reply_expired_lifetime_suppresses_late_append");

    // The late callback retains the old weak lifetime. Restore a fresh owner
    // and a neutral stream before optional artifact cases use this fixture.
    neuron.restoreReplyLifetimeForTest();
    neuron.prepareBrainForArtifactTest();

    auto localContainer = std::make_unique<Container>();
    localContainer->fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    localContainer->plan.uuid = uint128_t(0x00c0ffee);
    localContainer->plan.wormholes.emplace_back();
    localContainer->plan.wormholes.back().name.assign("current-wormhole"_ctv);
    localContainer->plan.wormholes.back().containerPort = 8443;
    localContainer->plan.wormholes.back().externalPort = 443;

    {
      // A plan's own wormholes open exactly as declared. The Neuron adds no
      // local admission profile, so the Brain's operation revision covers
      // the exact desired bytes.
      Wormhole direct = {};
      direct.name.assign("plan-public"_ctv);
      direct.externalAddress = IPAddress("2001:db8::44", true);
      direct.externalPort = 443;
      direct.containerPort = 8443;
      direct.layer4 = IPPROTO_TCP;
      Vector<Wormhole> directWormholes = {direct};

      SwitchboardWormholeDesiredState localDesired = {};
      SwitchboardWormholeDesiredState declared = {};
      declared.wormholes = directWormholes;
      String declaredBytes = {}, builtBytes = {};
      suite.expect(neuron.buildContainerWormholeDesiredStateForTest(directWormholes, localDesired) &&
                       localDesired.wormholes.size() == 1 &&
                       prodigyEncodeWormholeDesiredState(declared, declaredBytes) &&
                       prodigyEncodeWormholeDesiredState(localDesired, builtBytes) &&
                       builtBytes.equals(declaredBytes),
                   "neuron_wormhole_startup_desired_state_is_exactly_the_plan_wormholes");
    }
    neuron.trackContainerForReplyTest(localContainer.get());
    String expectedWormholes = {};
    BitseryEngine::serialize(expectedWormholes, localContainer->plan.wormholes);

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto pendingRefresh = neuron.prepareWormholeContainerRefresh(localContainer.get());
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_pending_callback_appends_no_container_frame_before_receipt");
    pendingRefresh(true);
    String receivedWormholes = {};
    suite.expect(neuron.readContainerWormholeRefresh(localContainer.get(), receivedWormholes) &&
                     receivedWormholes == expectedWormholes,
                 "neuron_wormhole_refresh_success_sends_exact_current_plan_serialization");

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto failedRefresh = neuron.prepareWormholeContainerRefresh(localContainer.get());
    failedRefresh(false);
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_failed_receipt_suppresses_container_frame");

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto obsoleteContainer = neuron.prepareWormholeContainerRefresh(localContainer.get());
    neuron.untrackContainerForReplyTest(localContainer->plan.uuid);
    obsoleteContainer(true);
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_obsolete_container_entry_suppresses_late_frame");
    neuron.trackContainerForReplyTest(localContainer.get());

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto changedContainerGeneration = neuron.prepareWormholeContainerRefresh(localContainer.get());
    ++localContainer->ioGeneration;
    changedContainerGeneration(true);
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_container_generation_change_suppresses_late_frame");

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto pendingDestroy = neuron.prepareWormholeContainerRefresh(localContainer.get());
    localContainer->pendingDestroy = true;
    pendingDestroy(true);
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_pending_destroy_suppresses_late_frame");
    localContainer->pendingDestroy = false;

    neuron.prepareContainerReplyBuffer(localContainer.get());
    auto replacedSourceBrain = neuron.prepareWormholeContainerRefresh(localContainer.get());
    neuron.replaceBrainWithoutClosing();
    replacedSourceBrain(true);
    suite.expect(localContainer->wBuffer.size() == 0,
                 "neuron_wormhole_refresh_replaced_source_brain_suppresses_late_frame");

    neuron.untrackContainerForReplyTest(localContainer->plan.uuid);
    if (localContainer->fd >= 0)
    {
      ::close(localContainer->fd);
      localContainer->fd = -1;
    }
    localContainer.reset();
    neuron.prepareBrainForArtifactTest();
    if (hasArtifactFixture)
    {
      constexpr uint64_t currentDeploymentID = 0xE71F01ULL;
      suite.expect(neuron.submit(currentDeploymentID, fixture.substr(0, fixture.size(), Copy::yes)),
                   "neuron_artifact_queues_current_stream_fixture");
      runRingUntil(ring, [&] { return neuron.artifactFinished(); });
      suite.expect(ring.timedOut == false && neuron.stored(currentDeploymentID, fixture),
                   "neuron_artifact_current_stream_prepares_publishes_and_adopts_fixture");
      suite.expect(neuron.artifactFinished() && neuron.lastArtifactAdopted && neuron.lastArtifactSourceCurrent,
                   "neuron_artifact_current_stream_completes_on_ring_after_durable_adoption");

      constexpr uint64_t staleDeploymentID = 0xE71F02ULL;
      ring.timedOut = false;
      neuron.artifactFinishes = 0;
      neuron.retainPendingDownload(staleDeploymentID);
      suite.expect(neuron.submit(staleDeploymentID, fixture.substr(0, fixture.size(), Copy::yes)),
                   "neuron_artifact_queues_stale_stream_fixture");
      neuron.replaceBrainWithoutClosing();
      runRingUntil(ring, [&] { return neuron.artifactFinished(); });
      suite.expect(ring.timedOut == false && neuron.stored(staleDeploymentID, fixture) == false &&
                       neuron.lastArtifactAdopted == false && neuron.lastArtifactSourceCurrent == false,
                   "neuron_artifact_stale_incarnation_suppresses_publish_and_adoption");
      suite.expect(neuron.hasPendingDownload(staleDeploymentID),
                   "neuron_artifact_replacement_retains_download_for_existing_reconnect_replay");
      neuron.queueReplacementControl();
      suite.expect(neuron.pendingDownloadRequests(staleDeploymentID) == 1,
                   "neuron_artifact_replacement_requeues_retained_download_on_accepted_control_stream");
    }
  }

  ring.timedOut = false;
  runRingUntil(ring, [&] { return neuron.quiesceArtifactIOForTest(); });
  suite.expect(ring.timedOut == false, "neuron_artifact_raw_poll_retired_before_ring_shutdown");
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
