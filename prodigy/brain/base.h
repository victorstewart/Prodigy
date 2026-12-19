#pragma once

#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/pool.h>
#include <networking/stream.h>
#include <networking/message.h>
#include <networking/ring.h>
#include <prodigy/version.h>
#include <prodigy/debug.h>
#include <prodigy/iaas/iaas.h>
#include <prodigy/neuron/base.h>
#include <prodigy/containerstore.h>
#include <prodigy/brain/rack.h>
#include <prodigy/brain/machine.h>
#include <prodigy/container.retirement.h>
#include <prodigy/brain/timing.knobs.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/brain/metrics.h>
#include <prodigy/transport.artifact.h>
#include <prodigy/artifact.io.h>
#include <functional>
#include <memory>
#include <networking/reconnector.h>

class ContainerView;
class ContainerPlan;
class ApplicationDeployment;
class MachineTicket;
class Mesh;
class MeshNode;
class Wormhole;
class TlsResumptionApplyAck;
class CredentialApplyAck;

// Provider completions resume their caller from inside CoroutineStack::co_consume().
// A caller that owns its stack can finish during that resume, but it must not
// destroy the stack until the active consumer has returned to its outer frame.
class BrainProviderCoroutineStack final : public CoroutineStack {
  uint32_t activeConsumers = 0;
  bool retirementRequested = false;

public:

  void co_consume(void) override
  {
    activeConsumers += 1;
    CoroutineStack::co_consume();
    activeConsumers -= 1;
    if (retirementRequested && activeConsumers == 0)
    {
      delete this;
    }
  }

  void retire(void)
  {
    retirementRequested = true;
    if (activeConsumers == 0)
    {
      delete this;
    }
  }
};

constexpr inline int64_t prodigyOperatorCancellationTombstoneRetentionMs =
    24LL * 60LL * 60LL * 1000LL;

class BrainFailedDeploymentCleanerDispatcher final : public TimeoutDispatcher {
public:
  using Callback = void (*)(void *, TimeoutPacket *);

  void *context = nullptr;
  Callback callback = nullptr;

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (callback)
    {
      callback(context, packet);
    }
  }
};

class BrainView : public RingInterface, public ProdigyArtifactStream, public CoroutineStack, public Reconnector {
public:

  Machine *machine = nullptr;
  uint128_t uuid = 0;
  int64_t boottimens = 0;
  int64_t creationTimeMs = 0;
  uint64_t version = 0;
  bool isMasterMissing = false;
  bool isMasterBrain = false;
  bool quarantined = false;
  bool weConnectToIt = false;
  bool forceConnectorOwnershipUntilMasterAck = false;
  bool connected = false;
  bool currentStreamAccepted = false;
  bool registrationFresh = false;
  bool transitionAfterBundleAckSend = false;
  bool placementPolicyCapabilityAcknowledged = false;
  bool containerRetirementCapabilityAcknowledged = false;
  bool statefulServingAuthorityCapabilityAcknowledged = false;
  bool dormantBridgeSlotNormalizationCapabilityAcknowledged = false;
  bool memberSeedBootstrapCapabilityAcknowledged = false;
  bool memberRelocationCapabilityAcknowledged = false;
  bool initialServingCohortV1Acknowledged = false;
  bool conditionalSlotsAcknowledged = false;
  bool conditionalHandoffAcknowledged = false;
  bool sequentialRelocationCapabilityAcknowledged = false;
  bool lateLaunchHealthGraceCapabilityAcknowledged = false;
  bool machineBudgetReceiptCapabilityAcknowledged = false;
  bool transportCredentialLifecycleCapabilityAcknowledged = false;
  bool authorityElectionCapabilityAcknowledged = false;
  bool applicationIDEnrollmentAcknowledged = false;
  uint64_t authorityElectionRequestNonce = 0;
  uint64_t authorityElectionRequestEpoch = 0;
  uint64_t authorityElectionLocalGeneration = 0;
  uint128_t authorityElectionPeerUUID = 0;
  int64_t authorityElectionPeerBootNs = 0;
  uint64_t authorityElectionPeerIOGeneration = 0;
  uint32_t authorityElectionPeerTransportEpoch = 0;
  int64_t authorityElectionRequestMs = 0;
  uint64_t authorityElectionGeneration = 0;
  String authorityElectionDigest;
  uint128_t containerRetirementCapabilityUUID = 0;
  int64_t containerRetirementCapabilityBootNs = 0;
  uint64_t containerRetirementCapabilityIOGeneration = 0;
  // Local elapsed time only: wall-clock corrections must not suppress probes
  // while Ring's elapsed-time liveness deadline continues to run.
  int64_t lastReceiveMs = 0;
  int64_t lastMasterRegistrationAdvertiseMs = 0;
  int64_t lastHeartbeatSendMs = 0;
  int64_t lastHeartbeatAckMs = 0;
  uint8_t peerHeartbeatEligibilityState = 0;
  uint64_t nextHeartbeatNonce = 1;
  uint64_t lastHeartbeatSentNonce = 0;
  uint64_t lastHeartbeatAckNonce = 0;
  uint32_t transportEpoch = 0;
  uint32_t confirmedMissingTransportEpoch = 0;
  uint32_t queuedCloseTransportEpoch = 0;
  uint32_t processedCloseTransportEpoch = 0;
  // A store-backed artifact is admitted once per peer request.  The receiver's
  // next reconciliation request clears the marker if it still lacks the blob;
  // a stale completion cannot suppress a fresh peer generation.
  bytell_hash_map<uint64_t, uint32_t> queuedStoreArtifactTransportEpochs = {};
  uint8_t datacenterFragment = 0;
  String kernel;
  String osID;
  String osVersionID;

  uint32_t private4 = 0; // even if it connects to us, allows us to keep it in the brain bin until (if ever) it reconnects to us. then we check the privates
  uint32_t gatewayPrivate4 = 0;
  IPAddress peerAddress = {};
  String peerAddressText;
  Vector<ClusterMachinePeerAddress> peerAddresses;
  uint32_t peerAddressIndex = 0;

  uint128_t existingMasterUUID = 0; // that master's persistent brain UUID

  BrainView()
  {
    rBuffer.reserve(8_KB);
    wBuffer.reserve(16_KB);
  }

  bool canQueueSend(void) const
  {
    if (connected == false)
    {
      return false;
    }

    if (isFixedFile == false || fslot < 0)
    {
      return false;
    }

    return (Ring::socketIsClosing(const_cast<BrainView *>(this)) == false);
  }

  void clearAuthorityElectionObservation()
  {
    authorityElectionRequestNonce = 0;
    authorityElectionRequestEpoch = 0;
    authorityElectionLocalGeneration = 0;
    authorityElectionPeerUUID = 0;
    authorityElectionPeerBootNs = 0;
    authorityElectionPeerIOGeneration = 0;
    authorityElectionPeerTransportEpoch = 0;
    authorityElectionRequestMs = 0;
    authorityElectionGeneration = 0;
    authorityElectionDigest.clear();
  }

  void reset() override
  {
    ProdigyArtifactStream::reset();
    Reconnector::reset();
    connected = false;
    currentStreamAccepted = false;
    registrationFresh = false;
    transitionAfterBundleAckSend = false;
    placementPolicyCapabilityAcknowledged = false;
    containerRetirementCapabilityAcknowledged = false;
    statefulServingAuthorityCapabilityAcknowledged = false;
    dormantBridgeSlotNormalizationCapabilityAcknowledged = false;
    memberSeedBootstrapCapabilityAcknowledged = false;
    memberRelocationCapabilityAcknowledged = false;
    initialServingCohortV1Acknowledged = false;
    conditionalSlotsAcknowledged = false;
    conditionalHandoffAcknowledged = false;
    sequentialRelocationCapabilityAcknowledged = false;
    lateLaunchHealthGraceCapabilityAcknowledged = false;
    machineBudgetReceiptCapabilityAcknowledged = false;
    transportCredentialLifecycleCapabilityAcknowledged = false;
    authorityElectionCapabilityAcknowledged = false;
    applicationIDEnrollmentAcknowledged = false;
    clearAuthorityElectionObservation();
    containerRetirementCapabilityUUID = 0;
    containerRetirementCapabilityBootNs = 0;
    containerRetirementCapabilityIOGeneration = 0;
    kernel.clear();
    osID.clear();
    osVersionID.clear();
    lastReceiveMs = 0;
    lastMasterRegistrationAdvertiseMs = 0;
    lastHeartbeatSendMs = 0;
    lastHeartbeatAckMs = 0;
    peerHeartbeatEligibilityState = 0;
    nextHeartbeatNonce = 1;
    lastHeartbeatSentNonce = 0;
    lastHeartbeatAckNonce = 0;
    confirmedMissingTransportEpoch = 0;
  }

  void noteTransportActivated(void)
  {
    machineBudgetReceiptCapabilityAcknowledged = false;
    applicationIDEnrollmentAcknowledged = false;
    int64_t nowMs = Time::msSinceBoot();
    lastReceiveMs = nowMs;
    lastMasterRegistrationAdvertiseMs = 0;
    lastHeartbeatSendMs = 0;
    lastHeartbeatAckMs = nowMs;
    peerHeartbeatEligibilityState = 0;
    nextHeartbeatNonce = 1;
    lastHeartbeatSentNonce = 0;
    lastHeartbeatAckNonce = 0;
    confirmedMissingTransportEpoch = 0;
    if (transportEpoch == UINT32_MAX)
    {
      transportEpoch = 1;
    }
    else
    {
      transportEpoch += 1;
    }
  }

  void noteCloseQueuedForCurrentTransport(void)
  {
    queuedCloseTransportEpoch = transportEpoch;
  }

  void notePeerMessageReceived(int64_t nowMs = Time::msSinceBoot())
  {
    lastReceiveMs = nowMs;
  }

  void notePeerHeartbeatAck(uint64_t nonce, int64_t nowMs = Time::msSinceBoot())
  {
    if (nonce == 0 || nonce > lastHeartbeatSentNonce || nonce <= lastHeartbeatAckNonce)
    {
      return;
    }

    lastHeartbeatAckNonce = nonce;
    lastHeartbeatAckMs = nowMs;
  }

  // we need some kind of log to know what updates to replay for slave brains?
  void sendRegistration(int64_t boottimens, uint64_t version, uint128_t existingMasterUUID)
  {
    if (canQueueSend() == false)
    {
      PRODIGY_DEBUG_LOG(
                   "prodigy debug brain registration-skip private4=%u connected=%d isFixed=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d closing=%d tls=%d negotiated=%d wbytes=%u\n",
                   private4,
                   int(connected),
                   int(isFixedFile),
                   fd,
                   fslot,
                   int(pendingSend),
                   int(pendingRecv),
                   int(Ring::socketIsClosing(this)),
                   int(transportEncryptionEnabled()),
                   int(isTransportNegotiated()),
                   uint32_t(wBuffer.outstandingBytes()));
      PRODIGY_DEBUG_FLUSH();
      return;
    }

    // send them our uuid + boottimens
    // figure out who main brain is... if us then we gather machines and do other stuff,
    // we would only be booting into main brain if we were the first machine in the datacenter... so by definition no other machines or state to gather/sync

    // uuid(16) boottimens(8) version(8) existingMasterUUID(16) kernel{4} osID{4} osVersionID{4}
    uint32_t headerOffset = Message::appendHeader(wBuffer, static_cast<uint16_t>(BrainTopic::registration));
    Message::append(wBuffer, thisNeuron->uuid);
    Message::append(wBuffer, boottimens);
    Message::append(wBuffer, version);
    Message::append(wBuffer, existingMasterUUID);
    Message::appendValue(wBuffer, thisNeuron->kernel);
    Message::appendValue(wBuffer, thisNeuron->osID);
    Message::appendValue(wBuffer, thisNeuron->osVersionID);
    Message::finish(wBuffer, headerOffset);

    Ring::queueSend(this);
    PRODIGY_DEBUG_LOG(
                 "prodigy debug brain registration-queued private4=%u connected=%d isFixed=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tls=%d negotiated=%d sendBytes=%u queuedBytes=%llu wbytes=%u\n",
                 private4,
                 int(connected),
                 int(isFixedFile),
                 fd,
                 fslot,
                 int(pendingSend),
                 int(pendingRecv),
                 int(transportEncryptionEnabled()),
                 int(isTransportNegotiated()),
                 unsigned(pendingSendBytes),
                 (unsigned long long)queuedSendOutstandingBytes(),
                 uint32_t(wBuffer.outstandingBytes()));
    PRODIGY_DEBUG_FLUSH();
  }

  void sendMasterMissing(void)
  {
    if (canQueueSend() == false)
    {
      return;
    }

    Message::appendEcho(wBuffer, static_cast<uint16_t>(BrainTopic::masterMissing));
    Ring::queueSend(this);
  }

  void respondMasterMissing(bool status)
  {
    if (canQueueSend() == false)
    {
      return;
    }

    Message::construct(wBuffer, static_cast<uint16_t>(BrainTopic::masterMissing), status);
    Ring::queueSend(this);
  }

  void sendPeerHeartbeat(int64_t nowMs = Time::msSinceBoot())
  {
    if (canQueueSend() == false)
    {
      return;
    }

    uint64_t nonce = nextHeartbeatNonce;
    nextHeartbeatNonce += 1;
    if (nextHeartbeatNonce == 0)
    {
      nextHeartbeatNonce = 1;
    }

    Message::construct(wBuffer, static_cast<uint16_t>(BrainTopic::peerHeartbeat), false, nonce);
    Ring::queueSend(this);
    lastHeartbeatSendMs = nowMs;
    lastHeartbeatSentNonce = nonce;
  }

  void respondPeerHeartbeat(uint64_t nonce)
  {
    if (canQueueSend() == false)
    {
      return;
    }

    Message::construct(wBuffer, static_cast<uint16_t>(BrainTopic::peerHeartbeat), true, nonce);
    Ring::queueSend(this);
  }
};

class BrainBase : public RingMultiplexer {
public:

  enum class UpdateSelfPersistenceAdmission : uint8_t { admitted, backpressured, rejected };

  // Brain owns the Ring turn following ArtifactIO completion.  Callers use
  // this only for an explicit capacity miss; a rejected write is terminal.
  virtual bool deferPersistenceBackpressureContinuation(std::function<void()> continuation)
  {
    (void)continuation;
    return false;
  }

  // Update progress is fenced behind one particular durable receipt. Unlike
  // ordinary best-effort persistence, its owner must learn if an ArtifactIO
  // wait is stopped so it can retain the command fence rather than strand an
  // operation with no future completion edge.
  virtual bool deferUpdateSelfPersistenceBackpressureContinuation(std::function<void(bool)> continuation)
  {
    (void)continuation;
    return false;
  }

  virtual UpdateSelfPersistenceAdmission updateSelfPersistenceAdmission(void)
  {
    return UpdateSelfPersistenceAdmission::admitted;
  }

  // Brain retains canonical container records until deployment and machine objects
  // exist. A terminal-failure cleaner must not cull that deployment meanwhile.
  virtual bool failedDeploymentRetentionWaitsForCanonicalRuntime(uint64_t deploymentID) const
  {
    (void)deploymentID;
    return false;
  }

  std::unique_ptr<ProdigyArtifactIO> artifactIO;

  bool ensureArtifactIO(void)
  {
    if (artifactIO == nullptr) artifactIO = ProdigyArtifactIO::startOwned();
    return artifactIO != nullptr;
  }

  // Ring-thread only, once the artifact worker has stopped: every
  // preparation's result is visible and none of their completions will run,
  // so an owner removes the stage files those preparations left behind.
  virtual void retireAbandonedArtifactStages(void) {}

  void stopArtifactIO(void)
  {
    if (artifactIO)
    {
      artifactIO->stop();
      artifactIO.reset();
    }
    retireAbandonedArtifactStages();
  }

  bool quiesceArtifactIOForBundleExec(void)
  {
    if (artifactIO && artifactIO->quiesceForExec() == false) return false;
    retireAbandonedArtifactStages();
    return true;
  }


  static inline Vector<String> launchArguments = {};

  static void captureLaunchArguments(int argc, char *argv[])
  {
    launchArguments.clear();
    if (argc <= 0 || argv == nullptr)
    {
      return;
    }

    launchArguments.reserve(uint64_t(argc));
    for (int i = 0; i < argc; ++i)
    {
      if (argv[i] == nullptr)
      {
        break;
      }

      String argument = {};
      argument.assign(argv[i]);
      launchArguments.push_back(std::move(argument));
    }
  }

  static bool buildLaunchArgumentsForExec(const String& binaryPath, Vector<char *>& argv)
  {
    argv.clear();
    if (launchArguments.empty())
    {
      return false;
    }

    launchArguments[0].assign(binaryPath);
    argv.reserve(launchArguments.size() + 1);
    for (String& argument : launchArguments)
    {
      argv.push_back(const_cast<char *>(argument.c_str()));
    }

    argv.push_back(nullptr);
    return true;
  }

  virtual bool prepareForBundleExec(String& failure)
  {
    failure.clear();
    return true;
  }

  virtual void prepareForBundleExecAsync(std::function<void(bool, String)> completion)
  {
    String failure;
    const bool ready = prepareForBundleExec(failure);
    completion(ready, std::move(failure));
  }

  virtual bool quiescePersistenceForBundleExec() { return true; }

  static MachineState machineBootstrapLifecycleState(int64_t creationTimeMs)
  {
    if (creationTimeMs > 0)
    {
      if (int64_t sinceCreationMs = Time::now<TimeResolution::ms>() - creationTimeMs; sinceCreationMs < Time::minsToMs(7))
      {
        return MachineState::deploying;
      }
    }

    return MachineState::unknown;
  }

  static bool controlPlaneDevModeEnabled(void)
  {
    if (const char *devMode = getenv("PRODIGY_DEV_MODE"); devMode && devMode[0] == '1' && devMode[1] == '\0')
    {
      return true;
    }

    return false;
  }

  static uint32_t controlPlaneConnectTimeoutMs(bool isDevMode = false)
  {
    return (isDevMode ? prodigyBrainDevControlPlaneConnectTimeoutMs : prodigyBrainControlPlaneConnectTimeoutMs);
  }

  static uint32_t controlPlaneConnectAttemptsBudget(bool isDevMode = false)
  {
    return (isDevMode ? prodigyBrainDevControlPlaneConnectAttempts : prodigyBrainControlPlaneConnectAttempts);
  }

  static uint32_t machineInitialConnectAttemptTimeMs(int64_t creationTimeMs, int64_t connectTimeoutMs, uint32_t defaultAttemptsBudget, bool isDevMode = false)
  {
    uint32_t connectAttemptTimeMs = 0;
    if (creationTimeMs > 0)
    {
      if (int64_t sinceCreationMs = Time::now<TimeResolution::ms>() - creationTimeMs; sinceCreationMs < Time::minsToMs(7))
      {
        connectAttemptTimeMs = Time::minsToMs(7) - sinceCreationMs;
      }
    }

    connectAttemptTimeMs += uint32_t(connectTimeoutMs) * defaultAttemptsBudget;
    if (isDevMode && connectAttemptTimeMs < 10'000)
    {
      connectAttemptTimeMs = 10'000;
    }

    return connectAttemptTimeMs;
  }

  static uint32_t machineBootstrapSoftEscalationTimeoutMs(int64_t creationTimeMs, int64_t connectTimeoutMs, uint32_t defaultAttemptsBudget, bool isDevMode = false)
  {
    uint32_t timeoutMs = prodigyBrainControlPlaneSoftEscalationFloorMs;
    uint32_t bootstrapWindowMs = machineInitialConnectAttemptTimeMs(
        creationTimeMs,
        connectTimeoutMs,
        defaultAttemptsBudget,
        isDevMode);

    if (bootstrapWindowMs > timeoutMs)
    {
      timeoutMs = bootstrapWindowMs;
    }

    return timeoutMs;
  }

  static uint32_t controlPlaneIgnitionTimeoutMs(bool isDevMode = false)
  {
    return machineBootstrapSoftEscalationTimeoutMs(
        0,
        controlPlaneConnectTimeoutMs(isDevMode),
        controlPlaneConnectAttemptsBudget(isDevMode),
        isDevMode);
  }

  uint64_t version = ProdigyBinaryVersion;
  BrainConfig brainConfig;

  BrainIaaS *iaas = nullptr;

  bytell_hash_map<uint32_t, Rack *> racks;
  bytell_hash_set<Machine *> machines;
  bytell_hash_set<BrainView *> brains;
  bytell_hash_map<uint128_t, ContainerView *> containers;
  bytell_hash_set<uint128_t> pendingReplacementTCPRetirements;
  // Sources whose drain was restored after their successor was lost; each
  // drains again once a successor covers every endpoint.
  bytell_hash_set<uint128_t> replacementSuccessorWaits;
  // How each planned stop of a member with wormholes went: drained behind a
  // successor, or stopped at once because none served every endpoint.
  uint64_t plannedStopDrains = 0;
  uint64_t plannedStopsWithoutDrain = 0;
  bytell_hash_map<uint64_t, ApplicationDeployment *> deployments;
  // Claim batches being consumed right now, so shard-group separation still
  // counts the claims that left machine->claims for that pass.
  Vector<ResumingMachineClaims *> resumingMachineClaims;
  bytell_hash_map<uint16_t, ApplicationDeployment *> deploymentsByApp; // when not master we only fill this
  // these are were non master brains store deployment plans
  bytell_hash_map<uint64_t, DeploymentPlan> deploymentPlans;
  Vector<ProdigyStatefulWorkerTopologyUpgradeOperation> statefulWorkerTopologyUpgradeRuntimeState;
  Vector<ProdigyDeferredStatefulScaleIntent> deferredStatefulScaleIntentRuntimeState;
  Vector<ProdigyStatefulInPlaceUpdateOperation> statefulInPlaceUpdateRuntimeState;
  Vector<ProdigyLateLaunchHealthGrace> lateLaunchHealthGraces;
  virtual void noteLateLaunchHealthGraceChanged(ApplicationDeployment * = nullptr, uint128_t = 0)
  {
    persistLocalRuntimeStateAsync();
  }
  // A hold whose deployment is gone has no owner left to resolve it; the
  // deployment's own erase paths do not all clear their holds.  Only the
  // master prunes, and only once its recovered inventory is complete.
  bool pruneOrphanLateLaunchHealthGraces(void)
  {
    if (!canControlNeurons() || deploymentLifecycleRecoveryPending() || lateLaunchHealthGraces.empty()) return false;
    const auto before = lateLaunchHealthGraces.size();
    lateLaunchHealthGraces.erase(std::remove_if(lateLaunchHealthGraces.begin(), lateLaunchHealthGraces.end(),
        [&](const ProdigyLateLaunchHealthGrace& grace) { return !deployments.contains(grace.deploymentID); }),
        lateLaunchHealthGraces.end());
    if (lateLaunchHealthGraces.size() == before) return false;
    noteLateLaunchHealthGraceChanged();
    return true;
  }
  // Every deployment that has completed a rollout.  Deployment state is not
  // replicated, so this is how a promoted master tells a deployment that
  // has served from an interrupted first rollout.  While the history is not
  // known (adopted from a record that lacked it) the set is a lower bound
  // and any deployment may have served.
  bytell_hash_set<uint64_t> servedDeploymentIDs;
  bool servedDeploymentHistoryKnown = true;
  bool deploymentMayHaveServed(uint64_t deploymentID) const
  {
    return !servedDeploymentHistoryKnown || servedDeploymentIDs.contains(deploymentID);
  }
  void noteDeploymentServed(uint64_t deploymentID)
  {
    if (servedDeploymentIDs.contains(deploymentID)) return;
    servedDeploymentIDs.insert(deploymentID);
    noteLateLaunchHealthGraceChanged();
  }
  Vector<uint64_t> servedDeploymentRecord(void) const
  {
    Vector<uint64_t> record = {};
    for (uint64_t deploymentID : servedDeploymentIDs) record.push_back(deploymentID);
    std::sort(record.begin(), record.end());
    return record;
  }
  void adoptServedDeploymentRecord(const Vector<uint64_t>& record, bool known)
  {
    servedDeploymentIDs.clear();
    for (uint64_t deploymentID : record) servedDeploymentIDs.insert(deploymentID);
    servedDeploymentHistoryKnown = known;
  }
  // Canonical (ascending deploymentID) replicated stateless autoscale state.
  Vector<ProdigyStatelessAutoscaleState> statelessAutoscaleRuntimeState;
  Vector<RoutableResourceLease> routableResourceLeaseRuntimeState;

  // Single-holder advertisements (prodigy/brain/single.holder.h).  The
  // records are the latest assignment per service number; a service in
  // singleHolderUndurable has a record not yet durably committed, and its
  // advertisement stays gated for every member until it is.
  Vector<ProdigySingleHolderRecord> singleHolderRuntimeState;
  bytell_hash_set<uint64_t> singleHolderUndurable;
  bytell_hash_set<uint64_t> singleHolderCommitting;
  bytell_hash_set<uint64_t> singleHolderReconcileAgain;
  bytell_hash_map<uint64_t, uint64_t> singleHolderAnnouncedGeneration;
  bytell_hash_map<uint128_t, int64_t> singleHolderStreamLostAtMs; // by machine UUID
  uint64_t singleHolderRandomState = 0;

  virtual bool singleHolderAuthorityActive(void) const
  {
    return canControlNeurons();
  }
  // Persists (and on a master, replicates) the single-holder records; the
  // completion is the durable receipt.
  virtual void commitSingleHolderRuntimeStateAsync(std::function<void(bool)> completion)
  {
    persistLocalRuntimeStateAsync(std::move(completion));
  }
  virtual void armSingleHolderRecheck(uint32_t delayMs)
  {
    (void)delayMs;
  }
  virtual int64_t singleHolderNowMs(void) const { return Time::now<TimeResolution::ms>(); }
  // Reserved application names by ID.  Pairings name each peer from here.
  bytell_hash_map<uint16_t, String> reservedApplicationNamesByID;
  // The name a container is told for an application, or empty when none is
  // reserved (that pairing is then not delivered to the container).
  String pairingApplicationName(uint16_t applicationID) const
  {
    if (auto it = reservedApplicationNamesByID.find(applicationID); it != reservedApplicationNamesByID.end()) return it->second;
    return String();
  }
  uint64_t singleHolderRandom(void);
  bool singleHolderDeclared(const ContainerView *container, uint64_t service) const;
  bool singleHolderPairingGated(const ContainerView *advertiser, const MeshNode *subscriber) const;
  bool singleHolderEligible(ContainerView *container, uint64_t service, bool asCurrentHolder, bool *streamLossDemotes = nullptr);
  void sendSingleHolderNotice(ContainerView *member, const ProdigySingleHolderRecord& record);
  void noteSingleHolderMemberChanged(ContainerView *container);
  void reconcileSingleHolderService(uint64_t service, ContainerView *changedMember = nullptr);
  void reconcileAllSingleHolderServices(void);
  void noteSingleHolderMachineStreamLost(const Machine *machine);
  void resendSingleHolderNoticesToMachine(const Machine *machine);
  void demoteSingleHolderForStreamLoss(ContainerView *holder);
  void revokeSingleHolderStreamDemotedUpload(ContainerView *container);
  void restoreSingleHolderStreamDemotedMembers(const Machine *machine);
  void noteSingleHolderMachineStateUploaded(const Machine *machine);
  void loadSingleHolderRuntimeState(const Vector<ProdigySingleHolderRecord>& records);

  virtual void noteStatefulWorkerTopologyUpgradeRuntimeStateChanged(void)
  {
  }

  virtual void noteDeferredStatefulScaleIntentRuntimeStateChanged(void)
  {
  }

  virtual void noteStatelessAutoscaleRuntimeStateChanged(void)
  {
  }

  virtual void noteRoutableResourceLeaseRuntimeStateChanged(void)
  {
  }

  virtual uint32_t releaseRoutableResourceLeasesForDeployment(uint64_t deploymentID)
  {
    uint32_t released = 0;
    for (auto it = routableResourceLeaseRuntimeState.begin(); it != routableResourceLeaseRuntimeState.end();)
    {
      if (it->owner.deploymentID == deploymentID)
      {
        it = routableResourceLeaseRuntimeState.erase(it);
        released += 1;
      }
      else
      {
        ++it;
      }
    }
    if (released > 0)
    {
      noteRoutableResourceLeaseRuntimeStateChanged();
    }
    return released;
  }

  // Terminal failures remain recoverable for one bounded retention window.
  TimeoutPacket failedDeploymentCleaner;
  BrainFailedDeploymentCleanerDispatcher failedDeploymentCleanerDispatcher;
  bool failedDeploymentCleanerArmed = false;
  bytell_hash_map<uint64_t, FailedDeploymentRecord> failedDeployments;

  bytell_hash_set<uint32_t> usedMachineFragments;

  // only master also
  Mesh *mesh;
  MetricsStore metrics;

  constexpr static int64_t metricRetentionMs = prodigyBrainMetricRetentionMs; // 6h
  constexpr static int64_t metricTrimMinIntervalMs = prodigyBrainMetricTrimMinIntervalMs;
  constexpr static int64_t metricPersistMinIntervalMs = prodigyBrainMetricPersistMinIntervalMs;
  constexpr static int64_t autoscaleIntervalMs = prodigyBrainAutoscaleIntervalMs; // 1 minute
  int64_t lastMetricTrimMs = 0;
  int64_t lastMetricPersistMs = 0;

  static uint64_t metricKeyFromName(const String& metricName)
  {
    return ProdigyMetrics::metricKeyForName(metricName);
  }

  void recordContainerMetric(uint64_t deploymentID, uint128_t containerUUID, uint64_t metricKey, int64_t sampleTimeMs, double value)
  {
    metrics.record(deploymentID, containerUUID, metricKey, sampleTimeMs, value);

    int64_t nowMs = Time::now<TimeResolution::ms>();
    // Followers receive the same history but do not run deployment autoscaling.
    // Enforce retention here before either role captures a persistent snapshot.
    trimContainerMetrics(nowMs);
    if (lastMetricPersistMs == 0 || (nowMs - lastMetricPersistMs) >= metricPersistMinIntervalMs)
    {
      lastMetricPersistMs = nowMs;
      persistLocalRuntimeStateAsync();
    }
  }

  void trimContainerMetrics(int64_t nowMs)
  {
    if (lastMetricTrimMs > 0 && (nowMs - lastMetricTrimMs) < metricTrimMinIntervalMs)
    {
      return;
    }

    metrics.trimRetention(nowMs, metricRetentionMs);
    lastMetricTrimMs = nowMs;
  }

  // some application might require vertical scaling instead of horizontal
  virtual void respinApplication(ApplicationDeployment *deployment) = 0;
  virtual void pushSpinApplicationProgressToMothership(ApplicationDeployment *deployment, const String& message) = 0;
  virtual void spinApplicationFailed(ApplicationDeployment *deployment, const String& message) = 0;
  virtual void spinApplicationFin(ApplicationDeployment *deployment) = 0;
  virtual void operatorCancellationContainersTerminated(ApplicationDeployment *deployment)
  {
    (void)deployment;
  }
  virtual void operatorCancellationDestructionReissued(ApplicationDeployment *deployment,
                                                       ContainerView *container)
  {
    (void)deployment;
    (void)container;
  }
  virtual bool persistLocalRuntimeState(void)
  {
    return true;
  }
  using PersistenceCompletion = std::function<void(bool)>;
  // A completion is a durable receipt, never queue admission. The inline
  // adapter keeps startup-only and synchronous test stores on the same API.
  // Live runtimes override this with the single ordered persistent writer.
  std::shared_ptr<uint8_t> persistenceLifetime = std::make_shared<uint8_t>(0);
  virtual void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {})
  {
    const bool durable = persistLocalRuntimeState();
    if (completion) completion(durable);
  }
  // Persists (and on a master, replicates) the in-flight same-container
  // updates; the completion is the durable receipt.
  virtual void commitStatefulInPlaceUpdateRuntimeStateAsync(PersistenceCompletion completion)
  {
    persistLocalRuntimeStateAsync(std::move(completion));
  }
  // True while any Neuron with a live control stream has not registered at
  // this Brain's ProdigyBinaryVersion; `reason` names the ones behind.
  virtual bool neuronsBehindBinaryVersion(String *reason) const
  {
    uint32_t behind = 0;
    for (const Machine *machine : machines)
    {
      if (machine == nullptr || neuronControlStreamActive(machine) == false)
      {
        continue;
      }
      // A version not registered on the live stream is unknown: an older
      // Neuron's registration does not carry one.
      const uint64_t reported = machine->neuron.reportedBinaryVersionIOGeneration == machine->neuron.ioGeneration
          ? machine->neuron.reportedBinaryVersion : 0;
      if (reported >= ProdigyBinaryVersion)
      {
        continue;
      }
      behind += 1;
      if (reason == nullptr)
      {
        return true;
      }
      if (behind <= 8)
      {
        if (reason->size() > 0) reason->append(", "_ctv);
        if (reported == 0) reason->snprintf_add<"machine {itoa} (version unreported)"_ctv>(machine->uuid);
        else reason->snprintf_add<"machine {itoa} (version {itoa})"_ctv>(machine->uuid, reported);
      }
    }
    if (behind == 0)
    {
      return false;
    }
    if (behind > 8) reason->snprintf_add<" and {itoa} more"_ctv>(behind - 8);
    reason->snprintf_add<"; this Brain runs version {itoa}"_ctv>(ProdigyBinaryVersion);
    return true;
  }
  // Called when a Neuron registers: rollouts held by
  // neuronsBehindBinaryVersion re-check it.
  void resumeInPlaceRolloutsHeldForNeuronVersions(void);
  // A durable snapshot can outlive its unconfirmed boot-state follow-up.
  // A bounded authority caller cannot safely treat that as a rejected write.
  enum class RuntimePersistenceResult : uint8_t { durable, backpressured, failed, indeterminate };
  using RuntimePersistenceCompletion = std::function<void(RuntimePersistenceResult)>;
  virtual void persistLocalRuntimeStateWithResultAsync(RuntimePersistenceCompletion completion)
  {
    persistLocalRuntimeStateAsync([completion = std::move(completion)](bool durable) {
      if (completion)
      {
        completion(durable ? RuntimePersistenceResult::durable : RuntimePersistenceResult::failed);
      }
    });
  }
  virtual bool routablePrefixReleasePending(uint128_t uuid) const
  {
    (void)uuid;
    return false;
  }
  virtual void adoptLocalMachineHardwareProfile(const MachineHardwareProfile& hardware)
  {
    (void)hardware;
  }
  virtual void noteLocalMachineHardwareInventoryFailure(const MachineHardwareProfile& hardware)
  {
    (void)hardware;
  }
  virtual void noteLocalContainerHealthy(uint128_t containerUUID)
  {
    (void)containerUUID;
  }
  virtual void noteLocalContainerRuntimeReady(uint128_t containerUUID)
  {
    (void)containerUUID;
  }
  virtual void noteLocalContainerCredentialApplyAck(uint128_t containerUUID, const CredentialApplyAck& ack)
  {
    (void)containerUUID;
    (void)ack;
  }
  virtual void armWormholeRuntimeAckDeadline(ContainerView *container)
  {
    (void)container;
  }
  virtual void failMemberWithUnappliedWormholeRoutes(ContainerView *container, const String& report)
  {
    (void)container;
    (void)report;
  }
  virtual void replicateContainerRuntimeStateToFollowers(ContainerView *container)
  {
    (void)container;
  }
  virtual uint32_t nextTaskAttemptNumber(const DeploymentPlan& plan)
  {
    (void)plan;
    return 1;
  }
  virtual void noteTaskAttemptAssigned(const DeploymentPlan& plan, const ContainerView& container)
  {
    (void)plan;
    (void)container;
  }
  virtual void noteTaskAttemptTerminal(ApplicationDeployment *deployment, ContainerView *container, const TaskTermination& termination)
  {
    (void)deployment;
    (void)container;
    (void)termination;
  }
  // Called right after a spinContainer frame is queued: ask the Neuron to
  // confirm the process start and bound the wait (Brain::
  // expireUnconfirmedContainerLaunches).
  virtual void requestContainerLaunchConfirmation(ContainerView *container)
  {
    (void)container;
  }
  virtual bool deploymentApiCredentialsAvailableForLaunch(const DeploymentPlan& deploymentPlan, String *failure = nullptr) const
  {
    (void)deploymentPlan;
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  virtual bool applyCredentialsToContainerPlan(const DeploymentPlan& deploymentPlan, const ContainerView& container, ContainerPlan& plan)
  {
    (void)deploymentPlan;
    (void)container;
    (void)plan;
    return true;
  }
  virtual bool canControlNeurons(void) const
  {
    return true;
  }

  virtual bool canInitializeMachineConfigCapacity(void) const
  {
    return true;
  }

  // Receipts that can launch a process must be bound to the authority that
  // requested them.  Startup/test owners have one stable authority; Brain
  // overrides this with its elected master epoch.
  virtual uint64_t containerLaunchAuthorityEpoch(void) const
  {
    return canControlNeurons() ? 1 : 0;
  }

  // A retirement journal that cannot be decoded blocks every scheduler and
  // ingress path from assigning a replacement UUID.
  virtual bool deploymentLaunchFenced(uint64_t deploymentID) const
  {
    (void)deploymentID;
    return false;
  }

  virtual bool ensureDeploymentReplication(ApplicationDeployment *) { return brains.empty(); }
  virtual bool deploymentIsIndexedApplicationChainMember(const ApplicationDeployment *) const { return false; }

  virtual bool workerBundleUpgradeTransitionPending(const Machine *machine) const
  {
    (void)machine;
    return false;
  }
  // Stateful source retirement is opt-in: the concrete Brain must durably
  // journal every source and prove capability/authority ACK coverage first.
  virtual bool prepareStatefulTopologyRetirement(ApplicationDeployment *deployment)
  {
    (void)deployment;
    return false;
  }
  // The serving decision is committed by the same authority owner before
  // deployment reconciliation can publish it or retire its previous owner.
  virtual bool prepareStatefulServingTransition(
      ApplicationDeployment *, StatefulWorkerTopologyUpgradePhase)
  {
    return false;
  }

  enum class StatefulServingLaunchAdmission : uint8_t { ready, pending, rejected };
  enum class StatefulServingResourceAdjustmentAdmission : uint8_t { ready, pending, rejected };
  virtual const Vector<ProdigyManagedMachineSchema> *approvedMachineSchemas() const { return nullptr; }
  virtual bool statefulServingDecisionExists(uint64_t) const { return false; }
  virtual bool statefulScaleTargetSettled(const ApplicationConfig& live) const
  {
    return !statefulServingDecisionExists(live.deploymentID());
  }
  virtual const ProdigyStatefulServingAuthority *memberRelocation(uint64_t) const { return nullptr; }
  virtual bool prepareMemberRelocation(ApplicationDeployment *, ContainerView *, Machine *, const ApplicationConfig&)
  {
    return false;
  }
  virtual bool prepareMemberRelocations(ApplicationDeployment *deployment, ContainerView *source, Machine *destination,
                                        const ApplicationConfig& target,
                                        const Vector<ProdigyMemberRelocationReservation>& pending)
  {
    return pending.empty() && prepareMemberRelocation(deployment, source, destination, target);
  }
  virtual bool statefulServingRecoveryReady() const { return true; }
  // A topology upgrade may reuse the ordinary sibling service for its
  // one-way local replay only after the concrete authority owner has
  // durably selected that operation and every Brain can understand it.
  // The conservative default preserves the historical bridge-slot route.
  virtual bool containerAllocationJournal(ProdigyContainerRetirementJournal&) const { return true; }

  // An undecodable retirement journal reserves every fragment (fail closed).
  std::bitset<256> containerFragmentReservations(uint128_t) const
  {
    ProdigyContainerRetirementJournal journal;
    return containerAllocationJournal(journal) ? std::bitset<256>() : ~std::bitset<256>();
  }

  uint128_t allocateContainerUUID(uint128_t fixedUUID, const Vector<uint128_t>& staged = {}) const
  {
    ProdigyContainerRetirementJournal journal;
    if (!containerAllocationJournal(journal)) return 0;
    const auto unavailable = [&](uint128_t uuid) {
      return !uuid || containers.contains(uuid) ||
          (!fixedUUID && prodigyFindContainerRetirementIntentInValidatedJournal(journal, uuid)) ||
          std::find(staged.begin(), staged.end(), uuid) != staged.end();
    };
    if (fixedUUID) return unavailable(fixedUUID) ? 0 : fixedUUID;
    uint128_t uuid = Random::generateNumberWithNBits<128, uint128_t>();
    // Keep the ordinary allocator's deterministic collision recovery.
    while (unavailable(uuid)) ++uuid;
    return uuid;
  }

  // A member-reseed authority names a quarantined predecessor which remains
  // locally retained for evidence, but must not rejoin the serving mesh.
  virtual bool statefulReseedPredecessorExcluded(const ContainerView *) const { return false; }
  // A member whose stale store the master has recorded never holds a
  // single-holder role and is never paired as one.
  virtual bool singleHolderReseedFenced(const ContainerView *) const { return false; }
  // The master records a stateful member's permanent retirement when its
  // view is finally destroyed, and delivers outstanding notices to a member
  // once it is runtime ready.
  virtual void recordStatefulMemberRetirement(ContainerView *) {}
  // A member with a same-container update in flight keeps its UUID through
  // it; no destruction during that update is reported as a retirement.
  bool statefulInPlaceUpdateOwnsMember(uint128_t containerUUID, bool receiptPending) const
  {
    if (receiptPending) return true;
    for (const ProdigyStatefulInPlaceUpdateOperation& operation : statefulInPlaceUpdateRuntimeState)
      if (operation.containerUUID == containerUUID) return true;
    return false;
  }
  virtual void deliverStatefulMemberRetirementsTo(ContainerView *) {}
  virtual bool desiredStatefulReplicaCount(uint64_t, uint32_t, uint32_t&) const { return false; }
  virtual uint32_t desiredStatefulShardGroupCount(uint64_t) const { return 0; }
  // A promoted master materializes every durable plan before its retained
  // inventory is attested; deployment lifecycles resume only after that
  // inventory recovery barrier opens.
  virtual bool deploymentLifecycleRecoveryPending(void) const { return false; }
  virtual void armDeploymentRecoveryRecheck(void) {}
  virtual StatefulServingResourceAdjustmentAdmission prepareStatefulServingResourceAdjustment(
      ApplicationDeployment *, const ApplicationConfig&)
  {
    return StatefulServingResourceAdjustmentAdmission::ready;
  }
  virtual bool refreshStatefulServingMachineCapacity(const Vector<Machine *>&) { return false; }
  virtual bool statefulServingResourceObservationSupported(const Machine *) const { return false; }
  // Resize adoption: sends a member its in-place target under the member's
  // deltaID (the same id while that target is outstanding) once that id is
  // durable; false when the Brain does not run the handshake for it. Also
  // whether a resize of the member is sent and not finished (unanswered or
  // deferred).
  virtual bool dispatchResizeGrant(ContainerView *, uint16_t, uint32_t, uint32_t, bool, uint32_t) { return false; }
  virtual bool resizeAdoptionOutstanding(uint128_t) const { return false; }
  virtual const ProdigyResizeAdoptionRecord *resizeAdoptionRecordView(uint128_t) const { return nullptr; }
  virtual bool prepareStatefulClientChange(ApplicationDeployment *, uint32_t, uint128_t) { return false; }
  // Empty until a verified all-writer store explicitly opts in across all voters.
  bytell_hash_set<uint16_t> conditionalSlotApplications;
  virtual uint64_t conditionalStandbyRevision(uint16_t) { return 0; }
  virtual bool boundedAuthorityEffects() const { return false; }
  virtual bool stageInitialServingCohort(ApplicationDeployment *, uint64_t, const Vector<const ContainerPlan *>&) { return false; }
  virtual bool initialServingLaunchReady(ApplicationDeployment *, uint64_t, const ContainerPlan&, uint128_t) const { return false; }
  virtual StatefulServingLaunchAdmission prepareStatefulServingLaunch(
      ApplicationDeployment *, ContainerView *, const ContainerPlan&, uint128_t)
  {
    return StatefulServingLaunchAdmission::ready;
  }


  virtual bool restoreStatefulServingDecision(ApplicationDeployment *)
  {
    return false;
  }
  // Concrete runtime owners must prove the commissioned peers can retain the
  // durable journal before starting a topology change.
  virtual bool statefulTopologyRetirementActivationEnabled(void) const
  {
    return false;
  }

  // Names why statefulTopologyRetirementActivationEnabled() is false.
  virtual const char *statefulTopologyRetirementActivationBlocker(void) const
  {
    return "this Brain cannot activate a topology change";
  }

  virtual bool statefulTopologyRetirementSettled(uint64_t deploymentID, uint64_t operationID) const
  {
    (void)deploymentID;
    (void)operationID;
    return false;
  }
  virtual bool statefulTopologyRetirementStarted(uint64_t deploymentID, uint64_t operationID) const
  {
    (void)deploymentID;
    (void)operationID;
    return false;
  }

  virtual bool hasHealthyMachines(void) const
  {
    for (Machine *machine : machines)
    {
      if (machine->state == MachineState::healthy)
      {
        return true;
      }
    }

    return false;
  }

protected:

  static bool installNeuronControlSocket(NeuronView *neuron)
  {
    if (neuron == nullptr || neuron->fd < 0)
    {
      PRODIGY_DEBUG_LOG(
          "prodigy debug neuron-control-install-fail reason=missing-process-fd neuron=%p fd=%d\n",
          static_cast<void *>(neuron), neuron ? neuron->fd : -1);
      PRODIGY_DEBUG_FLUSH();
      return false;
    }

    if (neuron->machine != nullptr)
    {
      prodigyConfigureMachineNeuronEndpoint(*neuron->machine, thisNeuron);
    }

    if (neuron->daddrLen == 0)
    {
      PRODIGY_DEBUG_LOG(
          "prodigy debug neuron-control-install-fail reason=missing-destination uuid=%llu fd=%d saddrLen=%u daddrLen=%u\n",
          (unsigned long long)(neuron->machine ? neuron->machine->uuid : 0),
          neuron->fd, unsigned(neuron->saddrLen), unsigned(neuron->daddrLen));
      PRODIGY_DEBUG_FLUSH();
      return false;
    }

    if (Ring::bindSourceAddressBeforeFixedFileInstall(neuron) == false)
    {
      const int bindErrno = errno;
      PRODIGY_DEBUG_LOG(
          "prodigy debug neuron-control-install-fail reason=bind-source uuid=%llu fd=%d saddrLen=%u daddrLen=%u errno=%d\n",
          (unsigned long long)(neuron->machine ? neuron->machine->uuid : 0),
          neuron->fd, unsigned(neuron->saddrLen), unsigned(neuron->daddrLen), bindErrno);
      PRODIGY_DEBUG_FLUSH();
      return false;
    }

    if (neuron->isNonBlocking == false)
    {
      neuron->setNonBlocking();
    }

    int processFD = neuron->fd;
    int slot = Ring::adoptProcessFDIntoFixedFileSlot(processFD);
    if (slot < 0)
    {
      const int adoptErrno = errno;
      PRODIGY_DEBUG_LOG(
          "prodigy debug neuron-control-install-fail reason=adopt-fixed-file uuid=%llu fd=%d saddrLen=%u daddrLen=%u errno=%d\n",
          (unsigned long long)(neuron->machine ? neuron->machine->uuid : 0),
          processFD, unsigned(neuron->saddrLen), unsigned(neuron->daddrLen), adoptErrno);
      PRODIGY_DEBUG_FLUSH();
      ::close(processFD);
      return false;
    }

    neuron->fslot = slot;
    neuron->isFixedFile = true;
    return true;
  }

  static void disarmNeuronControlReconnect(NeuronView *neuron)
  {
    if (neuron == nullptr)
    {
      return;
    }

    neuron->reconnectAfterClose = false;
    neuron->cancelPendingConnect();
    neuron->nConnectionAttempts = 0;
    neuron->nAttemptsBudget = 0;
    neuron->attemptDeadlineMs = 0;
  }

  virtual void armMachineNeuronControl(Machine *machine)
  {
    if (machine == nullptr)
    {
      return;
    }

    RingDispatcher::installMultiplexee(&machine->neuron, this);
    if (installNeuronControlSocket(&machine->neuron))
    {
      // Freshly provisioned cloud machines can take minutes before the
      // control socket is accepting. Give neuron-control reconnect the
      // same creation-aware grace window as brain-peer bootstrap so the
      // master does not reset/delete brand-new machines immediately.
      machine->neuron.attemptForMs(machineInitialConnectAttemptTimeMs(
          machine->creationTimeMs,
          machine->neuron.connectTimeoutMs,
          machine->neuron.nDefaultAttemptsBudget));
      machine->neuron.attemptConnect();
      PRODIGY_DEBUG_LOG(
                   "prodigy debug neuron-control-connect-submit source=base-arm uuid=%llu private4=%u fd=%d fslot=%d pendingConnect=%d pendingSend=%d pendingRecv=%d daddrLen=%u\n",
                   (unsigned long long)machine->uuid,
                   unsigned(machine->private4),
                   machine->neuron.fd,
                   machine->neuron.fslot,
                   int(machine->neuron.connectAttemptPending()),
                   int(machine->neuron.pendingSend),
                   int(machine->neuron.pendingRecv),
                   unsigned(machine->neuron.daddrLen));
      PRODIGY_DEBUG_FLUSH();
    }
  }

public:

  uint32_t expireFailedDeployments(int64_t nowMs);

  void armFailedDeploymentCleaner(int64_t nowMs = Time::now<TimeResolution::ms>())
  {
    if (failedDeployments.empty())
    {
      return;
    }

    int64_t nextDelayMs = prodigyBrainFailedDeploymentCleanerIntervalMs;
    for (const auto& [deploymentID, failed] : failedDeployments)
    {
      (void)deploymentID;
      if (failed.hasOperatorCancellation && failed.cancellationPhase != CancelDeploymentPhase::completed)
      {
        continue;
      }
      const int64_t retentionMs = failed.hasOperatorCancellation
                                      ? prodigyOperatorCancellationTombstoneRetentionMs
                                      : int64_t(prodigyBrainFailedDeploymentCleanerIntervalMs);
      const int64_t retainedAtMs = failed.hasOperatorCancellation
                                       ? failed.cancellationCompletedAtMs
                                       : failed.failedAtMs;
      if (retainedAtMs <= 0)
      {
        nextDelayMs = 1;
        break;
      }

      int64_t elapsedMs = nowMs - retainedAtMs;
      int64_t remainingMs = retentionMs - elapsedMs;
      if (remainingMs <= 0)
      {
        nextDelayMs = 1;
        break;
      }
      nextDelayMs = std::min(nextDelayMs, remainingMs);
    }

    failedDeploymentCleanerDispatcher.context = this;
    failedDeploymentCleanerDispatcher.callback = [](void *context, TimeoutPacket *packet) {
      BrainBase *brain = static_cast<BrainBase *>(context);
      brain->failedDeploymentCleanerArmed = false;
      brain->expireFailedDeployments(Time::now<TimeResolution::ms>());
      brain->armFailedDeploymentCleaner();
      (void)packet;
    };
    failedDeploymentCleaner.dispatcher = &failedDeploymentCleanerDispatcher;
    failedDeploymentCleaner.setTimeoutMs(uint64_t(nextDelayMs));

    if (failedDeploymentCleanerArmed)
    {
      Ring::queueUpdateTimeout(&failedDeploymentCleaner);
    }
    else
    {
      failedDeploymentCleanerArmed = true;
      Ring::queueTimeout(&failedDeploymentCleaner);
    }
  }

  void restoreFailedDeploymentCleaner(void)
  {
    armFailedDeploymentCleaner();
  }

  void deploymentFailed(
      ApplicationDeployment *deployment,
      uint16_t applicationID,
      uint64_t deploymentID,
      StringType auto&& reason,
      DeploymentStatusReport terminalReport,
      bool preserveRoutableResourceLeases = false)
  {
    spinApplicationFailed(deployment, reason);

    FailedDeploymentRecord failed = {};
    failed.reason.assign(reason);
    failed.applicationID = applicationID;
    failed.deploymentID = deploymentID;
    failed.failedAtMs = Time::now<TimeResolution::ms>();
    failed.hasTerminalReport = true;
    failed.terminalReport = std::move(terminalReport);
    failedDeployments.insert_or_assign(deploymentID, std::move(failed));
    if (preserveRoutableResourceLeases == false)
    {
      releaseRoutableResourceLeasesForDeployment(deploymentID);
    }
    const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
    persistLocalRuntimeStateAsync([this, lifetime](bool durable) {
      if (!lifetime.expired() && durable) armFailedDeploymentCleaner();
    });

    // The deployment plan and terminal failure are both persisted above so a
    // restarted brain can reconcile the deployment. Keep the matching image
    // on every brain as well; culling it here leaves the persisted plan unable
    // to recover after a brain restart.
  }

  static bool brainViewMatchesMachineIdentity(const BrainView& brain, const Machine& machine)
  {
    if (brain.uuid != 0 && machine.uuid != 0)
    {
      return brain.uuid == machine.uuid;
    }

    const bool brainHasPeerIdentity = brain.peerAddress.isNull() == false ||
                                      brain.peerAddressText.size() > 0 ||
                                      brain.peerAddresses.empty() == false;
    const bool machineHasPeerIdentity = machine.peerAddresses.empty() == false ||
                                        machine.privateAddress.size() > 0 ||
                                        machine.publicAddress.size() > 0 ||
                                        machine.sshAddress.size() > 0;
    if (brainHasPeerIdentity || machineHasPeerIdentity)
    {
      if (brain.peerAddress.isNull() == false &&
          prodigyMachinePeerAddressMatches(machine, brain.peerAddress, &brain.peerAddressText))
      {
        return true;
      }

      if (brain.peerAddressText.size() > 0)
      {
        IPAddress address = {};
        if (ClusterMachine::parseIPAddressLiteral(brain.peerAddressText, address) &&
            prodigyMachinePeerAddressMatches(machine, address, &brain.peerAddressText))
        {
          return true;
        }
      }

      for (const ClusterMachinePeerAddress& candidate : brain.peerAddresses)
      {
        IPAddress address = {};
        if (ClusterMachine::parseIPAddressLiteral(candidate.address, address) &&
            prodigyMachinePeerAddressMatches(machine, address, &candidate.address))
        {
          return true;
        }
      }

      return false;
    }

    return brain.private4 != 0 && machine.private4 != 0 && brain.private4 == machine.private4;
  }

  void finishMachineConfig(Machine *machine)
  {
    PRODIGY_DEBUG_LOG( "prodigy machine finish-config begin machine=%p uuid=%llu private4=%u isBrain=%d isThisMachine=%d slug=%s fd=%d isFixed=%d fslot=%d\n",
                 machine,
                 (unsigned long long)(machine ? machine->uuid : 0),
                 unsigned(machine ? machine->private4 : 0),
                 int(machine ? machine->isBrain : 0),
                 int(machine ? machine->isThisMachine : 0),
                 machine ? machine->slug.c_str() : "",
                 machine ? machine->neuron.fd : -1,
                 machine ? int(machine->neuron.isFixedFile) : 0,
                 machine ? machine->neuron.fslot : -1);
    PRODIGY_DEBUG_FLUSH();

    if (auto rackIt = racks.find(machine->rackUUID); rackIt != racks.end())
    {
      machine->rack = rackIt->second;
    }
    else
    {
      Rack *rack = new Rack();
      rack->uuid = machine->rackUUID;
      machine->rack = rack;

      racks[machine->rackUUID] = rack;
    }

    // Inventory can fill bootstrap hints, but must not rewrite a configuration
    // already covered by a master-authority generation.
    if (auto configIt = brainConfig.configBySlug.find(machine->slug);
        canInitializeMachineConfigCapacity() && configIt != brainConfig.configBySlug.end())
    {
      MachineConfig& config = configIt->second;
      if (config.nLogicalCores == 0)
      {
        config.nLogicalCores = machine->totalLogicalCores > 0 ? machine->totalLogicalCores : machine->ownedLogicalCores;
      }
      if (config.nMemoryMB == 0)
      {
        config.nMemoryMB = machine->totalMemoryMB > 0 ? machine->totalMemoryMB : machine->ownedMemoryMB;
      }
      if (config.nStorageMB == 0)
      {
        config.nStorageMB = machine->totalStorageMB > 0 ? machine->totalStorageMB : machine->ownedStorageMB;
      }
    }

    if (machine->isBrain)
    {
      for (BrainView *brain : brains)
      {
        if (brain != nullptr && brainViewMatchesMachineIdentity(*brain, *machine))
        {
          machine->brain = brain;
          brain->machine = machine;
          if (brain->kernel.size() > 0)
          {
            machine->kernel = brain->kernel;
          }
          if (brain->osID.size() > 0)
          {
            machine->osID = brain->osID;
          }
          if (brain->osVersionID.size() > 0)
          {
            machine->osVersionID = brain->osVersionID;
          }
          if (brain->boottimens > 0)
          {
            machine->lastUpdatedOSMs = brain->boottimens / 1'000'000;
          }

          break;
        }
      }
    }

    machine->rack->machines.insert(machine);
    machines.insert(machine); // the initial getMachines has already inserted them into here, but whatever

    bool isDevMode = controlPlaneDevModeEnabled();
    machine->neuron.connectTimeoutMs = controlPlaneConnectTimeoutMs(isDevMode);
    machine->neuron.nDefaultAttemptsBudget = controlPlaneConnectAttemptsBudget(isDevMode);

    // Register the Machine* as a multiplexee so timeouts that use
    // packet->originator = machine route back to this Brain
    PRODIGY_DEBUG_LOG( "prodigy machine finish-config install-multiplexee machine=%p uuid=%llu private4=%u\n",
                 machine,
                 (unsigned long long)machine->uuid,
                 unsigned(machine->private4));
    PRODIGY_DEBUG_FLUSH();
    RingDispatcher::installMultiplexee(machine, this);

    if (canControlNeurons() == false)
    {
      // Architecture rule: only the active master owns neuron control sockets.
      PRODIGY_DEBUG_LOG( "prodigy machine finish-config skip-control machine=%p uuid=%llu private4=%u\n",
                   machine,
                   (unsigned long long)machine->uuid,
                   unsigned(machine->private4));
      PRODIGY_DEBUG_FLUSH();
      return;
    }

    PRODIGY_DEBUG_LOG( "prodigy machine finish-config arm-control machine=%p uuid=%llu private4=%u\n",
                 machine,
                 (unsigned long long)machine->uuid,
                 unsigned(machine->private4));
    PRODIGY_DEBUG_FLUSH();
    armMachineNeuronControl(machine);
    PRODIGY_DEBUG_LOG( "prodigy machine finish-config done machine=%p uuid=%llu private4=%u fd=%d isFixed=%d fslot=%d\n",
                 machine,
                 (unsigned long long)machine->uuid,
                 unsigned(machine->private4),
                 machine->neuron.fd,
                 int(machine->neuron.isFixedFile),
                 machine->neuron.fslot);
    PRODIGY_DEBUG_FLUSH();
  }

  void spinMachines(CoroutineStack *coro, MachineLifetime lifetime, const MachineConfig& config, uint32_t count)
  {
    BrainProviderCoroutineStack *ownedCoro = nullptr;

    if (coro == nullptr)
    {
      ownedCoro = new BrainProviderCoroutineStack();
      coro = ownedCoro;
    }

    bytell_hash_set<Machine *> newMachines;
    String error;

    uint32_t suspendIndex = coro->nextSuspendIndex();

    iaas->spinMachines(coro, lifetime, config, count, newMachines, error);

    if (suspendIndex < coro->nextSuspendIndex())
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }

    if (newMachines.size() > 0)
    {
      for (Machine *machine : newMachines)
      {
        finishMachineConfig(machine);
        machine->state = MachineState::deploying; // once the machine becomes healthy, we will feed it to deployments looking to schedule load
      }
    }
    else // error
    {
      basics_log("spinMachines failure lifetime=%u count=%u slug=%.*s error=%s\n",
                 unsigned(lifetime), unsigned(count), int(config.slug.size()),
                 reinterpret_cast<const char *>(config.slug.data()), error.c_str());
    }

    if (ownedCoro != nullptr)
    {
      ownedCoro->retire();
    }
  }

  virtual void requestStatefulScaleCapacity(ApplicationDeployment *, const ApplicationConfig&, uint32_t) {}
  virtual void requestMachines(MachineTicket *ticket, ApplicationDeployment *deployment, ApplicationLifetime lifetime, uint32_t nMore) = 0;

  constexpr static uint64_t brainPeerReplicationBufferedBytesLimit = 512_MB;
  constexpr static uint32_t brainPeerLargePayloadKeepaliveSeconds = 120u;
  constexpr static uint64_t brainPeerReplicationFrameHeadroomBytes = 256_KB;

  static int brainPeerLargePayloadKeepaliveIdleSeconds(void)
  {
    constexpr int keepaliveProbeCount = 2;
    constexpr int keepaliveProbeIntervalSeconds = 1;
    int tcpKeepIdleVal = int(brainPeerLargePayloadKeepaliveSeconds) - (keepaliveProbeCount + 1) * keepaliveProbeIntervalSeconds;
    if (tcpKeepIdleVal < 1)
    {
      tcpKeepIdleVal = 1;
    }

    return tcpKeepIdleVal;
  }

  void queueBrainPeerLargePayloadKeepalive(BrainView *brain)
  {
    if (brain == nullptr)
    {
      return;
    }

    // Active brain peers are fixed-file sockets, so live keepalive retuning
    // must go through queued socket commands rather than direct setsockopt.
    Ring::queueSetSockOptInt(brain, SOL_SOCKET, SO_KEEPALIVE, 1, "brain peer large-payload keepalive");
    Ring::queueSetSockOptInt(brain, SOL_TCP, TCP_KEEPIDLE, brainPeerLargePayloadKeepaliveIdleSeconds(), "brain peer large-payload keepidle");
    Ring::queueSetSockOptInt(brain, SOL_TCP, TCP_KEEPCNT, 2, "brain peer large-payload keepcnt");
    Ring::queueSetSockOptInt(brain, SOL_TCP, TCP_KEEPINTVL, 1, "brain peer large-payload keepintvl");
    Ring::queueSetSockOptInt(
        brain,
        SOL_TCP,
        TCP_USER_TIMEOUT,
        int(brainPeerLargePayloadKeepaliveSeconds * 1000u),
        "brain peer large-payload user-timeout");
  }

  uint64_t brainPeerBufferedBytes(const BrainView *brain) const
  {
    if (brain == nullptr)
    {
      return 0;
    }

    const uint64_t plaintextBytes = brain->wBuffer.outstandingBytes() + brain->artifacts.pendingOutboundBytes();
    if (brain->transportEncryptionEnabled())
    {
      return (plaintextBytes + brain->queuedSendOutstandingBytes());
    }

    return plaintextBytes;
  }

  bool allowBrainPeerReplicationAppend(BrainView *brain, uint64_t appendBytes, StringType auto&& reason)
  {
    if (brain == nullptr)
    {
      return false;
    }

    if (brain->connected == false || Ring::socketIsClosing(brain))
    {
      return false;
    }

    if (brain->isFixedFile)
    {
      if (brain->fslot < 0)
      {
        return false;
      }
    }
    else if (brain->fd < 0)
    {
      return false;
    }

    const uint64_t bufferedBytes = brainPeerBufferedBytes(brain);
    if (appendBytes > brainPeerReplicationBufferedBytesLimit)
    {
      std::fprintf(stderr, "brain replication request exceeds buffered limit private4=%u append=%llu limit=%llu\n",
                   brain->private4, (unsigned long long)appendBytes,
                   (unsigned long long)brainPeerReplicationBufferedBytesLimit);
      return false;
    }
    const bool overLimit = (bufferedBytes > brainPeerReplicationBufferedBytesLimit ||
                            bufferedBytes + appendBytes > brainPeerReplicationBufferedBytesLimit);
    if (overLimit == false) return true;

    String reasonText = {};
    reasonText.append(reason);
    basics_log(
        "brain replication backpressure private4=%u buffered=%llu append=%llu limit=%llu pendingSend=%d tls=%d reason=%s\n",
        brain->private4,
        (unsigned long long)bufferedBytes,
        (unsigned long long)appendBytes,
        (unsigned long long)brainPeerReplicationBufferedBytesLimit,
        int(brain->pendingSend),
        int(brain->transportEncryptionEnabled()),
        reasonText.c_str());

    // This is normal bounded backpressure.  The heartbeat/reconciliation
    // owner retries the unqueued suffix after the transport drains.
    return false;
  }

  bool queueBrainDeploymentReplicationToPeer(
      BrainView *brain,
      StringType auto&& serializedPlan,
      StringType auto&& containerBlob)
  {
    DeploymentPlan deploymentPlan = {};
    if (brain == nullptr || BitseryEngine::deserializeSafe(serializedPlan, deploymentPlan) == false) return false;
    const uint64_t appendBytes = (uint64_t(serializedPlan.size()) + uint64_t(containerBlob.size()) + brainPeerReplicationFrameHeadroomBytes);
    if (allowBrainPeerReplicationAppend(brain, appendBytes, "replicateDeployment-live"_ctv) == false)
    {
      return false;
    }

    if (containerBlob.size() > 0)
    {
      // Large replicated deployment blobs can exceed the normal peer
      // keepalive/user-timeout window while a follower persists the image.
      queueBrainPeerLargePayloadKeepalive(brain);
    }

    String frame;
    Message::construct(frame, BrainTopic::replicateDeployment,
                       std::forward<decltype(serializedPlan)>(serializedPlan),
                       std::forward<decltype(containerBlob)>(containerBlob));
    String failure;
    if (brain->queueArtifactMessage(std::move(frame), &failure) == false)
    {
      std::fprintf(stderr, "brain artifact queue rejected: %s\n", failure.c_str());
      return false;
    }
    Ring::queueSend(brain);
    return true;
  }

  bool queueBrainDeploymentReplicationFromStoreToPeer(BrainView *brain, const String& serializedPlan, uint64_t deploymentID, uint64_t containerBlobBytes)
  {
    DeploymentPlan deploymentPlan = {};
    if (brain == nullptr || brain->canQueueSend() == false ||
        !BitseryEngine::deserializeSafe(serializedPlan, deploymentPlan) ||
        deploymentPlan.config.deploymentID() != deploymentID) return false;
    const uint32_t transportEpoch = brain->transportEpoch;
    auto queued = brain->queuedStoreArtifactTransportEpochs.find(deploymentID);
    if (queued != brain->queuedStoreArtifactTransportEpochs.end())
    {
      if (queued->second == transportEpoch) return true;
      brain->queuedStoreArtifactTransportEpochs.erase(queued);
    }
    const uint64_t appendBytes = (uint64_t(serializedPlan.size()) + containerBlobBytes + brainPeerReplicationFrameHeadroomBytes);
    if (allowBrainPeerReplicationAppend(brain, appendBytes, "replicateDeployment-store"_ctv) == false)
    {
      return false;
    }

    if (containerBlobBytes > 0)
    {
      // Store-backed replication can stream multi-megabyte blobs after a
      // master change; keep the peer socket alive across that transfer.
      queueBrainPeerLargePayloadKeepalive(brain);
    }

    String reservationFailure;
    if (brain->reserveArtifactMessage(appendBytes, &reservationFailure) == false)
    {
      PRODIGY_DEBUG_LOG("brain stored artifact deferred: %s\n", reservationFailure.c_str());
      return false;
    }
    if (ensureArtifactIO() == false)
    {
      brain->discardArtifactMessageReservation(appendBytes);
      return false;
    }
    struct ReadResult { String frame; bool success = false; };
    auto result = std::make_shared<ReadResult>();
    const uint64_t generation = brain->ioGeneration;
    const uint128_t peerUUID = brain->uuid;
    const String path = ContainerStore::pathForContainerImage(deploymentID);
    const String plan = serializedPlan.substr(0, serializedPlan.size(), Copy::yes);
    const bool submitted = artifactIO->submit(appendBytes + containerBlobBytes,
        [result, path, plan, containerBlobBytes] {
          String blob;
          Filesystem::openReadAtClose(-1, path, blob);
          if (blob.size() != containerBlobBytes) return;
          Message::construct(result->frame, BrainTopic::replicateDeployment, plan, blob);
          result->success = true;
        },
        [this, brain, generation, peerUUID, deploymentID, transportEpoch, appendBytes, result] {
          if (brains.contains(brain) == false || brain->ioGeneration != generation ||
              brain->uuid != peerUUID || brain->canQueueSend() == false) return;
          String failure;
          if (result->success == false)
          {
            std::fprintf(stderr, "brain stored artifact read/queue failed: %s\n", failure.c_str());
            brain->discardArtifactMessageReservation(appendBytes);
            brain->noteCloseQueuedForCurrentTransport();
            Ring::queueClose(brain);
            return;
          }
          if (brain->queueReservedArtifactMessage(std::move(result->frame), appendBytes, &failure) == false)
          {
            brain->discardArtifactMessageReservation(appendBytes);
            if (brain->transportEpoch == transportEpoch) brain->queuedStoreArtifactTransportEpochs.erase(deploymentID);
            PRODIGY_DEBUG_LOG("brain stored artifact deferred: %s\n", failure.c_str());
            return;
          }
          Ring::queueSend(brain);
        },
        [this, brain, generation, deploymentID, transportEpoch, appendBytes](std::exception_ptr) {
          std::fprintf(stderr, "brain stored artifact worker failed\n");
          if (brains.contains(brain) && brain->ioGeneration == generation && brain->canQueueSend())
          {
            if (brain->transportEpoch == transportEpoch) brain->queuedStoreArtifactTransportEpochs.erase(deploymentID);
            brain->discardArtifactMessageReservation(appendBytes);
            brain->noteCloseQueuedForCurrentTransport();
            Ring::queueClose(brain);
          }
        });
    if (submitted == false)
    {
      brain->discardArtifactMessageReservation(appendBytes);
      return false;
    }
    brain->queuedStoreArtifactTransportEpochs.insert_or_assign(deploymentID, transportEpoch);
    return true;
  }

  void queueBrainDeploymentReplication(StringType auto&& serializedPlan, StringType auto&& containerBlob)
  {
    for (BrainView *brain : brains)
    {
      if (brain == nullptr)
      {
        continue;
      }
      (void)queueBrainDeploymentReplicationToPeer(brain, serializedPlan, containerBlob);
    }
  }

  template <typename... Args>
  void queueBrainReplication(BrainTopic topic, Args&&...args)
  {
    for (BrainView *brain : brains)
    {
      if (brain == nullptr)
      {
        continue;
      }
      if (brain->connected == false)
      {
        continue;
      }
      if (Ring::socketIsClosing(brain))
      {
        continue;
      }
      if (brain->isFixedFile)
      {
        if (brain->fslot < 0)
        {
          continue;
        }
      }
      else if (brain->fd < 0)
      {
        continue;
      }

      Message::construct(brain->wBuffer, topic, std::forward<Args>(args)...);
      Ring::queueSend(brain);
    }
  }

  // neuron-owned switchboard activity
  static bool neuronControlSocketArmed(const Machine *machine);
  static bool neuronControlStreamActive(const Machine *machine);
  void rebindMissingScheduledContainerMeshIdentitiesForReplay(
      Machine *machine,
      const bytell_hash_set<uint128_t>& reportedMachineContainerUUIDs);
  void sendNeuronRuntimeEnvironmentConfig(void);
  void sendNeuronSwitchboardRoutableSubnets(void);
  void sendNeuronSwitchboardHostedIngressPrefixes(void);
  void sendNeuronSwitchboardHostedIngressPrefixes(Machine *machine);
  void sendNeuronSwitchboardOverlayRoutes(void);
  void sendNeuronSwitchboardOverlayRoutes(Machine *machine);
  void appendNeuronManagementEndpointDelivery(Machine *machine);
  // An overlay config replaces the Neuron's whole route and peer set. Publish
  // one only from an authoritative view of every machine identity.
  virtual bool switchboardOverlayIdentitiesAuthoritative(void) const { return true; }
  bool switchboardOverlayPublicationReady(const Machine *machine) const;
  bool prepareNeuronPairingOverlay(Machine *machine, const uint8_t *peer);
  // An empty proof permits ordinary local/legacy reset semantics. Returning
  // false holds a protected reset without allowing the ordinary fallback.
  // `applied` omits the legacy reset; `suppressed` says it was omitted without
  // any reset reconciling the Neuron to this master's authority.
  virtual bool prepareWorkerBundleSwitchboardReset(Machine *, String&, bool& applied, bool& suppressed)
  {
    (void)applied;
    (void)suppressed;
    return true;
  }
  void sendNeuronSwitchboardStateSync(Machine *machine, bool replayContainerRoutes = true,
      const bytell_hash_set<uint128_t> *checkpointLocalOwners = nullptr);
  void buildSwitchboardFleetRoutableSubnets(Vector<DistributableExternalSubnet>& subnets) const;
  void buildHostedSwitchboardIngressPrefixes(Machine *machine, Vector<IPPrefix>& prefixes) const;
  void appendHostedSwitchboardIngressPrefixes(Machine *machine);
  bool whiteholeTargetsNeuronMachine(ContainerView *container, Machine *targetMachine, const Whitehole& whitehole) const;
  void collectWhiteholesForNeuronMachine(ContainerView *container, Machine *targetMachine, const Vector<Whitehole>& sourceWhiteholes, Vector<Whitehole>& whiteholes) const;
  // The Mothership management endpoint the master steers to itself: the
  // endpoint /128 and the master's machine. False when none is configured or
  // this Brain is not the master (only the master programs Switchboard).
  // What the master tells one machine's Neuron about local endpoint delivery
  // (the endpoint for its own machine, empty for every other). False when
  // there is nothing to send, so clusters without an endpoint never see the
  // topic.
  virtual bool managementEndpointDeliveryFor(Machine *machine, SwitchboardManagementEndpointDelivery& delivery) const
  {
    (void)machine;
    delivery = {};
    return false;
  }

  virtual bool managementEndpointHostedIngress(IPPrefix& prefix, Machine *&owner) const
  {
    (void)prefix;
    owner = nullptr;
    return false;
  }

  bool buildSwitchboardOverlayRoutingConfig(Machine *machine, SwitchboardOverlayRoutingConfig& config,
                                            Machine *onlyPeer = nullptr) const;
  bool hasSwitchboardWormholeForwardingPath(Machine *owner, Machine *backend) const;
  bool environmentBGPEnabled(void) const;
  bool neuronSwitchboardStateSyncBlocked(const Machine *machine) const;
  void driveDeferredNeuronSwitchboardStateSync(Machine *machine);
  void sendNeuronOpenSwitchboardWormholes(ContainerView *container, const Vector<Wormhole>& wormholes);
  // Whether a healthy successor already serves every TCP endpoint of a
  // retiring stateless source with applied routing, so its flows can drain.
  virtual bool replacementTCPHasSuccessor(ContainerView *source)
  {
    (void)source;
    return false;
  }
  void sendNeuronRefreshContainerWormholes(ContainerView *container, const Vector<Wormhole>& wormholes);
  void sendNeuronCloseSwitchboardWormholesToContainer(ContainerView *container);
  void appendNeuronOpenSwitchboardWhiteholes(Machine *machine, uint32_t containerID, const Vector<Whitehole>& whiteholes);
  void sendNeuronOpenSwitchboardWhiteholes(ContainerView *container, const Vector<Whitehole>& whiteholes);
  void sendNeuronCloseSwitchboardWhiteholesToContainer(ContainerView *container);
};

inline bool BrainBase::neuronControlSocketArmed(const Machine *machine)
{
  if (machine == nullptr)
  {
    return false;
  }

  const NeuronView *neuron = &machine->neuron;
  if (Ring::socketIsClosing(const_cast<NeuronView *>(neuron)))
  {
    return false;
  }

  if (Ring::getRingFD() <= 0)
  {
    return false;
  }

  return neuron->isFixedFile && neuron->fslot >= 0;
}

inline bool BrainBase::neuronControlStreamActive(const Machine *machine)
{
  if (neuronControlSocketArmed(machine) == false)
  {
    return false;
  }

  if (machine->neuron.connected == false)
  {
    return false;
  }

  if (machine->neuron.transportEncryptionEnabled())
  {
    return machine->neuron.isTransportNegotiated() && machine->neuron.tlsPeerVerified;
  }

  return true;
}

inline BrainBase *thisBrain = nullptr;
