#define PRODIGY_RUNTIME_PERSISTENCE_UNIT
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>
#include <prodigy/dev/tests/test_selector.h>

// prodigy.cpp's global state store resolves PRODIGY_STATE_DB during static
// initialization, and a production ProdigyBrain persists through it.  Point it
// at a private root first so this unit never opens host /var/lib/prodigy/state.
namespace {
struct RuntimePersistenceUnitGlobalStateRoot {
  std::string root = {};
  std::string state = {};

  RuntimePersistenceUnitGlobalStateRoot()
  {
    std::error_code error;
    std::filesystem::create_directories(".run", error);
    char pattern[] = ".run/prodigy-global-state-XXXXXX";
    if (::mkdtemp(pattern) == nullptr)
    {
      std::perror("runtime persistence unit global state root");
      std::_Exit(EXIT_FAILURE);
    }
    root = std::filesystem::absolute(pattern).string();
    state = root + "/state";
    ::setenv("PRODIGY_STATE_DB", state.c_str(), 1);
    ::unsetenv("PRODIGY_STATE_SECRETS_DB");
  }

  ~RuntimePersistenceUnitGlobalStateRoot()
  {
    std::error_code error;
    std::filesystem::remove_all(root, error);
  }
};
RuntimePersistenceUnitGlobalStateRoot runtimePersistenceUnitGlobalStateRoot;
} // namespace

#include "../../prodigy.cpp"

#include <array>
#include <cstdio>

#include <prodigy/dev/tests/persistence_fixture.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/acme_lineage_fixture.h>

class RuntimeTestNeuronIaaS final : public NeuronIaaS {
public:
  void gatherSelfData(CoroutineStack *, uint128_t& uuid, String& metro, bool& isBrain,
                      EthDevice& eth, IPAddress& private4) override
  {
    uuid = 0;
    metro.clear();
    isBrain = false;
    (void)eth;
    private4 = {};
  }
};

class SuspendedRuntimeBrainIaaS final : public DevBrainIaaS {
private:

  bool *destroyed;
  bool *entered;
  bool *resumed;

public:

  SuspendedRuntimeBrainIaaS(bool& requestedDestroyed,
                            bool& requestedEntered,
                            bool& requestedResumed)
      : destroyed(&requestedDestroyed),
        entered(&requestedEntered),
        resumed(&requestedResumed)
  {}

  ~SuspendedRuntimeBrainIaaS() override
  {
    *destroyed = true;
  }

  void spinMachines(CoroutineStack *coro,
                    MachineLifetime,
                    const MachineConfig&,
                    uint32_t,
                    bytell_hash_set<Machine *>&,
                    String&) override
  {
    *entered = true;
    co_await coro->suspend();
    *resumed = true;
  }
};

class ReceiptTestNeuron final : public Neuron {
public:
  RuntimeTestNeuronIaaS testIaaS;
  uint32_t submissions = 0;
  String targetOSID, targetOSVersionID, command;
  std::function<void(bool, String)> receipt;

  ReceiptTestNeuron() { iaas = &testIaaS; }
  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String *failure = nullptr) override
  {
    if (failure) failure->clear();
    return true;
  }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
  void startOperatingSystemUpdateAsync(String osID, String version, String update,
                                       std::function<void(bool, String)> completion) override
  {
    ++submissions;
    targetOSID = std::move(osID);
    targetOSVersionID = std::move(version);
    command = std::move(update);
    receipt = std::move(completion);
  }
};

class ProjectionReceiptTestNeuron final : public Neuron {
public:
  using Neuron::beginAcceptedBrainTransportTLS;
  uint32_t projectionPersistenceCalls = 0;
  bool admitProjectionPersistence = true;
  std::deque<std::function<void(bool)>> projectionReceipts;
  uint32_t lifecycleProjectionPersistenceCalls = 0;
  bool admitLifecycleProjectionPersistence = true;
  std::deque<std::function<void(bool)>> lifecycleProjectionReceipts;

  bool persistTransportCredentialPeerProjection(
      const ProdigyTransportCredentialBootstrap&, std::function<void(bool)> completion) override
  {
    ++projectionPersistenceCalls;
    if (!admitProjectionPersistence) return false;
    projectionReceipts.push_back(std::move(completion));
    return true;
  }

  void finishProjectionPersistence(bool durable)
  {
    if (projectionReceipts.empty()) return;
    auto completion = std::move(projectionReceipts.front());
    projectionReceipts.pop_front();
    completion(durable);
  }

  bool persistTransportCredentialLifecycleProjection(
      const ProdigyTransportCredentialLifecycleProjection&, std::function<void(bool)> completion) override
  {
    ++lifecycleProjectionPersistenceCalls;
    if (!admitLifecycleProjectionPersistence) return false;
    lifecycleProjectionReceipts.push_back(std::move(completion));
    return true;
  }

  void finishLifecycleProjectionPersistence(bool durable)
  {
    if (lifecycleProjectionReceipts.empty()) return;
    auto completion = std::move(lifecycleProjectionReceipts.front());
    lifecycleProjectionReceipts.pop_front();
    completion(durable);
  }

  // The exec carrier a post-exec worker inherited from its predecessor
  // process, reduced to the binding that the reset authority checks.
  void inheritWorkerExecCarrierForTest(const ProdigyWorkerBundleTransitionBinding& binding, const String& installed)
  {
    inheritedWorkerExecSnapshot.emplace();
    inheritedWorkerExecSnapshot->binding = binding;
    installedBundleDigest = installed;
    installedBundleDigestReady = true;
  }

  void dropWorkerExecCarrierForTest()
  {
    inheritedWorkerExecSnapshot.reset();
  }

  const ProdigyWorkerBundleTransitionBinding *inheritedWorkerCarrierBindingForTest() const
  {
    return inheritedWorkerBundleResetBinding();
  }

  bool brainCommandsRejectedForTest() const
  {
    return brain && brain->commandsRejected;
  }

  void holdBrainMachineBindingForTest(const ProdigyWorkerBundleTransitionBinding& binding, uint64_t generation)
  {
    brainMachineBundleTransition = binding;
    brainMachineBundleTransitionIOGeneration = generation;
  }

  const ProdigyWorkerBundleTransitionBinding& brainMachineBindingForTest() const
  {
    return brainMachineBundleTransition;
  }

  bool brainMachineBindingCurrentForTest() const
  {
    return brainMachineBundleTransitionBindingCurrent();
  }

  bool workerExecCarrierHeldForTest() const
  {
    return workerExecCarrierFD >= 0 || !workerExecCarrierMemo.empty();
  }
};

// Ring deadlines in this unit are hang guards, not latency budgets: each case
// asserts its property (durable, ordered, released, read back) once the Ring
// exits. On a loaded shared host one synced snapshot can take seconds.
static constexpr uint64_t runtimePersistenceHangGuardMs = 60'000;

static void reserveProjectionTransport(ProdigyTransportTLSStream& stream)
{
  stream.rBuffer.reserve(8192);
  stream.wBuffer.reserve(16384);
}

static bool pumpProjectionTransport(ProdigyTransportTLSStream& from, ProdigyTransportTLSStream& to)
{
  const uint32_t bytes = from.nBytesToSend();
  if (bytes == 0) return false;
  if (to.rBuffer.remainingCapacity() < bytes) to.rBuffer.reserve(to.rBuffer.size() + bytes);
  from.noteSendQueued();
  std::memcpy(to.rBuffer.pTail(), from.pBytesToSend(), bytes);
  const bool accepted = to.decryptTransportTLS(bytes);
  from.consumeSentBytes(bytes, false);
  from.noteSendCompleted();
  return accepted;
}

static bool completeProjectionTransportHandshake(ProdigyTransportTLSStream& client, ProdigyTransportTLSStream& server)
{
  for (uint32_t round = 0; round < 128; ++round)
  {
    const bool progressed = pumpProjectionTransport(client, server) || pumpProjectionTransport(server, client);
    if (client.isTransportNegotiated() && server.isTransportNegotiated()) return true;
    if (!progressed) return false;
  }
  return false;
}

static ProdigyTransportCredentialEnrollment projectionEnrollment(uint128_t operationUUID, uint128_t nodeUUID,
                                                                  uint64_t generation)
{
  ProdigyTransportCredentialEnrollment enrollment = {};
  enrollment.operationUUID = operationUUID;
  enrollment.nodeUUID = nodeUUID;
  enrollment.clusterUUID = uint128_t(0x7101);
  enrollment.authorityEpoch = 7;
  enrollment.keyEpoch = 9;
  enrollment.authorityGeneration = generation;
  enrollment.role = ProdigyTransportCredentialNodeRole::brain;
  enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
  return enrollment;
}

static ProdigyTransportCredentialEnrollment projectionNeuronEnrollment(uint128_t operationUUID, uint128_t nodeUUID,
                                                                        uint64_t generation)
{
  auto enrollment = projectionEnrollment(operationUUID, nodeUUID, generation);
  enrollment.role = ProdigyTransportCredentialNodeRole::neuron;
  return enrollment;
}

static ProdigyTransportCredentialAuthorityRoot projectionCredentialAuthorityRoot()
{
  ProdigyTransportCredentialAuthorityRoot authority = {};
  authority.authorityEpoch = 7;
  authority.keyEpoch = 9;
  authority.authorityGeneration = 10;
  std::memset(authority.root, 0x5a, sizeof(authority.root));
  return authority;
}

static ProdigyTransportCredentialBootstrap projectionCredentialBootstrap(uint128_t neuronUUID, uint128_t brainUUID,
                                                                          uint64_t revision)
{
  const auto authority = projectionCredentialAuthorityRoot();
  const auto neuron = projectionNeuronEnrollment(0x7102, neuronUUID, 10);
  const auto brain = projectionEnrollment(0x7103, brainUUID, 10);
  const Vector<ProdigyTransportCredentialEnrollment> ledger = {brain, neuron};
  ProdigyTransportCredentialBootstrap bootstrap = {};
  (void)prodigyBuildTransportCredentialBootstrap(authority, neuron, ledger, true, bootstrap, revision);
  return bootstrap;
}

static bool beginProjectionBrainControlTransport(ProjectionReceiptTestNeuron& neuron, NeuronBrainControlStream& stream,
                                                 ProdigyTransportTLSStream& remote,
                                                 const ProdigyTransportCredentialBootstrap& bootstrap,
                                                 bool installCredentials = true)
{
  if (!prodigyTransportCredentialBootstrapValid(bootstrap) ||
      bootstrap.self.role != ProdigyTransportCredentialNodeRole::neuron ||
      bootstrap.authorizedPeers.size() != 1) return false;
  const auto authority = projectionCredentialAuthorityRoot();
  const auto brain = bootstrap.authorizedPeers.front();
  ProdigyTransportCredentialEnrollment local = {};
  local.operationUUID = bootstrap.self.operationUUID;
  local.nodeUUID = bootstrap.self.nodeUUID;
  local.clusterUUID = bootstrap.self.clusterUUID;
  local.authorityEpoch = bootstrap.self.authorityEpoch;
  local.keyEpoch = bootstrap.self.keyEpoch;
  local.authorityGeneration = bootstrap.self.authorityGeneration;
  local.role = bootstrap.self.role;
  local.state = ProdigyTransportCredentialEnrollmentState::active;
  if (brain.role != ProdigyTransportCredentialNodeRole::brain ||
      bootstrap.self.rootAuthorityGeneration != authority.authorityGeneration) return false;
  const Vector<ProdigyTransportCredentialEnrollment> ledger = {brain, local};
  ProdigyTransportCredentialPrelude brainPrelude = {};
  brainPrelude.operationUUID = brain.operationUUID;
  brainPrelude.nodeUUID = brain.nodeUUID;
  brainPrelude.authorityEpoch = brain.authorityEpoch;
  brainPrelude.keyEpoch = brain.keyEpoch;
  brainPrelude.authorityGeneration = brain.authorityGeneration;
  brainPrelude.role = brain.role;
  String encodedBrainPrelude = {};
  if (installCredentials) neuron.controlTransportCredentials = bootstrap;
  return prodigyRenderTransportCredentialPrelude(brainPrelude, encodedBrainPrelude) &&
      neuron.beginAcceptedBrainTransportTLS(&stream) &&
      remote.beginTransportAEGISWithPrelude(false, brain.nodeUUID, encodedBrainPrelude,
          [authority, ledger, brain](const String& claimed, std::array<uint8_t, 32>& psk,
                                     String& context, uint128_t& peerUUID) {
            return prodigyResolveBrainTransportCredentialPeer(authority, ledger, brain.nodeUUID, brain.role,
                claimed, "brain-neuron"_ctv, psk.data(), context, peerUUID);
          }) &&
      completeProjectionTransportHandshake(remote, stream);
}

static ProdigyTransportCredentialLifecycleProjection projectionCredentialRotation(
    const ProdigyTransportCredentialBootstrap& source, uint128_t operationUUID)
{
  ProdigyTransportCredentialLifecycleProjection projection = {};
  projection.protocolVersion = 1;
  auto& operation = projection.operation;
  operation.protocolVersion = 2;
  operation.lifecycleOperationUUID = operationUUID;
  operation.predecessor.operationUUID = source.self.operationUUID;
  operation.predecessor.nodeUUID = source.self.nodeUUID;
  operation.predecessor.clusterUUID = source.self.clusterUUID;
  operation.predecessor.authorityEpoch = source.self.authorityEpoch;
  operation.predecessor.keyEpoch = source.self.keyEpoch;
  operation.predecessor.authorityGeneration = source.self.authorityGeneration;
  operation.predecessor.role = source.self.role;
  operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::active;
  operation.successor = operation.predecessor;
  operation.successor.operationUUID = operationUUID + 1;
  operation.successor.authorityGeneration = source.committedAuthorityGeneration + 1;
  operation.successor.state = ProdigyTransportCredentialEnrollmentState::pending;
  for (const auto& peer : source.authorizedPeers) operation.electorate.push_back(peer.nodeUUID);
  operation.frozenAuthorityGeneration = source.committedAuthorityGeneration;
  operation.transitionGeneration = source.committedAuthorityGeneration + 1;
  operation.pinnedMasterAuthorityEpoch = source.self.authorityEpoch;
  projection.committedAuthorityGeneration = operation.transitionGeneration;
  projection.target = source;
  projection.target.committedAuthorityGeneration = projection.committedAuthorityGeneration;
  const auto authority = projectionCredentialAuthorityRoot();
  auto successor = operation.successor;
  successor.state = ProdigyTransportCredentialEnrollmentState::active;
  (void)prodigyDeriveTransportNodeCredential(authority, successor, projection.target.self);
  return projection;
}

static ProdigyTransportCredentialLifecycleProjection projectionCredentialRevocation(
    const ProdigyTransportCredentialBootstrap& source, uint128_t operationUUID)
{
  auto projection = projectionCredentialRotation(source, operationUUID);
  projection.operation.lifecycleKind = ProdigyTransportCredentialLifecycleKind::revoke;
  projection.operation.successor = {};
  projection.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
  projection.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
  projection.operation.activationGeneration = projection.operation.transitionGeneration;
  projection.target = {};
  return projection;
}

static bool projectionLifecycleAck(NeuronBrainControlStream& stream, uint128_t nonce,
                                   uint64_t revision, bool accepted)
{
  if (stream.wBuffer.empty()) return false;
  auto *message = reinterpret_cast<Message *>(stream.wBuffer.data());
  if (message->topic != uint16_t(NeuronTopic::transportCredentialLifecycleAck) ||
      !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal())) return false;
  uint8_t *args = message->args;
  uint128_t actualNonce = 0;
  uint64_t actualRevision = 0;
  uint8_t actualAccepted = 0;
  Message::extractArg<ArgumentNature::fixed>(args, actualNonce);
  Message::extractArg<ArgumentNature::fixed>(args, actualRevision);
  Message::extractArg<ArgumentNature::fixed>(args, actualAccepted);
  return actualNonce == nonce && actualRevision == revision && actualAccepted == uint8_t(accepted);
}

template <typename... Args>
static Message *runtimePersistenceMessage(String& buffer, NeuronTopic topic, Args&&...args)
{
  buffer.clear();
  Message::construct(buffer, topic, std::forward<Args>(args)...);
  return reinterpret_cast<Message *>(buffer.data());
}

static ProdigyPersistentBootState runtimePersistenceBootState(void)
{
  ProdigyPersistentBootState boot = {};
  boot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  boot.bootstrapSshUser.assign("bootstrap-user"_ctv);
  return boot;
}

static void testExplicitBrainSnapshotResetSkipsInvalidSnapshotDecode(TestSuite& suite)
{
  ScopedPersistentRoot root = {};
  ProdigyPersistentStateStore store(root.path);
  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  String failure = {};
  const bool savedBoot = store.saveBootState(boot, &failure);
  store.close();

  TidesDB raw(root.path);
  const bool wroteCorruptSnapshot = raw.write("brain"_ctv, "snapshot"_ctv, "corrupt snapshot"_ctv, &failure);
  raw.close();

  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  effectiveBootstrapConfig = {};
  const bool normalRejected = savedBoot && wroteCorruptSnapshot &&
      !loadProdigyStartupState(""_ctv, false, failure, store) &&
      failure.equals("invalid persistent brain snapshot"_ctv);

  failure.clear();
  const bool resetAccepted = loadProdigyStartupState(""_ctv, true, failure, store) &&
      !havePersistedBrainSnapshot &&
      persistentBootState.bootstrapSshUser.equals("bootstrap-user"_ctv);
  String removeFailure = {};
  const bool resetCleared = resetAccepted && store.removeBrainSnapshot(&removeFailure);
  ProdigyPersistentBrainSnapshot absent = {};
  String absentFailure = {};
  const bool snapshotAbsent = resetCleared && !store.loadBrainSnapshot(absent, &absentFailure) &&
      absentFailure.equals("record not found"_ctv);
  suite.expect(normalRejected && resetAccepted && resetCleared && snapshotAbsent,
               "runtime_explicit_snapshot_reset_skips_corrupt_snapshot_but_normal_startup_rejects");
  store.close();
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  effectiveBootstrapConfig = {};
}

static void testPersistentWriterDetachesViewBackedSchemaFields(TestSuite& suite)
{
  String backing = {};
  backing.assign("original-certificate"_ctv);
  ProdigyPersistentLocalBrainState state = {};
  state.transportTLS.localCertPem = String(const_cast<uint8_t *>(backing.data()), backing.size(), Copy::no, backing.size());

  const bool detached = ProdigyPersistentStateWriter::detach(state);
  backing.assign("mutated-certificate!"_ctv);
  suite.expect(detached && state.transportTLS.localCertPem.equals("original-certificate"_ctv),
               "runtime_persistence_writer_detaches_view_backed_local_state");

  String bootBacking = {};
  bootBacking.assign("bootstrap-user"_ctv);
  ProdigyPersistentBootState boot = {};
  boot.bootstrapSshUser = String(const_cast<uint8_t *>(bootBacking.data()), bootBacking.size(), Copy::no, bootBacking.size());
  const bool detachedBoot = ProdigyPersistentStateWriter::detach(boot);
  bootBacking.assign("changed-bootstrap"_ctv);
  suite.expect(detachedBoot && boot.bootstrapSshUser.equals("bootstrap-user"_ctv),
               "runtime_persistence_writer_detaches_view_backed_boot_state");

  String snapshotBacking = {};
  snapshotBacking.assign("snapshot-user"_ctv);
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.bootstrapSshUser = String(const_cast<uint8_t *>(snapshotBacking.data()), snapshotBacking.size(), Copy::no, snapshotBacking.size());
  const bool detachedSnapshot = ProdigyPersistentStateWriter::detach(snapshot);
  snapshotBacking.assign("changed-snapshot"_ctv);
  suite.expect(detachedSnapshot && snapshot.brainConfig.bootstrapSshUser.equals("snapshot-user"_ctv),
               "runtime_persistence_writer_detaches_view_backed_snapshot");

  String mapKeyBacking = {}, mapValueBacking = {};
  mapKeyBacking.assign("token"_ctv);
  mapValueBacking.assign("nested-secret"_ctv);
  String mapKey(const_cast<uint8_t *>(mapKeyBacking.data()), mapKeyBacking.size(), Copy::no, mapKeyBacking.size());
  String mapValue(const_cast<uint8_t *>(mapValueBacking.data()), mapValueBacking.size(), Copy::no, mapValueBacking.size());
  snapshot.brainConfig.dnsCredential.metadata.insert_or_assign(std::move(mapKey), std::move(mapValue));
  const bool detachedMap = ProdigyPersistentStateWriter::detach(snapshot);
  mapKeyBacking.assign("other"_ctv);
  mapValueBacking.assign("changed-secret"_ctv);
  const auto nested = snapshot.brainConfig.dnsCredential.metadata.find("token"_ctv);
  suite.expect(detachedMap && nested != snapshot.brainConfig.dnsCredential.metadata.end() &&
                   nested->second.equals("nested-secret"_ctv),
               "runtime_persistence_writer_detaches_nested_map_views");
  ProdigyPersistentMasterAuthorityPackage captured;
  String expectedPackage;
  {
    String borrowed;
    borrowed.assign("first-decision"_ctv);
    ProdigyServingRuntimeStates::States states(1);
    states[0].plan.uuid = 17;
    states[0].wormholeRuntimeFailure = String(const_cast<uint8_t *>(borrowed.data()),
        borrowed.size(), Copy::no, borrowed.size());
    ProdigyServingRuntimeStates published;
    published = std::move(states);
    captured.runtimeState.statefulServingAuthorities.emplace_back();
    captured.servingRuntimeStates = published;
    auto deepCopy = captured;
    deepCopy.servingRuntimeStates = published.get();
    BitseryEngine::serialize(expectedPackage, deepCopy);
    suite.expect(ProdigyPersistentStateWriter::detach(captured) &&
                     &published.get() == &captured.servingRuntimeStates.get() &&
                     &published.get() != &deepCopy.servingRuntimeStates.get(),
                 "serving_capture_shares_the_sealed_vector_through_writer_admission");
    borrowed.assign("other-decision"_ctv);
    auto replacement = published.get();
    replacement[0].plan.uuid = 18;
    published = std::move(replacement);
    suite.expect(published[0].plan.uuid == 18 && captured.servingRuntimeStates[0].plan.uuid == 17,
                 "serving_replacement_leaves_the_inflight_snapshot_unchanged");
  }
  String actualPackage;
  BitseryEngine::serialize(actualPackage, captured);
  suite.expect(captured.servingRuntimeStates[0].wormholeRuntimeFailure.ownsMemory() &&
                   captured.servingRuntimeStates[0].wormholeRuntimeFailure.equals("first-decision"_ctv) &&
                   expectedPackage.equals(actualPackage),
               "serving_capture_outlives_borrowed_input_and_matches_the_deep_copy");

}

static void testPersistentWriterPreservesTransportLifecycleSchema(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto original = projectionCredentialBootstrap(0x7171, 0x7172, 11);
  // The delivered cohort was admitted by an already enrolled Brain voter.
  const auto enrolledNeuron = projectionNeuronEnrollment(original.self.operationUUID, original.self.nodeUUID, 11);
  suite.expect(prodigyDeriveTransportNodeCredential(projectionCredentialAuthorityRoot(), enrolledNeuron, original.self),
      "runtime_lifecycle_writer_builds_delivered_cohort_after_its_voter");
  const auto projection = projectionCredentialRotation(original, 0x7173);
  ProdigyPersistentBrainSnapshot snapshot;
  snapshot.brainConfig.clusterUUID = original.self.clusterUUID;
  auto& authority = snapshot.masterAuthority.runtimeState;
  authority.generation = projection.committedAuthorityGeneration;
  authority.transportCredentialAuthorityRoot = projectionCredentialAuthorityRoot();
  authority.transportCredentialEnrollments = {original.authorizedPeers.front(), projection.operation.predecessor};
  ProdigyTransportCredentialEnrollmentOperation legacy;
  legacy.enrollment = projection.operation.predecessor;
  legacy.electorate = projection.operation.electorate;
  legacy.pinnedMasterAuthorityEpoch = projection.operation.pinnedMasterAuthorityEpoch;
  legacy.transitionGeneration = original.committedAuthorityGeneration;
  legacy.phase = ProdigyTransportCredentialEnrollmentOperationPhase::delivered;
  authority.transportCredentialEnrollmentOperations = {legacy, projection.operation};
  ProdigyPersistentLocalBrainState local;
  local.uuid = original.self.nodeUUID;
  local.ownerClusterUUID = original.self.clusterUUID;
  local.transportCredentials = original;
  ProdigyTransportCredentialBootstrap staged;
  bool revoked = false;
  suite.expect(prodigyApplyLocalTransportCredentialLifecycleProjection(local, projection, staged, revoked) && !revoked,
      "runtime_lifecycle_writer_builds_valid_staged_local_record");
  const auto expectedSnapshot = snapshot;
  const auto expectedLocal = local;
  suite.expect(ProdigyPersistentStateWriter::detach(snapshot) && ProdigyPersistentStateWriter::detach(local) &&
      prodigyPersistentSerializedEqual(snapshot, expectedSnapshot) && prodigyPersistentSerializedEqual(local, expectedLocal) &&
      authority.transportCredentialEnrollmentOperations == expectedSnapshot.masterAuthority.runtimeState.transportCredentialEnrollmentOperations,
      "runtime_lifecycle_owning_visitor_preserves_legacy_receipt_lifecycle_operation_and_local_projection");
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_lifecycle_writer_starts");
  if (!io) return;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io);
  uint32_t receipts = 0;
  bool allDurable = true;
  auto completed = [&](auto&& result) {
    ++receipts; allDurable &= result.durable;
    if (receipts == 2) Ring::exit = true;
  };
  const bool snapshotQueued = writer->submitSnapshot(snapshot, runtimePersistenceBootState(),
      ProdigyPersistentStateWriter::retainedBytesFor(snapshot) + 1048576, completed);
  const bool localQueued = writer->submitLocalBrainState(local, ProdigyPersistentStateWriter::retainedBytesFor(local) + 65536, completed);
  suite.expect(snapshotQueued && localQueued, "runtime_lifecycle_writer_admits_snapshot_and_local_projection");
  ring.armDeadline(runtimePersistenceHangGuardMs); Ring::start();
  suite.expect(!ring.timedOut && receipts == 2 && allDurable && writer->drainForExec(),
      "runtime_lifecycle_writer_commits_both_exact_durable_records");
  writer.reset(); io->stop(); ring.drainStoppedIO(); io.reset(); store.close();
  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot loadedSnapshot;
  ProdigyPersistentLocalBrainState loadedLocal;
  String failure;
  suite.expect(reopened.loadBrainSnapshot(loadedSnapshot, &failure) && reopened.loadLocalBrainState(loadedLocal, &failure) &&
      loadedSnapshot.masterAuthority.runtimeState.transportCredentialEnrollmentOperations ==
          expectedSnapshot.masterAuthority.runtimeState.transportCredentialEnrollmentOperations &&
      prodigyPersistentSerializedEqual(loadedLocal, expectedLocal),
      "runtime_lifecycle_writer_reopens_exact_operations_and_staged_secret");
  reopened.close();
}

// The management endpoint survives a store round trip with its secrets
// split into the sidecar. Removing it leaves a held launch intact.
static void testManagementEndpointStoreRoundTrip(TestSuite& suite)
{
  ScopedPersistentRoot root;
  MothershipManagementEndpointConfig endpoint = {};
  endpoint.address[0] = 0x20;
  endpoint.address[15] = 0x09;
  endpoint.port = 8443;
  endpoint.clusterStaticPrivateKey.fill(0xC3);
  endpoint.mothershipStaticPublicKey.fill(0x4D);
  endpoint.psk.fill(0x71);
  const Vector<ProdigyLateLaunchHealthGrace> held = {
      {uint128_t(0x38A1), 0x38A2000000000001, 1'800'000'000'001}};
  {
    ProdigyPersistentStateStore store(root.path);
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID = uint128_t(0x5151);
    snapshot.masterAuthority.runtimeState.generation = 9;
    snapshot.masterAuthority.runtimeState.mothershipManagementEndpoint = endpoint;
    snapshot.masterAuthority.runtimeState.lateLaunchHealthGraces = held;
    String failure = {};
    suite.expect(store.saveBrainSnapshot(snapshot, &failure), "management_endpoint_store_saves_the_snapshot");
    store.close();
  }
  {
    ProdigyPersistentStateStore reopened(root.path);
    ProdigyPersistentBrainSnapshot loaded = {};
    String failure = {};
    suite.expect(reopened.loadBrainSnapshot(loaded, &failure) &&
                     loaded.masterAuthority.runtimeState.mothershipManagementEndpoint == endpoint &&
                     loaded.masterAuthority.runtimeState.lateLaunchHealthGraces == held,
                 "management_endpoint_store_restores_the_endpoint_with_its_secrets_and_held_launch");
    loaded.masterAuthority.runtimeState.mothershipManagementEndpoint = {};
    suite.expect(reopened.saveBrainSnapshot(loaded, &failure), "management_endpoint_store_saves_a_removed_endpoint");
    reopened.close();
  }
  {
    ProdigyPersistentStateStore reopened(root.path);
    ProdigyPersistentBrainSnapshot loaded = {};
    String failure = {};
    suite.expect(reopened.loadBrainSnapshot(loaded, &failure) &&
                     loaded.masterAuthority.runtimeState.mothershipManagementEndpoint.empty() &&
                     loaded.masterAuthority.runtimeState.lateLaunchHealthGraces == held,
                 "management_endpoint_store_preserves_held_launch_after_endpoint_removal");
    reopened.close();
  }
}

static void testTerminalLocalBrainFenceOverridesOlderSnapshot(TestSuite& suite)
{
  PersistenceRing ring;
  const auto root = projectionCredentialAuthorityRoot();
  const auto ownBrain = projectionEnrollment(0x7181, 0x7180, 10);
  const auto peerBrain = projectionEnrollment(0x7183, 0x7182, 10);
  const auto ownNeuron = projectionNeuronEnrollment(0x7184, 0x7180, 10);
  const Vector<ProdigyTransportCredentialEnrollment> ledger = {ownBrain, peerBrain, ownNeuron};
  ProdigyPersistentLocalBrainState local;
  const bool built = prodigyBuildLocalTransportCredentialState(root, ledger, ownBrain.nodeUUID,
      ProdigyTransportCredentialNodeRole::brain, local, 10);
  suite.expect(built, "runtime_terminal_brain_fixture_has_separate_brain_and_neuron_credentials");
  if (!built) return;
  const auto original = local;
  ProdigyTransportCredentialLifecycleProjection prepared;
  prepared.protocolVersion = 1;
  auto& operation = prepared.operation;
  operation.protocolVersion = 2;
  operation.lifecycleOperationUUID = 0x7185;
  operation.lifecycleKind = ProdigyTransportCredentialLifecycleKind::revoke;
  operation.predecessor = ownBrain;
  operation.electorate = {ownBrain.nodeUUID, peerBrain.nodeUUID};
  operation.frozenAuthorityGeneration = 10;
  operation.transitionGeneration = prepared.committedAuthorityGeneration = 11;
  operation.pinnedMasterAuthorityEpoch = 7;
  (void)prodigyBuildLocalNeuronTransportCredentialBootstrap(local, prepared.target);
  prepared.target.authorizedPeers = {peerBrain};
  prepared.target.committedAuthorityGeneration = 11;
  auto active = prepared;
  active.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
  active.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
  active.operation.activationGeneration = active.operation.transitionGeneration = 12;
  active.committedAuthorityGeneration = active.target.committedAuthorityGeneration = 12;
  ProdigyTransportCredentialBootstrap neuronCredential;
  bool revoked = false;
  const bool applied = prodigyApplyLocalTransportCredentialLifecycleProjection(local, prepared, neuronCredential, revoked) &&
      prodigyApplyLocalTransportCredentialLifecycleProjection(local, active, neuronCredential, revoked);
  suite.expect(applied && !revoked && prodigyLocalBrainTransportCredentialRevoked(local),
      "runtime_terminal_brain_fixture_durably_fences_only_the_brain_role");
  if (!applied) return;
  ProdigyMasterAuthorityRuntimeState older;
  older.generation = 11;
  older.transportCredentialAuthorityRoot = root;
  older.transportCredentialEnrollments = ledger;
  older.transportCredentialEnrollmentOperations = {prepared.operation};
  const auto terminal = local;
  suite.expect(prodigyRestoreLocalTransportCredentialsFromAuthority(older, ProdigyTransportCredentialNodeRole::brain, local) &&
      prodigyPersistentSerializedEqual(local, terminal) && local.transportCredentials.self.secretIsZero() &&
      prodigyBuildLocalNeuronTransportCredentialBootstrap(local, neuronCredential) &&
      neuronCredential.self.nodeUUID == ownNeuron.nodeUUID && !neuronCredential.self.secretIsZero() &&
      neuronCredential.authorizedPeers == Vector<ProdigyTransportCredentialEnrollment>{peerBrain},
      "runtime_terminal_brain_restore_preserves_local_fence_and_healthy_neuron");

  const auto savedLocal = persistentLocalBrainState;
  auto *savedNeuron = thisNeuron;
  ProjectionReceiptTestNeuron neuron;
  neuron.uuid = ownNeuron.nodeUUID;
  thisNeuron = &neuron;
  ProdigyHostControlNetwork network;
  persistentLocalBrainState = original;
  {
    ProdigyBrain brain(network, {});
    brain.brainConfig.clusterUUID = ownBrain.clusterUUID;
    brain.masterAuthorityRuntimeState = older;
    brain.weAreMaster = true;
    suite.expect(brain.localInternalTransportCredentialCurrent() && brain.isActiveMaster(),
        "runtime_terminal_brain_old_snapshot_would_authorize_predecessor_without_local_fence");
    persistentLocalBrainState = local;
    ProdigyTransportTLSStream incoming, outgoing;
    suite.expect(!brain.localInternalTransportCredentialCurrent() && !brain.localBrainEligibleForMasterElection() &&
        !brain.isActiveMaster() &&
        !brain.beginInternalControlTransport(&incoming, true, ProdigyTransportCredentialNodeRole::brain, peerBrain.nodeUUID) &&
        !brain.beginInternalControlTransport(&outgoing, false, ProdigyTransportCredentialNodeRole::brain, peerBrain.nodeUUID) &&
        !incoming.transportEncryptionEnabled() && !outgoing.transportEncryptionEnabled() &&
        brain.masterAuthorityRuntimeState == older,
        "runtime_terminal_brain_persisted_fence_denies_election_and_both_handshake_directions_without_rewriting_authority");
    brain.masterAuthorityRuntimeState = {};
    brain.transportCredentialBootstrapRequired = false;
    suite.expect(!brain.internalTransportAEGISRequired() &&
        !brain.localInternalTransportCredentialCurrent() && !brain.localBrainEligibleForMasterElection() &&
        !brain.isActiveMaster() &&
        !brain.beginInternalControlTransport(&incoming, true, ProdigyTransportCredentialNodeRole::brain, peerBrain.nodeUUID) &&
        !brain.beginInternalControlTransport(&outgoing, false, ProdigyTransportCredentialNodeRole::brain, peerBrain.nodeUUID) &&
        !incoming.transportEncryptionEnabled() && !outgoing.transportEncryptionEnabled(),
        "runtime_terminal_brain_persisted_fence_precedes_legacy_transport_fallback_without_loaded_authority");
  }
  thisNeuron = savedNeuron;
  persistentLocalBrainState = savedLocal;
}

static void testPersistentWriterRetainedAccountingChargesManyShortStrings(TestSuite& suite)
{
  ProdigyPersistentBrainSnapshot snapshot = {};
  for (uint32_t index = 0; index < 512; ++index)
  {
    String key = {}, value = {};
    key.snprintf<"key-{itoa}"_ctv>(index);
    value.snprintf<"value-{itoa}"_ctv>(index);
    snapshot.brainConfig.dnsCredential.metadata.insert_or_assign(std::move(key), std::move(value));
  }
  String wire = {};
  ProdigyPersistentBrainSnapshot wireCopy = snapshot;
  BitseryEngine::serialize(wire, wireCopy);
  const uint64_t oldFlatEstimate = 2 * sizeof(snapshot) + 3 * wire.size();
  const uint64_t retained = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
  suite.expect(retained > oldFlatEstimate && retained <= ProdigyPersistentStateWriter::maximumRetainedBytes,
               "runtime_persistence_writer_accounts_many_short_string_allocations");
}

static void testNeuronOSUpdateUsesOwnedReceiptDrivenRequest(TestSuite& suite)
{
  ReceiptTestNeuron neuron;
  String buffer = {};
  Message *message = runtimePersistenceMessage(buffer, NeuronTopic::updateOS,
                                               "ubuntu"_ctv, "24.04"_ctv, "update-command"_ctv);
  neuron.neuronHandler(message);
  buffer.clear();
  suite.expect(neuron.submissions == 1 && neuron.targetOSID.equals("ubuntu"_ctv) &&
                   neuron.targetOSVersionID.equals("24.04"_ctv) &&
                   neuron.command.equals("update-command"_ctv),
               "runtime_persistence_neuron_os_update_owns_request_before_receipt");
  suite.expect(bool(neuron.receipt), "runtime_persistence_neuron_os_update_retains_receipt_callback");
  if (neuron.receipt) neuron.receipt(false, "injected receipt failure"_ctv);
}

static void testRuntimeAwareBrainActivatesOnlyTheAsyncPersistenceOwner(TestSuite& suite)
{
  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {});
  uint32_t submissions = 0;
  uint32_t completions = 0;
  uint64_t retainedBytes = 0;
  iaas.setAsyncBootStatePersistence([&](ProdigyPersistentBootState submitted, uint64_t bytes,
                                        std::function<void(bool)> completion) {
    ++submissions;
    retainedBytes = bytes;
    suite.expect(submitted.bootstrapSshUser.equals("bootstrap-user"_ctv),
                 "runtime_persistence_brain_preserves_boot_state_payload");
    completion(true);
    ++completions;
    return true;
  });

  ProdigyBootstrapConfig changed = boot.bootstrapConfig;
  iaas.configureBootstrapTopology(changed);

  suite.expect(submissions == 1 && completions == 1,
               "runtime_persistence_brain_activation_submits_once");
  suite.expect(retainedBytes > sizeof(ProdigyPersistentBootState) &&
                   retainedBytes < ProdigyPersistentStateWriter::maximumRetainedBytes,
               "runtime_persistence_brain_measures_schema_without_encoding");
}

static void testRuntimeProvisioningCallsStayIndependent(TestSuite& suite)
{
  struct Sink final : BrainIaaSMachineProvisioningProgressSink {
    String accepted;
    uint32_t rows = 0;
    void reportMachineProvisioningAccepted(const String& id) override { accepted = id; }
    void reportMachineProvisioningProgress(const Vector<MachineProvisioningProgress>& progress) override
    {
      rows = uint32_t(progress.size());
    }
  } sinkA, sinkB;
  struct Provider final : DevBrainIaaS {
    void spinMachinesForCall(BrainIaaSProvisioningCall& call, CoroutineStack *coro, MachineLifetime,
                             const MachineConfig& config, uint32_t, bool,
                             bytell_hash_set<Machine *>&, String& error) override
    {
      call.progress.upsert(config.slug, {}, {}, config.slug);
      co_await coro->suspend();
      const bool first = config.slug == "first"_ctv;
      if (call.clusterUUID != (first ? 41u : 42u) || call.operationID != (first ? 71u : 72u) ||
          call.instructionIndex != (first ? 3u : 4u))
      {
        error.assign("wrong provisioning identity"_ctv);
        co_return;
      }
      call.progress.notifyMachineProvisioningAccepted(config.slug);
      call.progress.emitNow();
      if (!first) call.settle();
    }
  };
  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {});
  iaas.installProviderDelegateForTest(std::make_unique<Provider>());
  BrainIaaSProvisioningCall first{41, 71, 3, &sinkA}, second{42, 72, 4, &sinkB};
  MachineConfig a = {}, b = {};
  a.slug = "first"_ctv;
  b.slug = "second"_ctv;
  String errorA, errorB;
  CoroutineStack stackA, stackB;
  bytell_hash_set<Machine *> machinesA, machinesB;
  iaas.spinMachinesForCall(first, &stackA, MachineLifetime::ondemand, a, 1, true, machinesA, errorA);
  iaas.spinMachinesForCall(second, &stackB, MachineLifetime::ondemand, b, 1, false, machinesB, errorB);
  suite.expect(stackA.hasSuspendedCoroutines() && stackB.hasSuspendedCoroutines() &&
               !first.settled() && !second.settled(), "provider_calls_suspend_independently");
  stackB.co_consume();
  suite.expect(errorB.empty() && second.settled() && !first.settled() && !stackB.hasSuspendedCoroutines() &&
               stackA.hasSuspendedCoroutines() && sinkA.accepted.empty() && sinkB.accepted == b.slug &&
               !sinkA.rows && sinkB.rows == 1, "provider_second_receipt_only_settles_second_call");
  second.progress.configureSink(nullptr);
  stackA.co_consume();
  suite.expect(!stackA.hasSuspendedCoroutines() && errorA.empty() && !first.settled() && second.settled() &&
               sinkA.accepted == a.slug && sinkB.accepted == b.slug && sinkA.rows == 1 && sinkB.rows == 1,
               "provider_first_ambiguous_result_preserves_both_receipts");
}

static void testRuntimeAwareBrainDefersProviderReplacementAcrossSuspension(TestSuite& suite)
{
  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {});
  bool destroyed = false;
  bool entered = false;
  bool resumed = false;
  iaas.installProviderDelegateForTest(
      std::make_unique<SuspendedRuntimeBrainIaaS>(destroyed, entered, resumed));

  CoroutineStack stack;
  MachineConfig config = {};
  bytell_hash_set<Machine *> machines;
  String error = {};
  iaas.spinMachines(&stack, MachineLifetime::ondemand, config, 1, machines, error);

  ProdigyRuntimeEnvironmentConfig replacement = {};
  replacement.kind = ProdigyEnvironmentKind::dev;
  iaas.configureRuntimeEnvironment(replacement);
  suite.expect(entered && stack.hasSuspendedCoroutines() && !destroyed &&
                   iaas.providerReconfigurationPendingForTest(),
               "runtime_provider_reconfiguration_retains_suspended_delegate");

  stack.co_consume();
  suite.expect(resumed && destroyed && !stack.hasSuspendedCoroutines() &&
                   !iaas.providerReconfigurationPendingForTest(),
               "runtime_provider_reconfiguration_applies_after_delegate_completion");

  RuntimeAwareBrainIaaS canceledIaaS(nullptr, boot.bootstrapConfig, boot, {});
  bool canceledDestroyed = false;
  bool canceledEntered = false;
  bool canceledResumed = false;
  canceledIaaS.installProviderDelegateForTest(
      std::make_unique<SuspendedRuntimeBrainIaaS>(
          canceledDestroyed, canceledEntered, canceledResumed));
  CoroutineStack canceledStack;
  canceledIaaS.spinMachines(
      &canceledStack, MachineLifetime::ondemand, config, 1, machines, error);
  canceledIaaS.configureRuntimeEnvironment(replacement);
  canceledStack.reset();
  suite.expect(canceledEntered && !canceledResumed && !canceledDestroyed &&
                   !canceledStack.hasSuspendedCoroutines() &&
                   canceledIaaS.providerReconfigurationPendingForTest(),
               "runtime_provider_cancellation_unwinds_before_pending_replacement");

  canceledIaaS.configureRuntimeEnvironment(replacement);
  suite.expect(canceledDestroyed &&
                   !canceledIaaS.providerReconfigurationPendingForTest(),
               "runtime_provider_reconfiguration_retry_applies_after_cancellation");
}

static void testRuntimeAwareNeuronActivatesOnlyTheAsyncPersistenceOwner(TestSuite& suite)
{
  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  RuntimeAwareNeuronIaaS iaas(nullptr, boot.bootstrapConfig, boot, {});
  uint32_t submissions = 0;
  uint64_t retainedBytes = 0;
  iaas.setAsyncBootStatePersistence([&](ProdigyPersistentBootState submitted, uint64_t bytes,
                                        std::function<void(bool)> completion) {
    ++submissions;
    retainedBytes = bytes;
    suite.expect(submitted.bootstrapSshUser.equals("bootstrap-user"_ctv),
                 "runtime_persistence_neuron_preserves_boot_state_payload");
    completion(true);
    return true;
  });

  ProdigyBootstrapConfig changed = boot.bootstrapConfig;
  iaas.configureBootstrapTopology(changed);

  suite.expect(submissions == 1,
               "runtime_persistence_neuron_activation_submits_once");
  suite.expect(retainedBytes > sizeof(ProdigyPersistentBootState) &&
                   retainedBytes < ProdigyPersistentStateWriter::maximumRetainedBytes,
               "runtime_persistence_neuron_measures_schema_without_encoding");
}

static void testBootPersistenceAdmissionRejectionHasNoReceipt(TestSuite& suite)
{
  // The live submission contract is deliberately asymmetric: false means the
  // caller retained ownership and therefore no completion may be delivered.
  livePersistentWriter.reset();
  bool helperReceipt = false;
  ProdigyPersistentBootState state = runtimePersistenceBootState();
  const uint64_t retainedBytes = ProdigyPersistentStateWriter::retainedBytesFor(state);
  const bool helperAdmitted = prodigySubmitLiveBootState(std::move(state), retainedBytes,
      [&](bool) { helperReceipt = true; });
  suite.expect(!helperAdmitted && !helperReceipt,
               "runtime_persistence_live_boot_rejection_has_no_receipt");

  const ProdigyPersistentBootState boot = runtimePersistenceBootState();
  RuntimeAwareBrainIaaS brain(nullptr, boot.bootstrapConfig, boot, {});
  uint32_t brainAdmissions = 0;
  uint32_t brainReceipts = 0;
  brain.setAsyncBootStatePersistence([&](ProdigyPersistentBootState, uint64_t,
                                         std::function<void(bool)> completion) {
    ++brainAdmissions;
    (void)completion;
    return false;
  });
  brain.configureBootstrapTopology(boot.bootstrapConfig);
  suite.expect(brainAdmissions == 1 && brainReceipts == 0,
               "runtime_persistence_brain_handles_boot_admission_rejection");

  RuntimeAwareNeuronIaaS neuron(nullptr, boot.bootstrapConfig, boot, {});
  uint32_t neuronAdmissions = 0;
  uint32_t neuronReceipts = 0;
  neuron.setAsyncBootStatePersistence([&](ProdigyPersistentBootState, uint64_t,
                                          std::function<void(bool)> completion) {
    ++neuronAdmissions;
    (void)completion;
    return false;
  });
  neuron.configureBootstrapTopology(boot.bootstrapConfig);
  suite.expect(neuronAdmissions == 1 && neuronReceipts == 0,
               "runtime_persistence_neuron_handles_boot_admission_rejection");
}

static void testProductionPersistenceAPI(TestSuite& suite)
{
  for (int failureMode = 0; failureMode < 3; ++failureMode)
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "runtime_api_worker_starts");
    if (!io) continue;
    std::atomic<bool> release = false, entered = false;
    uint32_t ticks = 0, ownershipReceipts = 0, snapshotReceipts = 0;
    bool snapshotSucceeded = false, drainInsideCallback = true;
    bool localSaved = false, snapshotSaved = false, bootSaved = false;
    auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
        [&](auto& backingStore, auto& request) {
          entered = true;
          while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
          if (request.writeLocalState)
          {
            request.result.durable = backingStore.saveLocalBrainState(request.localState, &request.result.failure);
            localSaved = request.result.durable;
          }
          else
          {
            if (failureMode == 1) { request.result.failure.assign("injected snapshot failure"_ctv); return; }
            request.result.snapshotDurable = backingStore.saveBrainSnapshot(request.snapshot, &request.result.failure);
            request.result.durable = request.result.snapshotDurable;
            snapshotSaved = request.result.snapshotDurable;
            if (failureMode == 2) { request.result.failure.assign("injected boot follow-up failure"_ctv); return; }
            request.result.bootStateDurable = backingStore.saveBootState(request.bootState, &request.result.failure);
            bootSaved = request.result.bootStateDurable;
          }
        });
    persistentLocalBrainState = {};
    persistentLocalBrainState.uuid = 0x9901;
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
    ProdigyHostControlNetwork network;
    {
      ProdigyBrain brain(network, writer);
      brain.brainConfig.clusterUUID = 0x9902;
      brain.brainConfig.bootstrapSshUser.assign("candidate-bootstrap-user"_ctv);
      suite.expect(!brain.persistLocalRuntimeState(), "runtime_api_rejects_live_sync_call");
      suite.expect(brain.claimLocalClusterOwnershipAsync(0x9902, [&](bool owned) {
        ++ownershipReceipts;
        suite.expect(owned && persistentLocalBrainState.ownerClusterUUID == 0x9902,
                     "runtime_api_ownership_cache_follows_durable_receipt");
        brain.persistLocalRuntimeStateAsync([&](bool durable) {
          ++snapshotReceipts;
          snapshotSucceeded = durable;
          drainInsideCallback = writer->drainForExec();
          Ring::exit = true;
        });
      }) == BrainBase::UpdateSelfPersistenceAdmission::admitted,
      "runtime_api_ownership_admitted");
      suite.expect(ownershipReceipts == 0 && snapshotReceipts == 0,
                   "runtime_api_no_inline_success_for_pending_disk");
      ring.tickAction = [&] {
        ++ticks;
        if (ticks == 30) release = true;
        else if (ticks < 30) ring.armTick(5);
      };
      ring.armTick(5); ring.armDeadline(runtimePersistenceHangGuardMs);
      Ring::start();
      release = true;
      suite.expect(!ring.timedOut && ticks == 30 && ownershipReceipts == 1 && snapshotReceipts == 1,
                   "runtime_api_ring_progress_and_reentrant_ownership_to_snapshot");
      suite.expect(snapshotSucceeded == (failureMode == 0) && !drainInsideCallback && writer->drainForExec(),
                   "runtime_api_durability_and_drain_follow_terminal_receipt");
      suite.expect(localSaved && snapshotSaved == (failureMode != 1) && bootSaved == (failureMode == 0) &&
                       havePersistedBrainSnapshot == (failureMode != 1),
                   "runtime_api_partial_commit_cache_matches_durable_records");
      if (failureMode == 0)
        suite.expect(persistentBootState.bootstrapSshUser.equals("candidate-bootstrap-user"_ctv),
                     "runtime_api_boot_cache_uses_candidate_configuration");
    }
    writer.reset();
    io->stop(); ring.drainStoppedIO(); io.reset();
    (void)network.shutdown();
    store.close();
    ProdigyPersistentStateStore reopened(root.path);
    ProdigyPersistentBrainSnapshot snapshot;
    String failure;
    suite.expect(reopened.loadBrainSnapshot(snapshot, &failure) == (failureMode != 1),
                 "runtime_api_reopen_matches_snapshot_durability");
    reopened.close();
  }
}

static void testProductionPersistenceAdmissionFromArtifactCompletion(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_artifact_completion_starts_shared_writer");
  if (!io) return;

  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io);
  ProdigyHostControlNetwork network;
  bool artifactPublished = false;
  bool receiptWasInline = false;
  bool receiptDelivered = false;
  bool durable = false;
  bool queued = false;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA51EULL;
    brain.brainConfig.bootstrapSshUser.assign("artifact-receipt"_ctv);
    queued = io->submit(1, [] {}, [&] {
      artifactPublished = true;
      brain.persistLocalRuntimeStateAsync([&](bool result) {
        receiptDelivered = true;
        durable = result;
        Ring::exit = true;
      });
      receiptWasInline = receiptDelivered;
    }, [](std::exception_ptr) { Ring::exit = true; });
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();
    suite.expect(queued && !ring.timedOut && artifactPublished && !receiptWasInline && receiptDelivered && durable && writer->drainForExec(),
                 "runtime_artifact_publish_completion_admits_production_snapshot_receipt");
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot persisted = {};
  String failure = {};
  suite.expect(reopened.loadBrainSnapshot(persisted, &failure) && persisted.brainConfig.clusterUUID == 0xA51EULL,
               "runtime_artifact_publish_receipt_reopens_production_snapshot");
  reopened.close();
}

static void testProductionOrdinarySnapshotBackpressureCoalesces(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_ordinary_snapshot_backpressure_worker_starts");
  if (!io) return;

  std::atomic<bool> releaseFillers = false;
  std::atomic<uint32_t> snapshotWrites = 0;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        if (!request.writeSnapshot) return;
        ++snapshotWrites;
        request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
        request.result.durable = request.result.snapshotDurable;
        if (request.result.snapshotDurable)
          request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
      });

  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  ProdigyHostControlNetwork network;
  uint32_t fillersCompleted = 0;
  bool exactReceipt = false, exactReceiptDurable = true, retried = false;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA51F;
    for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs; ++index)
    {
      const bool admitted = io->submit(1,
          [&] {
            while (!releaseFillers.load())
              std::this_thread::sleep_for(std::chrono::milliseconds(1));
          },
          [&] { ++fillersCompleted; },
          [&](std::exception_ptr) { Ring::exit = true; });
      suite.expect(admitted, "runtime_ordinary_snapshot_backpressure_fills_artifact_slots");
    }

    // A busy writer is not a failure. A caller that needs a durable receipt
    // waits for capacity (the shared bounded wait) and then gets a durable
    // receipt; fire-and-forget snapshots share the one deferred retry.
    brain.persistLocalRuntimeStateAsync([&](bool durable) {
      exactReceipt = true;
      exactReceiptDurable = durable;
    });
    brain.brainConfig.bootstrapSshUser.assign("first-rejected-snapshot"_ctv);
    brain.persistLocalRuntimeStateAsync();
    brain.brainConfig.bootstrapSshUser.assign("coalesced-latest-snapshot"_ctv);
    brain.persistLocalRuntimeStateAsync();
    suite.expect(!exactReceipt && snapshotWrites == 0 && brain.persistenceCapacityWaits.size() == 1 &&
                     brain.testPersistentSnapshotBuildCount() == 0,
                 "runtime_ordinary_snapshot_job_capacity_skips_snapshot_construction");
    suite.expect(!exactReceipt, "runtime_ordinary_snapshot_busy_writer_is_not_a_failed_receipt");
    releaseFillers = true;

    // Each tick after the fillers drain stands in for the heartbeat, which
    // retries the deferred list on every beat in production.
    ring.tickAction = [&] {
      if (fillersCompleted == ProdigyArtifactIO::maximumJobs)
      {
        retried = true;
        brain.retryDeferredPersistenceBackpressureContinuations();
      }
      if (retried && exactReceipt && havePersistedBrainSnapshot && !writer->hasPending() &&
          brain.persistenceCapacityWaits.empty() &&
          persistedBrainSnapshot.brainConfig.bootstrapSshUser.equals("coalesced-latest-snapshot"_ctv))
      {
        Ring::exit = true;
        return;
      }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();

    // The waiting receipt and the coalesced fire-and-forget retry each write
    // at most once, and both carry the latest state.
    suite.expect(!ring.timedOut && exactReceipt && exactReceiptDurable && retried &&
                     snapshotWrites >= 1 && snapshotWrites <= 2 && havePersistedBrainSnapshot &&
                     brain.testPersistentSnapshotBuildCount() == snapshotWrites &&
                     persistedBrainSnapshot.brainConfig.bootstrapSshUser.equals("coalesced-latest-snapshot"_ctv),
                 "runtime_ordinary_snapshot_backpressure_coalesces_one_latest_snapshot_after_retry");
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

// The snapshot writer refuses admission while earlier writes hold all its job
// slots, as it does under load. Nothing reaches storage, so an authority
// commit must wait for capacity and then persist, not report durable=false.
// A writer that never frees capacity must still surface as a failed commit.
static void testAuthorityCommitWaitsOutWriterBackpressure(TestSuite& suite)
{
  enum class Path { resumed, capacityTimeout, admittedStall };
  for (const auto path : {Path::resumed, Path::capacityTimeout, Path::admittedStall})
  {
    const bool capacityTimeout = path == Path::capacityTimeout;
    const bool admittedStall = path == Path::admittedStall;
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "runtime_authority_commit_backpressure_worker_starts");
    if (!io) return;

    std::atomic<bool> releaseFillers = false;
    std::atomic<uint32_t> snapshotWrites = 0;
    std::atomic<bool> releaseWrite = !admittedStall;
    std::atomic<bool> saved = false;
    auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
        [&](auto& backing, auto& request) {
          if (!request.writeSnapshot) return;
          ++snapshotWrites;
          while (!releaseWrite.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
          saved = request.result.snapshotDurable && request.result.bootStateDurable;
        });
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
    ProdigyHostControlNetwork network;
    uint32_t fillersCompleted = 0;
    uint32_t receipts = 0;
    bool durable = false;
    {
      ProdigyBrain brain(network, writer);
      brain.brainConfig.clusterUUID = 0xA5530001ULL;
      brain.weAreMaster = true;
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs; ++index)
      {
        const bool admitted = io->submit(1,
            [&] { while (!releaseFillers.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1)); },
            [&] { ++fillersCompleted; },
            [&](std::exception_ptr) { Ring::exit = true; });
        suite.expect(admitted, "runtime_authority_commit_backpressure_fills_artifact_slots");
      }

      brain.authorityWriterStallLimitMs = 500;
      brain.brainConfig.bootstrapSshUser.assign("backpressured-authority-commit"_ctv);
      brain.commitMasterAuthorityStateChangeAsync([&](bool result) {
        ++receipts;
        durable = result;
      });
      const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
      suite.expect(receipts == 0 && snapshotWrites == 0 && brain.masterAuthorityPersistencePending == 1 &&
                       brain.persistenceCapacityWaits.size() == 1 && brain.masterAuthorityCommitCapacityWait != 0 &&
                       !brain.masterAuthorityRuntimeStateDurable,
                   capacityTimeout ? "runtime_authority_commit_stall_waits_before_its_bound"
                         : "runtime_authority_commit_backpressure_waits_instead_of_failing");
      suite.expect(!brain.stepDownForStalledAuthorityWriter(Time::msSinceBoot() + 500) && brain.weAreMaster,
                   "runtime_authority_commit_capacity_refusal_is_not_an_admitted_stalled_write");

      if (capacityTimeout)
      {
        // The writer frees nothing. Age the wait past its bound; the heartbeat
        // owner must then report the commit failed.
        for (auto& [ticket, waiting] : brain.persistenceCapacityWaits)
        {
          (void)ticket;
          waiting.firstRefusalMs -= Brain::persistenceCapacityWaitLimitMs;
        }
        brain.expirePersistenceCapacityWaits(Time::msSinceBoot());
        suite.expect(receipts == 1 && !durable && snapshotWrites == 0 &&
                         brain.masterAuthorityPersistencePending == 0 &&
                         brain.persistenceCapacityWaits.empty() && !brain.masterAuthorityCommitInFlight &&
                         !brain.masterAuthorityRuntimeStateDurable,
                     "runtime_authority_commit_stalled_writer_reports_failure_at_its_bound");
      }
      const uint64_t epoch = brain.masterAuthorityEpoch;
      uint32_t replies = 0;
      if (admittedStall)
      {
        brain.awaitAuthorityCommit(epoch, generation, 5'000, [&](Brain::AuthorityCommitOutcome outcome, const String&) {
          ++replies;
          suite.expect(outcome == Brain::AuthorityCommitOutcome::indeterminate && brain.authorityWriterFenced(),
                       "runtime_admitted_stall_reply_is_indeterminate_at_demotion");
        });
      }
      releaseFillers = true;
      ring.tickAction = [&] {
        // After the capacity retry reaches the worker, withhold its receipt
        // for the fixture's real deadline. Only the Ring advances the Brain.
        if (!releaseWrite && snapshotWrites &&
            Time::msSinceBoot() - brain.authorityWriterProgressMs >= brain.authorityWriterStallLimitMs)
        {
          brain.runBrainPeerHeartbeatTick();
          suite.expect(!brain.weAreMaster && brain.masterAuthorityEpoch != epoch && brain.authorityWriterFenced() &&
                           brain.masterAuthorityPersistencePending == 1 && !receipts && replies == 1,
                       "runtime_admitted_stall_heartbeat_demotes_before_receipt");
          releaseWrite = true;
        }
        if (fillersCompleted == ProdigyArtifactIO::maximumJobs && (capacityTimeout || receipts == 1))
        {
          Ring::exit = true;
          return;
        }
        ring.armTick(1);
      };
      ring.armTick(1);
      ring.armDeadline(runtimePersistenceHangGuardMs);
      Ring::start();
      releaseWrite = true; // Also unblock the worker if the Ring deadline fired.

      if (admittedStall)
      {
        suite.expect(!ring.timedOut && saved && replies == 1 && receipts == 1 && !durable && snapshotWrites == 1 &&
                         !brain.weAreMaster && !brain.authorityWriterFenced() && !brain.masterAuthorityPersistencePending &&
                         !brain.masterAuthorityRuntimeStateDurable && !brain.committedAuthorityGeneration &&
                         brain.durableMasterAuthorityRuntimeStateGeneration != generation,
                     "runtime_admitted_stall_late_durable_write_drains_without_publishing");
      }
      else if (capacityTimeout)
      {
        suite.expect(!ring.timedOut && receipts == 1 && !durable && snapshotWrites == 0,
                     "runtime_authority_commit_late_capacity_edge_does_not_revive_a_failed_commit");
      }
      else
      {
        suite.expect(!ring.timedOut && receipts == 1 && durable && snapshotWrites == 1 &&
                         havePersistedBrainSnapshot &&
                         persistedBrainSnapshot.brainConfig.bootstrapSshUser.equals("backpressured-authority-commit"_ctv) &&
                         brain.masterAuthorityPersistencePending == 0 &&
                         brain.persistenceCapacityWaits.empty() && !brain.masterAuthorityCommitInFlight &&
                         brain.masterAuthorityRuntimeStateDurable &&
                         brain.durableMasterAuthorityRuntimeStateGeneration == generation &&
                         brain.masterAuthorityRuntimeState.generation == generation,
                     "runtime_authority_commit_backpressure_persists_the_same_generation_when_capacity_returns");
      }
    }
    writer.reset();
    io->stop();
    ring.drainStoppedIO();
    io.reset();
    (void)network.shutdown();
    store.close();
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
  }
}

// A burst of authority changes coalesces: one snapshot write in flight, the
// rest wait and share the next write, which carries the newest generation.
// Every receipt still completes, in request order.
static void testAuthorityCommitBurstCoalesces(TestSuite& suite)
{
  constexpr uint32_t burst = 20;
  constexpr int64_t writeLatencyMs = 100;
  for (const bool stall : {false, true})
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "runtime_authority_commit_burst_worker_starts");
    if (!io) return;

    std::atomic<bool> holdFirst = true;
    std::atomic<bool> firstStarted = false;
    std::atomic<uint32_t> snapshotWrites = 0;
    auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
        [&](auto& backing, auto& request) {
          if (!request.writeSnapshot) return;
          if (++snapshotWrites == 1)
          {
            firstStarted = true;
            while (holdFirst.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(writeLatencyMs));
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
        });
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
    ProdigyHostControlNetwork network;
    std::vector<uint32_t> order;
    std::vector<bool> durable;
    uint32_t writesAtNewestReceipt = 0;
    uint64_t durableGenerationAtNewestReceipt = 0;
    int64_t newestReceiptMs = 0;
    {
      ProdigyBrain brain(network, writer);
      brain.brainConfig.clusterUUID = 0xA5530002ULL;
      brain.weAreMaster = true;
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;

      for (uint32_t index = 0; index < burst; ++index)
      {
        String user = {};
        user.snprintf<"burst-{itoa}"_ctv>(uint64_t(index));
        brain.brainConfig.bootstrapSshUser.assign(user);
        brain.commitMasterAuthorityStateChangeAsync([&, index](bool result) {
          order.push_back(index);
          durable.push_back(result);
          if (index + 1 == burst)
          {
            writesAtNewestReceipt = snapshotWrites.load();
            durableGenerationAtNewestReceipt = brain.durableMasterAuthorityRuntimeStateGeneration;
            newestReceiptMs = Time::msSinceBoot();
          }
        });
        if (index == 0)
        {
          const int64_t until = Time::msSinceBoot() + 5'000;
          while (!firstStarted.load() && Time::msSinceBoot() < until) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
      }
      const uint64_t newestGeneration = brain.masterAuthorityRuntimeState.generation;
      suite.expect(firstStarted.load() && snapshotWrites == 1 && order.empty() &&
                       brain.masterAuthorityPersistencePending == burst &&
                       brain.masterAuthorityCommitCovers.size() == 1 &&
                       brain.masterAuthorityCommitQueue.size() == burst - 1,
                   "runtime_authority_commit_burst_queues_behind_the_one_write_in_flight");

      if (stall)
      {
        // The in-flight write was admitted and does not complete. The
        // requests behind it fail at the bound, in order; the admitted one
        // keeps waiting for its own write.
        brain.expireMasterAuthorityCommits(Time::msSinceBoot() + Brain::persistenceCapacityWaitLimitMs);
        bool inOrder = order.size() == burst - 1;
        for (uint32_t index = 0; inOrder && index < order.size(); ++index) inOrder = order[index] == index + 1 && !durable[index];
        suite.expect(inOrder && brain.masterAuthorityPersistencePending == 1 && brain.masterAuthorityCommitQueue.empty(),
                     "runtime_authority_commit_queued_behind_an_incomplete_write_fails_in_order_at_its_bound");
      }

      const int64_t releasedMs = Time::msSinceBoot();
      holdFirst = false;
      ring.tickAction = [&] {
        if (order.size() == burst)
        {
          Ring::exit = true;
          return;
        }
        ring.armTick(1);
      };
      ring.armTick(1);
      ring.armDeadline(runtimePersistenceHangGuardMs);
      Ring::start();

      if (stall)
      {
        suite.expect(!ring.timedOut && order.size() == burst && order.back() == 0 && durable.back() &&
                         snapshotWrites == 1 && brain.masterAuthorityPersistencePending == 0 &&
                         !brain.masterAuthorityCommitInFlight,
                     "runtime_authority_commit_admitted_write_still_settles_its_own_request");
      }
      else
      {
        bool inOrder = order.size() == burst;
        for (uint32_t index = 0; inOrder && index < burst; ++index) inOrder = order[index] == index && durable[index];
        std::printf("INFO: authority burst of %u: %u snapshot writes; newest durable %lld ms after release (write latency %lld ms)\n",
                    burst, snapshotWrites.load(), static_cast<long long>(newestReceiptMs - releasedMs),
                    static_cast<long long>(writeLatencyMs));
        suite.expect(!ring.timedOut && snapshotWrites == 2, "runtime_authority_commit_burst_costs_at_most_two_snapshot_writes");
        suite.expect(inOrder, "runtime_authority_commit_burst_settles_every_receipt_in_order");
        suite.expect(writesAtNewestReceipt == 2 && durableGenerationAtNewestReceipt == newestGeneration &&
                         havePersistedBrainSnapshot &&
                         persistedBrainSnapshot.brainConfig.bootstrapSshUser.equals("burst-19"_ctv) &&
                         brain.masterAuthorityRuntimeStateDurable &&
                         brain.masterAuthorityPersistencePending == 0 &&
                         !brain.masterAuthorityCommitInFlight,
                     "runtime_authority_commit_burst_newest_is_durable_after_the_second_write");
        // Two writes of writeLatencyMs each; a FIFO of one write per change
        // takes burst writes.
        suite.expect(newestReceiptMs - releasedMs < 2 * writeLatencyMs + (burst - 2) * writeLatencyMs / 2,
                     "runtime_authority_commit_burst_newest_lands_within_two_snapshot_latencies");
      }
    }
    writer.reset();
    io->stop();
    ring.drainStoppedIO();
    io.reset();
    (void)network.shutdown();
    store.close();
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
  }
}

static void testLocalBundleRecoveryRetriesOnlySynchronousBackpressure(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_local_recovery_backpressure_worker_starts");
  if (!io) return;

  std::atomic<bool> releaseFillers = false;
  std::atomic<uint32_t> snapshotWrites = 0;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        if (!request.writeSnapshot) return;
        ++snapshotWrites;
        request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
        request.result.durable = request.result.snapshotDurable;
        if (request.result.snapshotDurable)
          request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
      });
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  ProdigyHostControlNetwork network;
  uint32_t fillersCompleted = 0;
  bool completionCalled = false, recoveryDurable = false, retryDispatched = false;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA5520001ULL;
    brain.brainConfig.bootstrapSshUser.assign("recovery-admission-retry"_ctv);
    brain.weAreMaster = true;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    Machine machine = {};
    machine.uuid = 0xA5520002ULL;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(machine.uuid, Vector<String> {});
    for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs; ++index)
    {
      const bool admitted = io->submit(1,
          [&] { while (!releaseFillers.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1)); },
          [&] { ++fillersCompleted; },
          [&](std::exception_ptr) { Ring::exit = true; });
      suite.expect(admitted, "runtime_local_recovery_backpressure_fills_artifact_slots");
    }
    brain.prepareLocalBundleExecRecoveryAsync([&](bool durable) {
      completionCalled = true;
      recoveryDurable = durable;
    });
    // The authority commit owner holds the staged checkpoint until capacity
    // returns, exactly as it would an admitted write still in flight.
    suite.expect(!completionCalled && brain.masterAuthorityPersistencePending == 1 &&
                     brain.persistenceCapacityWaits.size() == 1 && brain.masterAuthorityCommitCapacityWait != 0 &&
                     brain.updateSelfWorkerFailure.empty(),
                 "runtime_local_recovery_backpressure_defers_without_terminal_failure");
    releaseFillers = true;
    ring.tickAction = [&] {
      if (fillersCompleted == ProdigyArtifactIO::maximumJobs)
      {
        retryDispatched = true;
        brain.retryDeferredPersistenceBackpressureContinuations();
      }
      if (retryDispatched && completionCalled) { Ring::exit = true; return; }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();
    suite.expect(!ring.timedOut && retryDispatched && completionCalled && recoveryDurable &&
                     snapshotWrites == 1 && brain.recoveringPersistedNeuronInventory &&
                     brain.updateSelfWorkerFailure.empty(),
                 "runtime_local_recovery_backpressure_retries_durable_checkpoint");
    brain.persistedMachineStateUploadPlansByMachine.erase(machine.uuid);
    brain.persistedMachineInventoryUploaded.erase(machine.uuid);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

static void testProductionACMELineageByteBackpressureRecoversAndRestores(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_acme_byte_backpressure_worker_starts");
  if (!io) return;

  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io);
  ProdigyHostControlNetwork network;
  std::atomic<bool> releaseFiller = false;
  bool fillerCompleted = false;
  uint32_t firstReceipts = 0, secondReceipts = 0;
  bool firstDurable = false, secondDurable = false;
  uint64_t expectedGeneration = 0;
  String expectedCert = {}, expectedKey = {};

  {
    ProdigyBrain brain(network, writer);
    brain.weAreMaster = true;
    brain.masterAuthorityEpoch = 1;
    brain.brainConfig.clusterUUID = 0xACCE551;
    const Vector<String> domains {"api.example.com"_ctv};
    const std::filesystem::path lineage =
        std::filesystem::absolute(root.path.c_str()) / "live" / "app-acme-pressure-api";
    std::filesystem::create_directories(lineage);
    String certPem = {}, keyPem = {};
    const bool generated = generateACMELineage(lineage, domains, certPem, keyPem);
    suite.expect(generated, "runtime_acme_byte_backpressure_generates_staging_lineage");
    if (!generated)
    {
      writer.reset();
      io->stop();
      ring.drainStoppedIO();
      return;
    }

    PublicTlsCertificateState certificate = {};
    certificate.spec.applicationID = 91;
    certificate.spec.deploymentID = (uint64_t(91) << 48) | 1;
    certificate.spec.wormholeName = "api"_ctv;
    certificate.spec.identityName = "api-public"_ctv;
    certificate.spec.domains = domains;
    certificate.spec.issuer = "letsencrypt"_ctv;
    certificate.spec.keyType = "ecdsa"_ctv;
    certificate.spec.staging = true;
    certificate.certbotCertName = "app-acme-pressure-api"_ctv;
    const std::string lineageText = lineage.string();
    certificate.lineagePath.assign(lineageText.data(), lineageText.size());
    brain.masterAuthorityRuntimeState.publicTlsCertificates.push_back(certificate);

    AcmeLineageImportRequest request = {};
    request.clusterUUID = brain.brainConfig.clusterUUID;
    request.applicationID = certificate.spec.applicationID;
    request.deploymentID = certificate.spec.deploymentID;
    request.wormholeName = certificate.spec.wormholeName;
    request.certName = certificate.certbotCertName;
    request.lineagePath = certificate.lineagePath;
    request.renewedDomains = domains;
    AcmeLineageImportResponse first = {}, duplicate = {};

    const bool fillerAdmitted = io->submit(ProdigyArtifactIO::maximumBytes - 1,
        [&] {
          while (!releaseFiller.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }, [&] { fillerCompleted = true; }, [&](std::exception_ptr) { Ring::exit = true; });
    suite.expect(fillerAdmitted && io->admission(2) == ProdigyArtifactIO::Admission::byteCapacity,
                 "runtime_acme_byte_backpressure_reserves_shared_byte_budget");
    const bool firstAccepted = brain.importACMELineage(request, first, [&](bool durable) {
      ++firstReceipts;
      firstDurable = durable;
    });
    const bool duplicateAccepted = brain.importACMELineage(request, duplicate, [&](bool durable) {
      ++secondReceipts;
      secondDurable = durable;
    });
    if (!firstAccepted || !duplicateAccepted)
      std::fprintf(stderr, "ACME fixture rejected: %s %s\n", first.failure.c_str(), duplicate.failure.c_str());
    suite.expect(fillerAdmitted && firstAccepted && duplicateAccepted && firstReceipts == 0 && secondReceipts == 0,
                 "runtime_acme_byte_backpressure_holds_coalesced_import_receipts");

    releaseFiller = true;
    bool heartbeatRan = false;
    ring.tickAction = [&] {
      if (fillerCompleted && !heartbeatRan)
      {
        heartbeatRan = true;
        brain.runBrainPeerHeartbeatTick();
      }
      if (heartbeatRan && firstReceipts == 1 && secondReceipts == 1)
      {
        expectedGeneration = brain.masterAuthorityRuntimeState.publicTlsCertificates[0].generation;
        expectedCert = brain.masterAuthorityRuntimeState.publicTlsCertificates[0].identity.certPem;
        expectedKey = brain.masterAuthorityRuntimeState.publicTlsCertificates[0].identity.keyPem;
        Ring::exit = true;
        return;
      }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();

    const auto& durable = brain.masterAuthorityRuntimeState.publicTlsCertificates[0];
    suite.expect(!ring.timedOut && heartbeatRan && firstReceipts == 1 && secondReceipts == 1 &&
                     firstDurable && secondDurable && durable.generation == 1 &&
                     durable.identity.certPem.equals(certPem) && durable.identity.keyPem.equals(keyPem),
                 "runtime_acme_byte_backpressure_retries_one_generation_and_completes_all_waiters");
    if (firstDurable && secondDurable)
    {
      AcmeLineageImportResponse replay = {};
      bool replayDurable = false;
      suite.expect(brain.importACMELineage(request, replay, [&](bool result) { replayDurable = result; }) &&
                       replayDurable && replay.generation == durable.generation,
                   "runtime_acme_byte_backpressure_durable_replay_reuses_generation");
    }
    suite.expect(writer->drainForExec(), "runtime_acme_byte_backpressure_drains_writer");
  }

  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();

  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot restored = {};
  String failure = {};
  const bool loaded = reopened.loadBrainSnapshot(restored, &failure);
  const bool hasCertificate = restored.masterAuthority.runtimeState.publicTlsCertificates.empty() == false;
  const PublicTlsCertificateState *certificate =
      hasCertificate ? &restored.masterAuthority.runtimeState.publicTlsCertificates[0] : nullptr;
  suite.expect(loaded && certificate && certificate->generation == expectedGeneration &&
                   certificate->identity.certPem.equals(expectedCert) && certificate->identity.keyPem.equals(expectedKey) &&
                   certificate->spec.deploymentID == ((uint64_t(91) << 48) | 1) &&
                   certificate->spec.wormholeName.equal("api"_ctv) && certificate->lastSuccessMs > 0,
               "runtime_acme_byte_backpressure_disposable_restart_restores_durable_lineage");
  if (loaded && certificate && reopened.loadBootState(persistentBootState, &failure))
  {
    persistedBrainSnapshot = std::move(restored);
    havePersistedBrainSnapshot = true;
    ProdigyHostControlNetwork restartedNetwork;
    {
      ProdigyBrain restarted(restartedNetwork);
      DeploymentPlan plan = {};
      plan.config.applicationID = 91;
      plan.config.versionID = 1;
      WormholePublicTLSConfig tls = {};
      tls.wormholeName = "api"_ctv;
      tls.identityName = "api-public"_ctv;
      plan.publicTLS.push_back(std::move(tls));
      CredentialBundle credentials = {};
      uint64_t generation = 0;
      suite.expect(restarted.buildPublicTlsBundleForContainer(plan, credentials, generation) &&
                       generation == expectedGeneration && credentials.tlsIdentities.size() == 1 &&
                       credentials.tlsIdentities[0].certPem.equals(expectedCert) &&
                       credentials.tlsIdentities[0].keyPem.equals(expectedKey),
                   "runtime_acme_byte_backpressure_restarted_brain_uses_durable_lineage");
    }
    (void)restartedNetwork.shutdown();
  }
  else
  {
    suite.expect(false, "runtime_acme_byte_backpressure_restores_brain_boot_state");
  }
  reopened.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

static ClusterTopology runtimePersistenceTopology(uint64_t version, uint128_t uuid)
{
  ClusterTopology topology = {};
  topology.version = version;
  ClusterMachine machine = {};
  machine.uuid = uuid;
  machine.source = ClusterMachineSource::created;
  machine.backing = ClusterMachineBacking::cloud;
  machine.isBrain = true;
  ClusterMachineAddress privateAddress = {};
  privateAddress.address.assign("10.77.0.1"_ctv);
  privateAddress.cidr = 24;
  machine.addresses.privateAddresses.push_back(std::move(privateAddress));
  topology.machines.push_back(std::move(machine));
  prodigyNormalizeClusterTopologyPeerAddresses(topology);
  return topology;
}

static void testProductionTopologySnapshotOverlap(TestSuite& suite)
{
  for (int failureMode = 0; failureMode < 2; ++failureMode)
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "topology_snapshot_overlap_starts_writer");
    if (!io) continue;

    std::atomic<bool> firstEntered = false, releaseFirst = false, releaseSecond = false;
    std::atomic<uint32_t> snapshotWrites = 0;
    auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
        [&](auto& backing, auto& request) {
          if (!request.writeSnapshot) return;
          const uint32_t write = ++snapshotWrites;
          if (write == 1)
          {
            firstEntered = true;
            while (!releaseFirst.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (failureMode)
            {
              request.result.failure.assign("injected predecessor failure"_ctv);
              return;
            }
          }
          if (failureMode == 0 && write == 2)
            while (!releaseSecond.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
        });

    const ClusterTopology baselineTopology = runtimePersistenceTopology(6, 0x7a00);
    const ClusterTopology firstTopology = runtimePersistenceTopology(7, 0x7a01);
    ClusterTopology secondTopology = {};
    secondTopology.version = 8;
    ProdigyPersistentBrainSnapshot baselineSnapshot = {};
    baselineSnapshot.topology = baselineTopology;
    baselineSnapshot.brainConfig.clusterUUID = 0x7a00;
    prodigyAppendClusterTopologyBrainPeers(baselineSnapshot.brainPeers, baselineSnapshot.topology);
    ProdigyPersistentBootState baselineBoot = runtimePersistenceBootState();
    baselineBoot.bootstrapConfig.bootstrapPeers = baselineSnapshot.brainPeers;
    String seedFailure = {};
    suite.expect(store.saveBrainSnapshot(baselineSnapshot, &seedFailure) &&
                     store.saveBootState(baselineBoot, &seedFailure),
                 "topology_snapshot_overlap_seeds_durable_baseline");
    persistentLocalBrainState = {};
    persistentBootState = baselineBoot;
    persistedBrainSnapshot = baselineSnapshot;
    havePersistedBrainSnapshot = true;
    ProdigyHostControlNetwork network;
    bool firstTopologyReceipt = false, firstTopologyDurable = false;
    bool replayReceipt = false, replayDurable = false;
    bool secondTopologyReceipt = false, secondTopologyDurable = false;
    bool ordinaryReceipt = false, ordinaryDurable = false;
    bool pendingReadDurableOnly = false;
    bool pendingSecondSubmitted = false, ordinarySubmitted = false;
    bool durableBaselineStaleRejected = false, durableBaselineConflictRejected = false;
    bool durableReplayReceipt = false, durableReplayDurable = false, durableReplayWasInline = false;
    {
      ProdigyBrain brain(network, writer);
      brain.brainConfig.clusterUUID = 0x7a00;
      brain.persistAuthoritativeClusterTopologyAsync(firstTopology, [&](bool durable) {
        firstTopologyReceipt = true;
        firstTopologyDurable = durable;
      });
      // This replay must share the outstanding durability receipt instead of
      // observing an invented synchronous success.
      brain.persistAuthoritativeClusterTopologyAsync(firstTopology, [&](bool durable) {
        replayReceipt = true;
        replayDurable = durable;
      });
      ClusterTopology durableRead = {};
      pendingReadDurableOnly = brain.loadAuthoritativeClusterTopology(durableRead) && durableRead == baselineTopology;
      ClusterTopology mutationBase = {};
      suite.expect(brain.loadAuthoritativeClusterTopologyForMutation(mutationBase) && mutationBase == firstTopology,
                   "topology_snapshot_overlap_dependent_mutation_retains_admitted_base");
      ClusterTopology stale = firstTopology;
      stale.version -= 1;
      brain.persistAuthoritativeClusterTopologyAsync(std::move(stale), [&](bool durable) {
        durableBaselineStaleRejected = !durable;
      });
      ClusterTopology conflict = firstTopology;
      conflict.machines[0].uuid = 0x7a02;
      brain.persistAuthoritativeClusterTopologyAsync(std::move(conflict), [&](bool durable) {
        durableBaselineConflictRejected = !durable;
      });
      suite.expect(!firstTopologyReceipt && !replayReceipt && pendingReadDurableOnly &&
                       durableBaselineStaleRejected && durableBaselineConflictRejected,
                   "topology_snapshot_overlap_pending_shadow_preserves_durable_reads_and_waits_for_identical_replay");

      ring.tickAction = [&] {
        if (failureMode == 0 && firstEntered.load() && !pendingSecondSubmitted)
        {
          pendingSecondSubmitted = true;
          brain.persistAuthoritativeClusterTopologyAsync(secondTopology, [&](bool durable) {
            secondTopologyReceipt = true;
            secondTopologyDurable = durable;
          });
          releaseFirst = true;
        }
        // The first callback must not clear the newer T2 shadow. Keep the T2
        // worker blocked until this ordinary snapshot has been constructed.
        if (failureMode == 0 && firstTopologyReceipt && !ordinarySubmitted)
        {
          ordinarySubmitted = true;
          brain.persistLocalRuntimeStateAsync([&](bool durable) {
            ordinaryReceipt = true;
            ordinaryDurable = durable;
            if (failureMode)
            {
              Ring::exit = true;
              return;
            }
            ClusterTopology staleDurable = firstTopology;
            brain.persistAuthoritativeClusterTopologyAsync(std::move(staleDurable), [&](bool result) {
              durableBaselineStaleRejected = !result;
            });
            ClusterTopology conflictDurable = secondTopology;
            conflictDurable.machines.push_back(runtimePersistenceTopology(8, 0x7a03).machines[0]);
            brain.persistAuthoritativeClusterTopologyAsync(std::move(conflictDurable), [&](bool result) {
              durableBaselineConflictRejected = !result;
            });
            brain.persistAuthoritativeClusterTopologyAsync(secondTopology, [&](bool result) {
              durableReplayReceipt = true;
              durableReplayDurable = result;
              Ring::exit = true;
            });
            durableReplayWasInline = durableReplayReceipt;
          });
          releaseSecond = true;
        }
        if (failureMode && firstEntered.load() && !ordinarySubmitted)
        {
          ordinarySubmitted = true;
          brain.persistLocalRuntimeStateAsync([&](bool durable) {
            ordinaryReceipt = true;
            ordinaryDurable = durable;
            Ring::exit = true;
          });
          releaseFirst = true;
        }
        if (!ordinaryReceipt || (failureMode == 0 && !durableReplayReceipt)) ring.armTick(1);
      };
      ring.armTick(1);
      ring.armDeadline(runtimePersistenceHangGuardMs);
      Ring::start();
      releaseFirst = true;

      const bool expectedDurable = failureMode == 0;
      suite.expect(!ring.timedOut && pendingSecondSubmitted == expectedDurable && ordinarySubmitted &&
                       firstTopologyReceipt && replayReceipt && ordinaryReceipt &&
                       firstTopologyDurable == expectedDurable && replayDurable == expectedDurable &&
                       ordinaryDurable == expectedDurable &&
                       (failureMode || (secondTopologyReceipt && secondTopologyDurable && durableReplayReceipt &&
                                        durableReplayDurable && !durableReplayWasInline)) && writer->drainForExec(),
                   failureMode == 0 ? "topology_snapshot_overlap_receipts_follow_fifo_success" :
                                      "topology_snapshot_overlap_failed_predecessor_fences_fifo_successor");
    }
    writer.reset();
    io->stop();
    ring.drainStoppedIO();
    io.reset();
    (void)network.shutdown();
    store.close();

    ProdigyPersistentStateStore reopened(root.path);
    ProdigyPersistentBrainSnapshot stored = {};
    String failure = {};
    const bool loaded = reopened.loadBrainSnapshot(stored, &failure);
    ProdigyPersistentBootState storedBoot = {};
    const bool bootLoaded = reopened.loadBootState(storedBoot, &failure);
    suite.expect(failureMode == 0 ?
                     loaded && bootLoaded && stored.topology == secondTopology && stored.brainPeers.empty() &&
                         storedBoot.bootstrapConfig.bootstrapPeers.empty() && durableBaselineStaleRejected &&
                         durableBaselineConflictRejected :
                     loaded && stored.topology == baselineTopology,
                 failureMode == 0 ? "topology_snapshot_overlap_ordinary_snapshot_retains_admitted_topology_and_peers" :
                                    "topology_snapshot_overlap_failed_predecessor_preserves_durable_baseline");
    reopened.close();
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
  }
}

static void testProductionUpdateProgressDefersReentrantPersistenceUntilArtifactLeaseReleases(TestSuite& suite)
{
  // The first durable receipt begins bundle progress.  Its ArtifactIO slot is
  // intentionally still retained while the callback runs; seven queued jobs
  // fill the remaining slots.  A nested snapshot must therefore be deferred
  // until this receipt returns, rather than being synchronously rejected and
  // permanently fencing the update.
  for (int nestedMode = 0; nestedMode < 3; ++nestedMode)
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "runtime_reentrant_update_worker_starts");
    if (!io) continue;

    std::atomic<bool> firstCommitEntered = false;
    std::atomic<bool> allowFirstCommit = false;
    std::atomic<bool> releaseFillers = false;
    std::atomic<uint32_t> snapshotWrites = 0, bootWrites = 0;
    auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
        [&](auto& backing, auto& request) {
          if (!request.writeSnapshot) return;
          const uint32_t write = ++snapshotWrites;
          if (write == 1)
          {
            firstCommitEntered = true;
            while (!allowFirstCommit.load())
              std::this_thread::sleep_for(std::chrono::milliseconds(1));
          }
          if (nestedMode == 1 && write == 2)
          {
            request.result.failure.assign("injected nested durable failure"_ctv);
            return;
          }
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
          {
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
            if (request.result.bootStateDurable) ++bootWrites;
          }
        });

    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
    ProdigyHostControlNetwork network;
    uint32_t fillersCompleted = 0, ticks = 0;
    bool fillersQueued = false, firstReceipt = false, firstDurable = false;
    bool noEarlyBundleSend = true, releasedFillers = false, epochInvalidated = false;
    uint32_t settledAtTick = 0;
    {
      ProdigyBrain brain(network, writer);
      brain.brainConfig.clusterUUID = 0xA5510000ULL + nestedMode;
      brain.brainConfig.bootstrapSshUser.assign("reentrant-update"_ctv);
      brain.updateSelfUseStagedBundleOnly = true;
      BrainView peer = {};
      peer.uuid = 0xA5511000ULL + nestedMode;
      peer.boottimens = 1;
      // A known but inactive peer makes a later transition observable without
      // allowing this focused persistence fixture to queue a fake socket send.
      brain.brains.insert(&peer);

      brain.persistLocalRuntimeStateAsync([&](bool durable) {
        firstReceipt = true;
        firstDurable = durable;
        if (!durable) return;
        brain.beginUpdateSelfBundle(1);
        noEarlyBundleSend = peer.wBuffer.empty() && brain.updateSelfBundleIssuedPeerKeys.empty();
        // The deferred initiation must be fenced by the same authority epoch
        // that owns the staged update, even though the original receipt was
        // durable.  This mode verifies the stale request remains fail-closed.
        if (nestedMode == 2)
        {
          brain.advanceMasterAuthorityEpoch();
          epochInvalidated = true;
        }
      });

      ring.tickAction = [&] {
        ++ticks;
        if (!fillersQueued && firstCommitEntered.load())
        {
          for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs - 1; ++index)
          {
            const bool admitted = io->submit(1,
                [&] {
                  while (!releaseFillers.load())
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                },
                [&] { ++fillersCompleted; },
                [&](std::exception_ptr) { Ring::exit = true; });
            suite.expect(admitted, "runtime_reentrant_update_fills_remaining_artifact_slots");
          }
          fillersQueued = true;
          allowFirstCommit = true;
        }
        // After the first callback returns, the fixed path can admit the
        // nested save as slot eight.  Releasing these jobs then lets it reach
        // the worker without relying on a large snapshot or a timing race.
        if (firstReceipt && fillersQueued && !releasedFillers &&
            (brain.updateSelfPersistencePending != 0 || brain.updateSelfPersistenceFailed || ticks > 20))
        {
          releasedFillers = true;
          releaseFillers = true;
        }
        const bool nestedDone = nestedMode == 1 ? brain.updateSelfPersistenceFailed :
            (nestedMode == 2 || (brain.masterAuthorityRuntimeStateDurable &&
             brain.durableMasterAuthorityRuntimeStateGeneration == brain.masterAuthorityRuntimeState.generation));
        if (fillersCompleted == ProdigyArtifactIO::maximumJobs - 1 && firstReceipt && nestedDone)
        {
          // Successful continuations are intentionally one more Ring turn
          // removed from the persistence receipt.  Keep pumping past the
          // observed state so their timer and any ready work cannot retain
          // Brain during this fixture's teardown.
          if (settledAtTick == 0) settledAtTick = ticks;
          if (ticks - settledAtTick >= 5)
          {
            Ring::exit = true;
            return;
          }
        }
        ring.armTick(1);
      };
      ring.armTick(1);
      ring.armDeadline(runtimePersistenceHangGuardMs);
      Ring::start();
      releaseFillers = true;

      suite.expect(!ring.timedOut && ticks > 1 && fillersQueued && fillersCompleted == ProdigyArtifactIO::maximumJobs - 1,
                   "runtime_reentrant_update_ring_remains_responsive_under_full_artifact_slots");
      suite.expect(firstReceipt && firstDurable && noEarlyBundleSend &&
                       brain.updateSelfState == Brain::UpdateSelfState::waitingForBundleEchos,
                   "runtime_reentrant_update_does_not_send_bundle_before_nested_receipt");
      const bool expectedFailure = nestedMode == 1;
      const bool epochStale = nestedMode == 2;
      suite.expect(brain.updateSelfPersistenceFailed == (expectedFailure || epochStale) &&
                       brain.updateSelfPersistencePending == 0,
                   "runtime_reentrant_update_fences_failed_or_stale_nested_receipt");
      suite.expect(snapshotWrites.load() == (epochStale ? 1u : 2u) &&
                       bootWrites.load() == (expectedFailure || epochStale ? 1u : 2u),
                   "runtime_reentrant_update_nested_snapshot_admission_or_stale_suppression");
      suite.expect(epochStale ? epochInvalidated && peer.wBuffer.empty() && brain.updateSelfBundleIssuedPeerKeys.empty() :
                       (expectedFailure || (brain.masterAuthorityRuntimeStateDurable &&
                        brain.durableMasterAuthorityRuntimeStateGeneration == brain.masterAuthorityRuntimeState.generation)),
                   "runtime_reentrant_update_epoch_invalidated_request_cannot_send_stale_bundle");
      brain.brains.erase(&peer);
    }
    writer.reset();
    io->stop();
    ring.drainStoppedIO();
    io.reset();
    (void)network.shutdown();
    store.close();
    persistentLocalBrainState = {};
    persistentBootState = {};
    persistedBrainSnapshot = {};
    havePersistedBrainSnapshot = false;
  }
}

static void testLocalBundleRecoveryDefersCheckpointUntilArtifactLeaseReleases(TestSuite& suite)
{
  // Bundle preparation receipts retain their request frame and bundle bytes
  // through the Ring callback. Fill every remaining job slot from that
  // receipt, then begin the local-recovery checkpoint. It must start on the
  // following Ring turn, once the preparation receipt has released its slot.
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_local_recovery_artifact_lease_worker_starts");
  if (!io) return;

  std::atomic<bool> releaseFillers = false;
  std::atomic<uint32_t> snapshotWrites = 0;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        if (!request.writeSnapshot) return;
        ++snapshotWrites;
        request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
        request.result.durable = request.result.snapshotDurable;
        if (request.result.snapshotDurable)
          request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
      });

  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  ProdigyHostControlNetwork network;
  uint32_t fillersCompleted = 0, ticks = 0;
  bool artifactReceipt = false, fillersQueued = false, recoveryStarted = false;
  bool recoveryStartedInsideArtifactReceipt = false, recoveryDurable = false;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA5512000ULL;
    brain.brainConfig.bootstrapSshUser.assign("recovery-artifact-receipt"_ctv);
    brain.weAreMaster = true;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    Machine machine = {};
    machine.uuid = 0xA5512001ULL;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(machine.uuid, Vector<String> {});

    const bool queued = io->submit(1, [] {}, [&] {
      artifactReceipt = true;
      for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs - 1; ++index)
      {
        const bool admitted = io->submit(1,
            [&] {
              while (!releaseFillers.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            },
            [&] { ++fillersCompleted; },
            [&](std::exception_ptr) { Ring::exit = true; });
        suite.expect(admitted, "runtime_local_recovery_fills_remaining_artifact_slots");
      }
      fillersQueued = true;
      const bool deferred = brain.deferUpdateSelfArtifactReceiptContinuation([&] {
        recoveryStarted = true;
        brain.prepareLocalBundleExecRecoveryAsync([&](bool durable) {
          recoveryDurable = durable;
        });
      });
      suite.expect(deferred, "runtime_local_recovery_defers_checkpoint_from_artifact_receipt");
      recoveryStartedInsideArtifactReceipt = recoveryStarted;
    }, [&](std::exception_ptr) { Ring::exit = true; });

    ring.tickAction = [&] {
      ++ticks;
      if (fillersQueued && brain.masterAuthorityPersistencePending != 0)
      {
        releaseFillers = true;
      }
      if (recoveryDurable && fillersCompleted == ProdigyArtifactIO::maximumJobs - 1)
      {
        Ring::exit = true;
        return;
      }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();
    releaseFillers = true;

    suite.expect(queued && artifactReceipt && !ring.timedOut && ticks > 1 && fillersQueued &&
                     fillersCompleted == ProdigyArtifactIO::maximumJobs - 1,
                 "runtime_local_recovery_releases_artifact_lease_before_checkpoint_admission");
    suite.expect(!recoveryStartedInsideArtifactReceipt && recoveryStarted && recoveryDurable &&
                     snapshotWrites.load() == 1 && brain.recoveringPersistedNeuronInventory,
                 "runtime_local_recovery_checkpoint_runs_after_full_artifact_receipt_returns");
    brain.persistedMachineStateUploadPlansByMachine.erase(machine.uuid);
    brain.persistedMachineInventoryUploaded.erase(machine.uuid);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

static void testBundleExecPersistsResetRuntimeCoordinator(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_exec_snapshot_writer_starts");
  if (!io) return;

  persistentLocalBrainState = {};
  persistentLocalBrainState.uuid = 0xA5514001ULL;
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io);
  ProdigyHostControlNetwork network;
  bool baselineCalled = false, baselineDurable = false;
  bool completionCalled = false, completionDurable = false;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA5514002ULL;
    brain.updateSelfState = Brain::UpdateSelfState::waitingForRelinquishEchos;
    brain.updateSelfExpectedEchos = 2;
    brain.updateSelfBundleEchos = 2;
    brain.updateSelfRelinquishEchos = 2;
    brain.updateSelfPlannedMasterPeerKey = 0xA5514005ULL;
    brain.updateSelfUseStagedBundleOnly = true;
    brain.updateSelfBundleBlob.assign("must-not-survive-final-exec-snapshot"_ctv);
    for (uint128_t peerKey : {uint128_t(0xA5514004ULL), uint128_t(0xA5514005ULL)})
    {
      brain.updateSelfBundleEchoPeerKeys.insert(peerKey);
      brain.updateSelfRelinquishEchoPeerKeys.insert(peerKey);
      brain.updateSelfFollowerBootNsByPeerKey.insert_or_assign(peerKey, 1);
      brain.updateSelfFollowerRebootedPeerKeys.insert(peerKey);
    }
    brain.updateSelfFollowerConcurrency = 1;
    brain.updateSelfTransitionIssuedPeerKeys.insert(0xA5514004ULL);
    brain.updateSelfFollowerReadyPeerKeys.insert(0xA5514004ULL);
    brain.updateSelfWorkerExpectedBundleSHA256.assign(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    for (uint128_t machineUUID : {uint128_t(0xA5514001ULL), uint128_t(0xA5514004ULL),
                                  uint128_t(0xA5514005ULL)})
    {
      ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
      witness.machineUUID = machineUUID;
      brain.updateSelfMachineRecoveryWitnesses.push_back(std::move(witness));
    }
    brain.persistLocalRuntimeStateAsync([&](bool durable) {
      baselineCalled = true;
      baselineDurable = durable;
      if (!durable)
      {
        Ring::exit = true;
        return;
      }
      brain.resetUpdateSelfState();
      suite.expect(brain.updateSelfState == Brain::UpdateSelfState::idle &&
                       brain.updateSelfExpectedEchos == 0 && brain.updateSelfBundleEchos == 0 &&
                       brain.updateSelfRelinquishEchos == 0 && brain.updateSelfMachineRecoveryWitnesses.size() == 3 &&
                       brain.updateSelfWorkerExpectedBundleSHA256.equals(
                           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv) &&
                       brain.updateSelfMachineRecoveryWitnesses[0].machineUUID == 0xA5514001ULL &&
                       brain.updateSelfMachineRecoveryWitnesses[1].machineUUID == 0xA5514004ULL &&
                       brain.updateSelfMachineRecoveryWitnesses[2].machineUUID == 0xA5514005ULL &&
                       brain.updateSelfFollowerConcurrency == 0 &&
                       brain.updateSelfTransitionIssuedPeerKeys.empty() && brain.updateSelfFollowerReadyPeerKeys.empty(),
                   "runtime_exec_snapshot_fixture_models_reset_completed_relinquish_with_retained_witness");
      brain.prepareForBundleExecAsync([&](bool finalDurable, String) {
        completionCalled = true;
        completionDurable = finalDurable;
        Ring::exit = true;
      });
    });
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();
    suite.expect(!ring.timedOut && completionCalled && completionDurable && writer->drainForExec(),
                 "runtime_exec_snapshot_and_local_projection_drain_before_exec");
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();

  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot stored = {};
  String failure = {};
  suite.expect(reopened.loadBrainSnapshot(stored, &failure) &&
                     stored.masterAuthority.runtimeState.updateSelf.state ==
                         uint8_t(Brain::UpdateSelfState::idle) &&
                     stored.masterAuthority.runtimeState.updateSelf.expectedEchos == 0 &&
                     stored.masterAuthority.runtimeState.updateSelf.bundleEchos == 0 &&
                     stored.masterAuthority.runtimeState.updateSelf.relinquishEchos == 0 &&
                     stored.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.size() == 3 &&
                     stored.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256.equals(
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv) &&
                     stored.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0].machineUUID == 0xA5514001ULL &&
                     stored.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[1].machineUUID == 0xA5514004ULL &&
                     stored.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[2].machineUUID == 0xA5514005ULL &&
                     stored.masterAuthority.runtimeState.updateSelfFollowerConcurrency == 0 &&
                     stored.masterAuthority.runtimeState.updateSelfFollowerTransitionIssuedPeerKeys.empty() &&
                     stored.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys.empty(),
                 "runtime_exec_snapshot_persists_reset_coordinator_and_retained_witness");
  reopened.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

// A former master prepares its exec with two ordered writes. Another local
// mutation can still be pending when the runtime snapshot completes; the
// writer then refuses the final local-state write synchronously. That is
// transient capacity, not a failed exec preparation.
static void testBundleExecRetriesLocalStateBackpressure(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_exec_local_backpressure_worker_starts");
  if (!io) return;

  std::atomic<bool> releaseCompeting = false;
  std::atomic<uint32_t> localWrites = 0;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        if (request.writeSnapshot)
        {
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
          return;
        }
        if (!request.writeLocalState) return;
        // Hold the competing mutation until the exec has met its refusal.
        if (localWrites.fetch_add(1) == 0)
          while (!releaseCompeting.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        request.result.durable = backing.saveLocalBrainState(request.localState, &request.result.failure);
      });
  persistentLocalBrainState = {};
  persistentLocalBrainState.uuid = 0xA5530001ULL;
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  ProdigyHostControlNetwork network;
  bool prepareCalled = false, prepareDurable = false, competingDurable = false, competingCalled = false;
  bool sawDeferral = false, retried = false;
  String prepareFailure = {};
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA5530002ULL;
    brain.prepareForBundleExecAsync([&](bool durable, String failure) {
      prepareCalled = true;
      prepareDurable = durable;
      prepareFailure = std::move(failure);
    });
    const bool competingAdmitted = writer->submitLocalBrainMutation(persistentLocalBrainState,
        [](auto&, String&) { return true; },
        [&](auto&& result) { competingCalled = true; competingDurable = result.durable; });
    suite.expect(competingAdmitted && !prepareCalled, "runtime_exec_local_backpressure_fixture_holds_competing_mutation");
    ring.tickAction = [&] {
      if (!sawDeferral && !brain.deferredPersistenceBackpressureContinuations.empty())
      {
        sawDeferral = true;
        releaseCompeting = true;
      }
      // Release the gate on any outcome so the writer drains before teardown.
      if (prepareCalled) releaseCompeting = true;
      if (sawDeferral && competingCalled && !retried)
      {
        retried = true;
        brain.retryDeferredPersistenceBackpressureContinuations();
      }
      if (prepareCalled && competingCalled) { Ring::exit = true; return; }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(runtimePersistenceHangGuardMs);
    Ring::start();
    releaseCompeting = true;
    suite.expect(!ring.timedOut && sawDeferral && retried && competingDurable && prepareCalled && prepareDurable &&
                     prepareFailure.empty() && localWrites == 2 && writer->drainForExec(),
                 "runtime_exec_local_state_backpressure_retries_instead_of_failing_exec");
  }
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

// An exec that names its approved target first checks the staged bundle's
// digest on the artifact worker. A full worker queue refuses that submission
// before it runs. Nothing re-drives a refused prepare on a former coordinator's
// own exec, so the refusal is backpressure: wait for a slot and resubmit.
static void testBundleExecDigestWaitsForArtifactSlot(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "runtime_exec_digest_slot_wait_writer_worker_starts");
  if (!io) return;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        if (request.writeSnapshot)
        {
          request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
          request.result.durable = request.result.snapshotDurable;
          if (request.result.snapshotDurable)
            request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
          return;
        }
        if (request.writeLocalState)
          request.result.durable = backing.saveLocalBrainState(request.localState, &request.result.failure);
      });
  persistentLocalBrainState = {};
  persistentLocalBrainState.uuid = 0xA5540001ULL;
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  const String savedStagedPath = prodigyStagedBundlePathOverrideStorage();
  String stagedPath = {}, stagedDigest = {}, digestFailure = {};
  stagedPath.assign(root.path);
  stagedPath.append("/prodigy.bundle.new.tar.zst"_ctv);
  const String stagedBytes = "runtime-exec-digest-slot-wait-staged-bundle"_ctv;
  const bool stagedWritten = Filesystem::openWriteAtClose(-1, stagedPath, stagedBytes) == int(stagedBytes.size()) &&
                             prodigyComputeFileSHA256Hex(stagedPath, stagedDigest, &digestFailure);
  suite.expect(stagedWritten, "runtime_exec_digest_slot_wait_fixture_stages_bundle");
  prodigySetStagedBundlePathOverride(stagedPath);
  ProdigyHostControlNetwork network;
  std::atomic<bool> release = false;
  bool prepareCalled = false, prepareDurable = false;
  String prepareFailure = {};
  uint32_t blockersDone = 0;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xA5540002ULL;
    brain.bundleExecExpectedSHA256 = stagedDigest;
    bool filled = brain.ensureArtifactIO();
    for (uint32_t index = 0; filled && index < ProdigyArtifactIO::maximumJobs; ++index)
    {
      filled = brain.artifactIO->submit(0,
          [&release] { while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1)); },
          [&blockersDone] { ++blockersDone; }, [](std::exception_ptr) {});
    }
    suite.expect(filled && brain.artifactIO->admission(0) == ProdigyArtifactIO::Admission::jobCapacity,
                 "runtime_exec_digest_slot_wait_fixture_fills_the_worker");
    brain.prepareForBundleExecAsync([&](bool durable, String failure) {
      prepareCalled = true;
      prepareDurable = durable;
      prepareFailure = std::move(failure);
    });
    suite.expect(!prepareCalled, "runtime_exec_digest_full_worker_waits_instead_of_failing");
    release = true;
    ring.tickAction = [&] {
      if (prepareCalled) { Ring::exit = true; return; }
      ring.armTick(1);
    };
    ring.armTick(1);
    ring.armDeadline(3000);
    Ring::start();
    suite.expect(!ring.timedOut && blockersDone == ProdigyArtifactIO::maximumJobs && prepareCalled &&
                     prepareDurable && prepareFailure.empty() && writer->drainForExec(),
                 "runtime_exec_digest_resubmits_once_a_worker_slot_frees");
    release = true;
    brain.stopArtifactIO();
  }
  prodigySetStagedBundlePathOverride(savedStagedPath);
  writer.reset();
  io->stop();
  ring.drainStoppedIO();
  io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

// B9-B11 measurement: what one persistent snapshot (B9), one admission
// answer (B10, the same work) and one authority transition digest (B11) cost
// on the Ring at a given cluster size. It asserts only that the state was
// captured; the timings are evidence, printed for the report.
static void measureSnapshotCaptureAtScale(TestSuite& suite, uint32_t deploymentCount, uint32_t machineCount, uint32_t containerCount,
                                          uint32_t statefulCount = 0)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  if (!io) { suite.expect(false, "snapshot_scale_worker_starts"); return; }
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io);
  ProdigyHostControlNetwork network;
  auto brainOwner = std::make_unique<ProdigyBrain>(network, writer);
  ProdigyBrain& brain = *brainOwner;
  brain.weAreMaster = true;
  brain.brainConfig.clusterUUID = 0xB9B11;
  std::vector<std::unique_ptr<Machine>> machines;
  std::vector<std::unique_ptr<ApplicationDeployment>> deployments;
  std::vector<std::unique_ptr<ContainerView>> containers;
  for (uint32_t index = 0; index < machineCount; ++index)
  {
    auto machine = std::make_unique<Machine>();
    machine->uuid = uint128_t(0xB9000000ULL + index);
    machine->private4 = 0x0A000000u + index;
    machine->state = MachineState::healthy;
    machine->runtimeReady = true;
    brain.machines.insert(machine.get());
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine.get());
    machines.push_back(std::move(machine));
  }
  for (uint32_t index = 0; index < deploymentCount; ++index)
  {
    auto deployment = std::make_unique<ApplicationDeployment>();
    deployment->plan.config.applicationID = uint16_t(0x100 + index);
    deployment->plan.config.versionID = 0x3003;
    deployment->plan.config.nLogicalCores = 1;
    deployment->plan.config.memoryMB = 256;
    deployment->plan.config.storageMB = 512;
    brain.deployments.insert_or_assign(deployment->plan.config.deploymentID(), deployment.get());
    deployments.push_back(std::move(deployment));
  }
  for (uint32_t index = 0; index < containerCount; ++index)
  {
    auto container = std::make_unique<ContainerView>();
    container->uuid = uint128_t(0xC0000000ULL + index);
    container->machine = machines[index % machineCount].get();
    container->deploymentID = deployments[index % deploymentCount]->plan.config.deploymentID();
    container->state = ContainerState::healthy;
    container->fragment = 1 + (index % 200);
    container->machine->upsertContainerIndexEntry(container->deploymentID, container.get());
    brain.containers.insert_or_assign(container->uuid, container.get());
    containers.push_back(std::move(container));
  }

  // Authority state a real cluster carries (B11): one transport enrollment
  // and fragment per machine, and statefulCount three-member serving
  // authorities, each member with its full runtime descriptor.
  brain.masterAuthorityRuntimeState.generation = 1;
  auto& authorityRoot = brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot;
  authorityRoot.authorityEpoch = 1;
  authorityRoot.keyEpoch = 1;
  authorityRoot.authorityGeneration = 1;
  std::memset(authorityRoot.root, 0x5a, sizeof(authorityRoot.root));
  bool servingValid = true;
  Vector<BrainReplicatedContainerRuntimeState> servingStates;
  for (uint32_t index = 0; index < machineCount; ++index)
  {
    ProdigyTransportCredentialEnrollment enrollment = {};
    enrollment.operationUUID = uint128_t(0xE0000000ULL + index);
    enrollment.nodeUUID = machines[index]->uuid;
    enrollment.clusterUUID = brain.brainConfig.clusterUUID;
    enrollment.authorityEpoch = 1;
    enrollment.keyEpoch = 1;
    enrollment.authorityGeneration = 1;
    enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
    brain.masterAuthorityRuntimeState.transportCredentialEnrollments.push_back(enrollment);
    ProdigyMachineFragmentAssignment fragment = {};
    fragment.machineUUID = machines[index]->uuid;
    fragment.fragment = 1 + index;
    brain.masterAuthorityRuntimeState.machineFragmentAssignments.push_back(fragment);
  }
  for (uint32_t authorityIndex = 0; authorityIndex < statefulCount && servingValid; ++authorityIndex)
  {
    BrainReplicatedContainerRuntimeState base = {};
    servingValid = brain.captureReplicatedContainerRuntimeState(containers[authorityIndex].get(), base);
    base.plan.config.applicationID = uint16_t(0x4000 + authorityIndex);
    base.plan.config.type = ApplicationType::stateful;
    base.plan.isStateful = true;
    base.plan.shardGroup = 0;
    base.plan.statefulMeshRoles.client = 0x700001;
    base.plan.statefulTopology.shardGroup = 0;
    base.plan.statefulTopology.topologyEpoch = 23;
    base.plan.statefulTopology.sourceEpoch = 23;
    base.plan.statefulTopology.targetEpoch = 23;
    base.plan.statefulTopology.servingMode = StatefulTopologyServingMode::serve;
    for (uint64_t service = 1; service <= 16; ++service)
    {
      SubscriptionPairing pairing = {};
      pairing.secret = service + 0x1000;
      pairing.address = service + 0x2000;
      pairing.service = service + 0x3000;
      pairing.port = uint16_t(4000 + service);
      base.plan.subscriptionPairings.insert(service, pairing);
    }
    ProdigyStatefulServingAuthority authority = {};
    authority.deploymentID = base.plan.config.deploymentID();
    authority.applicationID = base.plan.config.applicationID;
    authority.operationID = 0x901239 + authorityIndex;
    authority.revision = brain.masterAuthorityRuntimeState.generation;
    authority.phase = StatefulWorkerTopologyUpgradePhase::none;
    authority.sourceEpoch = 23;
    authority.targetEpoch = 23;
    authority.targetConfig = base.plan.config;
    for (uint32_t member = 0; member < 3; ++member)
    {
      BrainReplicatedContainerRuntimeState state = base;
      state.machineUUID = machines[(authorityIndex + member) % machineCount]->uuid;
      state.plan.uuid = uint128_t(0xD0000000ULL) + authorityIndex * 4 + member;
      if (member == 0)
        state.plan.advertisements.emplace(state.plan.statefulMeshRoles.client,
            Advertisement(state.plan.statefulMeshRoles.client, ContainerState::healthy, ContainerState::destroying, 1));
      ProdigyStatefulServingAuthorityMember entry = {};
      entry.containerUUID = state.plan.uuid;
      entry.machineUUID = state.machineUUID;
      entry.shardGroup = 0;
      entry.advertiseClient = member == 0;
      servingValid = servingValid && prodigyStatefulServingRuntimeDigest(state, entry.planSHA256);
      authority.members.push_back(std::move(entry));
      servingStates.push_back(std::move(state));
    }
    brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(std::move(authority));
  }

  brain.statefulServingRuntimeStates = std::move(servingStates);
  constexpr uint32_t samples = 30;
  std::vector<int64_t> snapshotUs, buildUs, packageUs, plansUs, transitionUs;
  std::vector<int64_t> copyUs, encodeUs, hashUs;
  uint64_t retained = 0, capturedContainers = 0, plans = 0, transitionBytes = 0;
  bool ok = true;
  for (uint32_t sample = 0; sample < samples; ++sample)
  {
    auto began = std::chrono::steady_clock::now();
    {
      auto snapshot = brain.buildPersistentBrainSnapshot();
      prodigyDeriveBrainPeersFromSnapshot(snapshot.brainPeers, snapshot);
      buildUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
      capturedContainers = snapshot.masterAuthority.containerRuntimeStates.size();
      plans = snapshot.masterAuthority.deploymentPlans.size();
      ok = ok && ProdigyPersistentStateWriter::detach(snapshot);
      retained = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
    }
    snapshotUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
    began = std::chrono::steady_clock::now();
    {
      ProdigyPersistentMasterAuthorityPackage package = {};
      brain.capturePersistentMasterAuthorityPackage(package);
      ok = ok && &package.servingRuntimeStates.get() == &brain.statefulServingRuntimeStates.get();
    }
    packageUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
    began = std::chrono::steady_clock::now();
    {
      bytell_hash_map<uint64_t, DeploymentPlan> deploymentPlans = {};
      brain.captureAuthoritativeDeploymentPlans(deploymentPlans);
    }
    plansUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
    began = std::chrono::steady_clock::now();
    {
      String serialized = {}, digest = {};
      const bool projected = brain.serializeCurrentMasterAuthorityTransition(serialized, digest);
      transitionBytes = serialized.size();
      transitionUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());

      // Time the previous deep-copy, encode and hash steps on the same input.
      // Validation remains in transitionUs, so the split is diagnostic only.
      const auto copyAt = std::chrono::steady_clock::now();
      ProdigyMasterAuthorityStateTransition reference;
      reference.runtimeState = brain.masterAuthorityRuntimeState;
      reference.servingRuntimeStates = brain.statefulServingRuntimeStates.get();
      reference.version = brain.transportCredentialLifecycleOperationsPresent() ? 9 :
          brain.internalTransportAEGISRequired() ? 5 : reference.runtimeState.statefulServingAuthorities.empty() ? 1 : 2;
      reference.runtimeState.updateSelf = Brain::projectUpdateSelfRecoveryWitness(reference.runtimeState.updateSelf);
      reference.runtimeState.updateSelfFollowerConcurrency = 0;
      reference.runtimeState.updateSelfFollowerTransitionIssuedPeerKeys.clear();
      reference.runtimeState.updateSelfFollowerReadyPeerKeys.clear();
      Brain::ownBrainConfig(brain.brainConfig, reference.brainConfig);
      const auto encodeAt = std::chrono::steady_clock::now();
      String expected, expectedDigest;
      BitseryEngine::serialize(expected, reference);
      const auto hashAt = std::chrono::steady_clock::now();
      const bool hashed = prodigyComputeSHA256Hex(expected, expectedDigest);
      const auto finished = std::chrono::steady_clock::now();
      copyUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(encodeAt - copyAt).count());
      encodeUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(hashAt - encodeAt).count());
      hashUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(finished - hashAt).count());
      ok = ok && projected && hashed && serialized.equals(expected) && digest.equals(expectedDigest);
    }
  }
  // The whole Ring-side persist call (build, accounting, admission and
  // hand-off to the writer), one durable write at a time.
  std::vector<int64_t> persistUs;
  uint32_t durableWrites = 0;
  bool inFlight = false, persistOK = true;
  ring.tickAction = [&] {
    if (!inFlight)
    {
      if (persistUs.size() == 10) { Ring::exit = true; return; }
      inFlight = true;
      const auto began = std::chrono::steady_clock::now();
      brain.persistLocalRuntimeStateAsync([&](bool durable) {
        persistOK = persistOK && durable;
        ++durableWrites;
        inFlight = false;
      });
      persistUs.push_back(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
    }
    ring.armTick(1);
  };
  ring.armTick(1);
  ring.armDeadline(120'000);
  Ring::start();
  Ring::exit = false;
  ring.tickAction = {};
  ok = ok && persistOK && durableWrites == 10 && !ring.timedOut;
  auto percentile = [](std::vector<int64_t> values, uint32_t rank) {
    std::sort(values.begin(), values.end());
    return values[std::min<size_t>(values.size() - 1, (values.size() * rank + 99) / 100 - 1)];
  };
  std::printf("TRANSITION_SPLIT stateful=%u samples=%u copyP95Us=%lld encodeP95Us=%lld hashP95Us=%lld\n",
              statefulCount, samples, (long long)percentile(copyUs, 95),
              (long long)percentile(encodeUs, 95), (long long)percentile(hashUs, 95));
  std::printf("SNAPSHOT_SCALE persistP50Us=%lld persistP95Us=%lld stateful=%u servingValid=%d enrollments=%u deployments=%u machines=%u containers=%u capturedContainers=%llu plans=%llu retainedBytes=%llu "
              "snapshotP50Us=%lld snapshotP95Us=%lld snapshotMaxUs=%lld buildP95Us=%lld authorityPackageP95Us=%lld deploymentPlansP95Us=%lld transitionBytes=%llu transitionP50Us=%lld transitionP95Us=%lld transitionMaxUs=%lld\n",
              (long long)percentile(persistUs, 50), (long long)percentile(persistUs, 95), statefulCount, int(servingValid), machineCount, deploymentCount, machineCount, containerCount, (unsigned long long)capturedContainers, (unsigned long long)plans,
              (unsigned long long)retained, (long long)percentile(snapshotUs, 50), (long long)percentile(snapshotUs, 95),
              (long long)percentile(snapshotUs, 100), (long long)percentile(buildUs, 95), (long long)percentile(packageUs, 95), (long long)percentile(plansUs, 95), (unsigned long long)transitionBytes, (long long)percentile(transitionUs, 50),
              (long long)percentile(transitionUs, 95), (long long)percentile(transitionUs, 100));
  std::fflush(stdout);
  suite.expect(ok && servingValid && plans == deploymentCount && capturedContainers == containerCount,
               "snapshot_scale_captures_every_deployment_and_container");
  for (auto& container : containers)
  {
    container->machine->removeContainerIndexEntry(container->deploymentID, container.get());
    brain.containers.erase(container->uuid);
  }
  brain.deployments.clear();
  for (auto& machine : machines)
  {
    brain.machinesByUUID.erase(machine->uuid);
    brain.machines.erase(machine.get());
  }
  brainOwner.reset();
  writer.reset(); io->stop(); ring.drainStoppedIO(); io.reset();
  (void)network.shutdown();
  store.close();
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

static void testAuthenticatedStateUploadInventoryDiagnostics(TestSuite& suite)
{
  PersistenceRing ring;
  ProdigyHostControlNetwork network;
  ProdigyBrain brain(network, {});
  brain.weAreMaster = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  Machine machine = {};
  machine.uuid = 0xa5513001ULL;
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  brain.persistedMachineInventoryUploaded.insert(machine.uuid);
  brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(machine.uuid, Vector<String> {});

  Vector<String> bootstraps = {};
  String diagnostic = {};
  const bool matchingEmptyInventory =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(matchingEmptyInventory && bootstraps.empty() && diagnostic.empty(),
               "runtime_stateupload_inventory_matching_empty_inventory_is_accepted");

  ApplicationDeployment deployment = {};
  deployment.plan.config.applicationID = 0xa551;
  deployment.plan.config.versionID = 0x3003;
  deployment.plan.hasApiCredentialPolicy = true;
  deployment.plan.apiCredentialPolicy.applicationID = deployment.plan.config.applicationID;
  const uint64_t deploymentID = deployment.plan.config.deploymentID();
  brain.deployments.insert_or_assign(deploymentID, &deployment);
  ContainerView unmatched = {};
  unmatched.uuid = 0xa5513002ULL;
  unmatched.machine = &machine;
  unmatched.deploymentID = deploymentID;
  unmatched.state = ContainerState::scheduled;
  unmatched.fragment = 1;
  machine.upsertContainerIndexEntry(unmatched.deploymentID, &unmatched);
  brain.containers.insert_or_assign(unmatched.uuid, &unmatched);

  const bool canonicalMismatchAccepted =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(!canonicalMismatchAccepted && bootstraps.empty() &&
                   std::strstr(diagnostic.c_str(), "machine=0xa5513001") != nullptr &&
                   std::strstr(diagnostic.c_str(), "container=0xa5513002") != nullptr &&
                   std::strstr(diagnostic.c_str(), "category=authenticated-upload-set-mismatch") != nullptr &&
                   std::strstr(diagnostic.c_str(), "canonical=1") != nullptr &&
                   std::strstr(diagnostic.c_str(), "uploaded=0") != nullptr,
               "runtime_stateupload_inventory_canonical_authenticated_mismatch_is_diagnostic");

  bool completionCalled = false, completionDurable = true;
  brain.prepareLocalBundleExecRecoveryAsync([&](bool durable) {
    completionCalled = true;
    completionDurable = durable;
  });
  suite.expect(completionCalled && !completionDurable && brain.updateSelfMachineRecoveryWitnesses.empty() &&
                   std::strstr(brain.updateSelfWorkerFailure.c_str(), "machine container ownership needs a fresh authenticated stateUpload for bundle exec") != nullptr &&
                   std::strstr(brain.updateSelfWorkerFailure.c_str(), "machine=0xa5513001") != nullptr &&
                   std::strstr(brain.updateSelfWorkerFailure.c_str(), "category=authenticated-upload-set-mismatch") != nullptr,
               "runtime_stateupload_inventory_bundle_recovery_forwards_reason_without_checkpoint");

  // Reproduce a reservation that has never acquired a runtime fragment.
  // Diagnostics must explain the blocker without exempting it from admission.
  unmatched.state = ContainerState::planned;
  unmatched.fragment = 0;
  const bool plannedAccepted =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(!plannedAccepted && bootstraps.empty() &&
                   std::strstr(diagnostic.c_str(), "machine=0xa5513001") != nullptr &&
                   std::strstr(diagnostic.c_str(), "container=0xa5513002") != nullptr &&
                   std::strstr(diagnostic.c_str(), "category=canonical-planner-reservation-unlaunched") != nullptr,
               "runtime_stateupload_inventory_planner_reservation_is_diagnostic_and_fail_closed");
  unmatched.state = ContainerState::scheduled;
  unmatched.fragment = 1;

  ContainerPlan uploadedPlan = {};
  uploadedPlan.uuid = unmatched.uuid;
  uploadedPlan.config = deployment.plan.config;
  uploadedPlan.state = ContainerState::scheduled;
  uploadedPlan.fragment = 1;
  String uploadedPlanBytes = {};
  BitseryEngine::serialize(uploadedPlanBytes, uploadedPlan);
  brain.persistedMachineStateUploadPlansByMachine[machine.uuid] = {uploadedPlanBytes};
  const bool matchingRuntimeAccepted =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(matchingRuntimeAccepted && bootstraps.size() == 1 && diagnostic.empty(),
               "runtime_stateupload_inventory_exact_authenticated_runtime_still_accepted");

  brain.persistedMachineStateUploadPlansByMachine[machine.uuid] = {uploadedPlanBytes, uploadedPlanBytes};
  const bool duplicateAccepted =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(!duplicateAccepted && bootstraps.empty() &&
                   std::strstr(diagnostic.c_str(), "category=authenticated-upload-duplicate") != nullptr,
               "runtime_stateupload_inventory_duplicate_rejection_discards_partial_witness");

  uploadedPlan.uuid = 0xa5513006ULL;
  uploadedPlanBytes.clear();
  BitseryEngine::serialize(uploadedPlanBytes, uploadedPlan);
  brain.persistedMachineStateUploadPlansByMachine[machine.uuid] = {uploadedPlanBytes};
  const bool unknownAccepted =
      brain.collectAuthenticatedNeuronStateUploadBootstraps(&machine, bootstraps, &diagnostic);
  suite.expect(!unknownAccepted && bootstraps.empty() &&
                   std::strstr(diagnostic.c_str(), "category=authenticated-upload-not-canonical") != nullptr,
               "runtime_stateupload_inventory_unknown_uuid_remains_rejected");

  brain.containers.erase(unmatched.uuid);
  machine.removeContainerIndexEntry(unmatched.deploymentID, &unmatched);
  brain.deployments.erase(deploymentID);
  brain.persistedMachineStateUploadPlansByMachine.erase(machine.uuid);
  brain.persistedMachineInventoryUploaded.erase(machine.uuid);
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  (void)network.shutdown();
}

static void testVolatileStatelessPlannerReservationRecoveryBarrier(TestSuite& suite)
{
  PersistenceRing ring;
  ProdigyHostControlNetwork network;
  ProdigyBrain brain(network, {});
  brain.weAreMaster = true;
  brain.ignited = true;
  brain.recoveringPersistedNeuronInventory = true;
  brain.persistedMachineInventoryEnumerated = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;

  ApplicationDeployment deployment = {};
  deployment.plan.config.applicationID = 0xa552;
  deployment.plan.config.versionID = 0x3004;
  const uint64_t deploymentID = deployment.plan.config.deploymentID();
  brain.deploymentPlans.insert_or_assign(deploymentID, deployment.plan);
  brain.deployments.insert_or_assign(deploymentID, &deployment);

  Machine machine = {};
  machine.uuid = 0xa5523001ULL;
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;
  machine.neuron.fd = 1;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 1;
  machine.neuron.connected = true;
  machine.neuron.ioGeneration = 7;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  brain.persistedMachineInventoryUploaded.insert(machine.uuid);
  // A current report from every live Machine is required. The extra Machines
  // make a duplicate or wrong-owner UUID unambiguously unsafe.
  Machine wrongMachine = {};
  wrongMachine.uuid = 0xa5523003ULL;
  wrongMachine.state = MachineState::healthy;
  wrongMachine.runtimeReady = true;
  wrongMachine.neuron.fd = 1;
  wrongMachine.neuron.isFixedFile = true;
  wrongMachine.neuron.fslot = 2;
  wrongMachine.neuron.connected = true;
  wrongMachine.neuron.ioGeneration = 8;
  Machine thirdMachine = {};
  thirdMachine.uuid = 0xa5523004ULL;
  thirdMachine.state = MachineState::healthy;
  thirdMachine.runtimeReady = true;
  thirdMachine.neuron.fd = 1;
  thirdMachine.neuron.isFixedFile = true;
  thirdMachine.neuron.fslot = 3;
  thirdMachine.neuron.connected = true;
  thirdMachine.neuron.ioGeneration = 9;
  brain.machines.insert(&wrongMachine);
  brain.machines.insert(&thirdMachine);
  brain.machinesByUUID.insert_or_assign(wrongMachine.uuid, &wrongMachine);
  brain.machinesByUUID.insert_or_assign(thirdMachine.uuid, &thirdMachine);
  brain.persistedMachineInventoryUploaded.insert(wrongMachine.uuid);
  brain.persistedMachineInventoryUploaded.insert(thirdMachine.uuid);
  ProdigyBrain::ContainerRetirementInventory inventory = {};
  inventory.authorityEpoch = brain.masterAuthorityEpoch;
  inventory.ioGeneration = machine.neuron.ioGeneration;
  brain.containerRetirementInventoryByMachine.insert_or_assign(machine.uuid, inventory);
  inventory.ioGeneration = wrongMachine.neuron.ioGeneration;
  brain.containerRetirementInventoryByMachine.insert_or_assign(wrongMachine.uuid, inventory);
  inventory.ioGeneration = thirdMachine.neuron.ioGeneration;
  brain.containerRetirementInventoryByMachine.insert_or_assign(thirdMachine.uuid, inventory);

  BrainReplicatedContainerRuntimeState reservation = {};
  reservation.machineUUID = machine.uuid;
  reservation.plan.uuid = 0xa5523002ULL;
  reservation.plan.config = deployment.plan.config;
  reservation.plan.state = ContainerState::planned;
  reservation.plan.fragment = 0;
  reservation.plan.runtimeReady = false;
  suite.expect(brain.isVolatileStatelessPlannerReservation(reservation) &&
                   brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_volatile_stateless_planner_reservation_requires_current_fleet_absence");

  ContainerView conflictingCanonical = {};
  brain.containers.insert_or_assign(reservation.plan.uuid, &conflictingCanonical);
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_absent_report_cannot_discard_conflicting_canonical_owner");
  brain.containers.erase(reservation.plan.uuid);
  thirdMachine.state = MachineState::hardwareFailure;
  brain.persistedMachineInventoryUploaded.erase(thirdMachine.uuid);
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_failed_machine_does_not_exempt_missing_inventory");
  thirdMachine.state = MachineState::healthy;
  brain.persistedMachineInventoryUploaded.insert(thirdMachine.uuid);

  BrainReplicatedContainerRuntimeState statefulReservation = reservation;
  statefulReservation.plan.isStateful = true;
  BrainReplicatedContainerRuntimeState scheduledReservation = reservation;
  scheduledReservation.plan.state = ContainerState::scheduled;
  scheduledReservation.plan.fragment = 1;
  BrainReplicatedContainerRuntimeState hostReservation = reservation;
  hostReservation.plan.useHostNetworkNamespace = true;
  suite.expect(!brain.isVolatileStatelessPlannerReservation(statefulReservation) &&
                   !brain.isVolatileStatelessPlannerReservation(scheduledReservation) &&
                   !brain.isVolatileStatelessPlannerReservation(hostReservation),
               "runtime_recovery_stateful_scheduled_and_host_plans_remain_normal_pending_runtime");

  BrainReplicatedContainerRuntimeState wrongBlobReservation = reservation;
  wrongBlobReservation.plan.config.containerBlobBytes = 1;
  suite.expect(!brain.isVolatileStatelessPlannerReservation(wrongBlobReservation) &&
                   brain.applyReplicatedContainerRuntimeStateNow(wrongBlobReservation) ==
                       ProdigyBrain::ReplicatedContainerRuntimeStateApplyResult::deferred &&
                   !brain.containers.contains(wrongBlobReservation.plan.uuid),
               "runtime_recovery_malformed_legacy_blob_identity_remains_deferred_without_materialization");
  suite.expect(brain.applyReplicatedContainerRuntimeStateNow(hostReservation) ==
                       ProdigyBrain::ReplicatedContainerRuntimeStateApplyResult::deferred &&
                   !brain.containers.contains(reservation.plan.uuid),
               "runtime_recovery_malformed_legacy_host_rows_remain_deferred_without_materialization");

  brain.pendingReplicatedContainerRuntimeStates[deploymentID] = {reservation};
  brain.applyPendingReplicatedContainerRuntimeStates(deploymentID);
  suite.expect(!brain.pendingReplicatedContainerRuntimeStates.contains(deploymentID) &&
                   !brain.containers.contains(reservation.plan.uuid),
               "runtime_recovery_absent_legacy_reservation_is_dropped_without_materializing_container");

  brain.persistedMachineInventoryUploaded.erase(machine.uuid);
  suite.expect(brain.applyReplicatedContainerRuntimeStateNow(reservation) ==
                       ProdigyBrain::ReplicatedContainerRuntimeStateApplyResult::deferred &&
                   !brain.containers.contains(reservation.plan.uuid),
               "runtime_recovery_volatile_stateless_planner_reservation_waits_for_missing_machine_inventory");
  brain.persistedMachineInventoryUploaded.insert(machine.uuid);
  brain.containerRetirementInventoryByMachine[machine.uuid].ioGeneration = machine.neuron.ioGeneration - 1;
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_volatile_stateless_planner_reservation_waits_for_current_control_generation");
  brain.containerRetirementInventoryByMachine[machine.uuid].ioGeneration = machine.neuron.ioGeneration;

  brain.containerRetirementInventoryByMachine[wrongMachine.uuid].present.insert(reservation.plan.uuid);
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_wrong_machine_uuid_report_remains_closed");
  brain.containerRetirementInventoryByMachine[wrongMachine.uuid].present.erase(reservation.plan.uuid);

  brain.containerRetirementInventoryByMachine[machine.uuid].present.insert(reservation.plan.uuid);
  ContainerView actual = {};
  actual.uuid = reservation.plan.uuid;
  actual.machine = &machine;
  actual.deploymentID = deploymentID;
  actual.fragment = 1;
  actual.state = ContainerState::scheduled;
  brain.containers.insert_or_assign(actual.uuid, &actual);
  machine.upsertContainerIndexEntry(deploymentID, &actual);
  deployment.containers.insert(&actual);
  suite.expect(brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_volatile_stateless_planner_reservation_accepts_exact_authenticated_adoption");

  brain.containerRetirementInventoryByMachine[thirdMachine.uuid].present.insert(reservation.plan.uuid);
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_multiple_machine_uuid_reports_remain_closed");
  brain.containerRetirementInventoryByMachine[thirdMachine.uuid].present.erase(reservation.plan.uuid);

  brain.pendingReplicatedContainerRuntimeStates[deploymentID] = {reservation};
  brain.applyPendingReplicatedContainerRuntimeStates(deploymentID);
  suite.expect(!brain.pendingReplicatedContainerRuntimeStates.contains(deploymentID) &&
                   brain.containers.at(actual.uuid) == &actual &&
                   actual.state == ContainerState::scheduled,
               "runtime_recovery_present_legacy_reservation_keeps_authenticated_actual_unchanged");

  actual.fragment = 0;
  suite.expect(!brain.volatileStatelessPlannerReservationInventoryCurrent(reservation),
               "runtime_recovery_volatile_stateless_planner_reservation_rejects_unlaunched_present_conflict");
  actual.fragment = 1;
  brain.pendingReplicatedContainerRuntimeStates[deploymentID] = {reservation};
  suite.expect(brain.replayRestoredContainerInventory(),
               "runtime_recovery_only_volatile_reservation_does_not_block_actual_inventory_replay");
  brain.pendingReplicatedContainerRuntimeStates[deploymentID].push_back(scheduledReservation);
  suite.expect(!brain.pendingReplicatedContainerRuntimeStatesContainOnlyVolatileStatelessPlannerReservations(),
               "runtime_recovery_stateful_or_scheduled_pending_runtime_keeps_replay_barrier_closed");
  suite.expect(!brain.replayRestoredContainerInventory(),
               "runtime_recovery_normal_pending_runtime_blocks_actual_inventory_replay");

  brain.pendingReplicatedContainerRuntimeStates.erase(deploymentID);
  brain.persistedMachineInventoryUploaded.erase(thirdMachine.uuid);
  String blocker = {};
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&blocker) && !blocker.empty(),
               "runtime_recovery_finalization_remains_closed_without_current_machine_inventory");
  brain.persistedMachineInventoryUploaded.insert(thirdMachine.uuid);
  deployment.containers.erase(&actual);
  machine.removeContainerIndexEntry(deploymentID, &actual);
  brain.containers.erase(actual.uuid);
  brain.containerRetirementInventoryByMachine.erase(machine.uuid);
  brain.containerRetirementInventoryByMachine.erase(wrongMachine.uuid);
  brain.containerRetirementInventoryByMachine.erase(thirdMachine.uuid);
  brain.persistedMachineInventoryUploaded.erase(machine.uuid);
  brain.persistedMachineInventoryUploaded.erase(wrongMachine.uuid);
  brain.persistedMachineInventoryUploaded.erase(thirdMachine.uuid);
  brain.machinesByUUID.erase(machine.uuid);
  brain.machinesByUUID.erase(wrongMachine.uuid);
  brain.machinesByUUID.erase(thirdMachine.uuid);
  brain.machines.erase(&machine);
  brain.machines.erase(&wrongMachine);
  brain.machines.erase(&thirdMachine);
  brain.deployments.erase(deploymentID);
  brain.deploymentPlans.erase(deploymentID);
  machine.neuron.fd = -1;
  wrongMachine.neuron.fd = -1;
  thirdMachine.neuron.fd = -1;
  (void)network.shutdown();
}

static void testFollowerMetricIngestionTrimsBeforePersistence(TestSuite& suite)
{
  PersistenceRing ring;
  ProdigyHostControlNetwork network;
  class Follower final : public ProdigyBrain {
  public:
    uint32_t receipts = 0;
    size_t capturedSamples = 0;
    explicit Follower(ProdigyHostControlNetwork& network) : ProdigyBrain(network, {}) {}
    void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
    {
      ++receipts;
      capturedSamples = metrics.captureSnapshot()->sampleCount();
      if (completion) completion(true);
    }
  } brain(network);
  brain.weAreMaster = false;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  brain.metrics.record(7, 0xABC, 1, nowMs - BrainBase::metricRetentionMs - 60'000, 1);
  brain.metrics.record(7, 0xABC, 1, nowMs - 1'000, 2);
  brain.recordContainerMetric(7, 0xABC, 1, nowMs, 3);
  suite.expect(brain.deployments.empty() && brain.receipts == 1 && brain.capturedSamples == 2,
               "follower_metric_ingestion_expires_history_before_snapshot_without_autoscaling");
  suite.expect(brain.metrics.series.at(7).at(0xABC).at(1).size() == 2 &&
                   brain.metrics.fleetSeries.at(7).at(1).size() == 2,
               "follower_metric_retention_preserves_recent_instance_and_fleet_samples");
}

static void testLargeMetricHistoryUsesImmutableAsyncCapture(TestSuite& suite)
{
  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "metric_capture_worker_starts");
  if (!io) return;
  constexpr uint32_t seriesCount = 128, perSeries = 12'500;
  constexpr uint64_t sampleCount = uint64_t(seriesCount) * perSeries;
  const auto ringThread = std::this_thread::get_id();
  std::atomic<bool> entered = false, release = false;
  bool workerThread = false;
  auto writer = std::make_shared<ProdigyPersistentStateWriter>(store, *io,
      [&](auto& backing, auto& request) {
        workerThread = std::this_thread::get_id() != ringThread;
        entered = true;
        while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        request.result.snapshotDurable = backing.saveBrainSnapshot(request.snapshot, &request.result.failure);
        request.result.durable = request.result.snapshotDurable;
        if (request.result.snapshotDurable)
          request.result.bootStateDurable = backing.saveBootState(request.bootState, &request.result.failure);
      });
  persistentLocalBrainState = {};
  persistentBootState = {};
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
  ProdigyHostControlNetwork network;
  Vector<int64_t> captures, controls;
  uint32_t receipts = 0, heldTicks = 0;
  bool durable = false, allDeferred = true, allAdmissible = true;
  {
    ProdigyBrain brain(network, writer);
    brain.brainConfig.clusterUUID = 0xCA9701;
    for (uint64_t key = 1; key <= seriesCount; ++key)
      for (uint32_t i = 0; i < perSeries; ++i)
        brain.metrics.record(7, 0xABC, key, i, i);

    int64_t lastTick = 0;
    ring.tickAction = [&] {
      const auto now = std::chrono::steady_clock::now();
      const int64_t current = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count();
      if (lastTick) controls.push_back(current - lastTick);
      lastTick = current;
      if (captures.size() < 30)
      {
        {
          auto snapshot = brain.buildPersistentBrainSnapshot();
          const auto frozen = snapshot.metricCapture;
          auto copy = snapshot;
          allDeferred = allDeferred && frozen && frozen->sampleCount() == sampleCount &&
              copy.metricSamples.empty() && copy.metricCapture == frozen;
          allAdmissible = allAdmissible && ProdigyPersistentStateWriter::detach(copy) &&
              ProdigyPersistentStateWriter::retainedBytesFor(copy) > 0;
        }
        captures.push_back(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - now).count());
        ring.armTick(1);
        return;
      }
      if (!receipts && heldTicks == 0)
      {
        brain.persistLocalRuntimeStateAsync([&](bool result) {
          ++receipts;
          durable = result;
          Ring::exit = true;
        });
        suite.expect(receipts == 0, "metric_capture_no_inline_durable_ack");
        // An admitted snapshot must retain its exact samples through mutation,
        // expiry and destruction of all current live series.
        brain.metrics.record(7, 0xABC, 1, perSeries, -1);
        brain.metrics.trimRetention(perSeries + 1, 0);
        brain.metrics.clear();
        brain.metrics.record(9, 0xDEF, 2, 1, -2);
      }
      if (++heldTicks == 30) release = true;
      ring.armTick(5);
    };
    ring.armTick(1); ring.armDeadline(10'000);
    Ring::start();
    release = true;
    suite.expect(!ring.timedOut && captures.size() == 30 && controls.size() >= 30 &&
                     entered && workerThread && heldTicks >= 30 && receipts == 1 && durable && writer->drainForExec(),
                 "metric_capture_background_commit_progress_and_exact_receipt");
    suite.expect(allDeferred, "metric_capture_does_not_flatten_or_copy_history_on_ring");
    suite.expect(allAdmissible, "metric_capture_accounts_retained_graph_and_worker_encoding");
    auto sorted = captures;
    std::sort(sorted.begin(), sorted.end());
    const int64_t captureP95 = sorted.size() == 30 ? sorted[28] : INT64_MAX;
    suite.expect(captureP95 < 10'000, "metric_capture_submission_p95_under_10ms");
    auto controlSorted = controls;
    std::sort(controlSorted.begin(), controlSorted.end());
    const int64_t controlP95 = controlSorted.empty() ? INT64_MAX : controlSorted[(controlSorted.size() * 95 + 99) / 100 - 1];
    suite.expect(controlP95 < 10'000, "metric_capture_control_p95_under_10ms");
    std::printf("METRIC_CAPTURE samples=%llu captureP95Us=%lld controlP95Us=%lld captureUs=",
                (unsigned long long)sampleCount, (long long)captureP95, (long long)controlP95);
    for (auto us : captures) std::printf("%lld,", (long long)us);
    std::printf(" controlUs=");
    for (auto us : controls) std::printf("%lld,", (long long)us);
    std::printf("\n");
  }
  writer.reset(); io->stop(); ring.drainStoppedIO(); io.reset();
  (void)network.shutdown(); store.close();
  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot decoded;
  String failure;
  bool correct = reopened.loadBrainSnapshot(decoded, &failure) &&
      decoded.brainConfig.clusterUUID == 0xCA9701 && decoded.metricSamples.size() == sampleCount;
  std::array<uint32_t, seriesCount> counts = {};
  for (const auto& sample : decoded.metricSamples)
  {
    const bool valid = sample.deploymentID == 7 && sample.containerUUID == 0xABC &&
        sample.metricKey >= 1 && sample.metricKey <= seriesCount && sample.ms >= 0 &&
        sample.ms < perSeries && sample.value == float(sample.ms);
    correct = correct && valid;
    if (valid)
    {
      correct = correct && uint32_t(sample.ms) == counts[sample.metricKey - 1];
      ++counts[sample.metricKey - 1];
    }
  }
  for (auto count : counts) correct = correct && count == perSeries;
  suite.expect(correct, "metric_capture_reopens_exact_generation_after_live_mutation");
  reopened.close();
  persistedBrainSnapshot = {};
  havePersistedBrainSnapshot = false;
}

static void testMetricCheckpointPersistence(TestSuite& suite)
{
  ScopedPersistentRoot root;
  auto sorted = [](Vector<ProdigyMetricSample> samples) {
    std::sort(samples.begin(), samples.end(), [](const auto& left, const auto& right) {
      return std::tie(left.deploymentID, left.containerUUID, left.metricKey, left.ms, left.value) <
             std::tie(right.deploymentID, right.containerUUID, right.metricKey, right.ms, right.value);
    });
    return samples;
  };
  auto save = [&](ProdigyPersistentStateStore& store, MetricsStore& metrics, uint128_t clusterUUID) {
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID = clusterUUID;
    snapshot.metricCapture = metrics.captureSnapshot();
    String failure = {};
    return store.saveBrainSnapshot(snapshot, &failure);
  };
  auto recovered = [&](ProdigyPersistentStateStore& store, uint128_t clusterUUID,
                       const Vector<ProdigyMetricSample>& expected) {
    ProdigyPersistentBrainSnapshot snapshot = {};
    String failure = {};
    return store.loadBrainSnapshot(snapshot, &failure) &&
        snapshot.brainConfig.clusterUUID == clusterUUID && sorted(snapshot.metricSamples) == sorted(expected);
  };

  MetricsStore metrics;
  ProdigyPersistentStateStore store(root.path);
  Vector<ProdigyMetricSample> expected = {};
  suite.expect(save(store, metrics, 0xC001) && recovered(store, 0xC001, expected),
               "metric_checkpoint_empty_snapshot_round_trips");

  // New series and repeated timestamps exercise an append cursor boundary
  // which cannot be represented by timestamp alone.
  metrics.record(7, 0xA, 1, 100, 1);
  metrics.record(7, 0xA, 1, 100, 2);
  metrics.record(7, 0xA, 1, 101, 3);
  metrics.record(7, 0xB, 2, 100, 4);
  metrics.exportSamples(expected);
  suite.expect(save(store, metrics, 0xC002) && recovered(store, 0xC002, expected),
               "metric_checkpoint_new_series_and_equal_timestamps_round_trip");

  // Trim removes one series entirely while retaining another. A new record
  // under the same identity must start a fresh lineage rather than replaying
  // a stale suffix from the removed ring.
  metrics.record(7, 0xA, 1, 1'000, 5);
  metrics.record(7, 0xB, 2, 1'000, 6);
  metrics.trimRetention(1'000, 1);
  metrics.exportSamples(expected);
  suite.expect(save(store, metrics, 0xC003) && recovered(store, 0xC003, expected),
               "metric_checkpoint_trim_and_series_deletion_round_trip");
  metrics.clear();
  metrics.record(7, 0xA, 1, 2'000, 7);
  metrics.record(7, 0xA, 1, 2'000, 8);
  metrics.exportSamples(expected);
  suite.expect(save(store, metrics, 0xC004) && recovered(store, 0xC004, expected),
               "metric_checkpoint_clear_and_same_key_recreate_round_trip");

  store.close();
  ProdigyPersistentStateStore reopened(root.path);
  suite.expect(recovered(reopened, 0xC004, expected),
               "metric_checkpoint_close_reopen_restores_control_and_metrics");

  // An unreachable corrupt frame in the inactive slot must not affect the
  // last published control checkpoint.
  reopened.close();
  {
    TidesDB raw(root.path, TidesDB::Durability::full);
    const String garbage("not-a-metric-frame"_ctv);
    String failure = {};
    suite.expect(raw.write("brain"_ctv, "metrics.v1.2.63"_ctv, garbage, &failure),
                 "metric_checkpoint_writes_unpublished_garbage_fixture");
    raw.close();
  }
  ProdigyPersistentStateStore afterGarbage(root.path);
  suite.expect(recovered(afterGarbage, 0xC004, expected),
               "metric_checkpoint_ignores_unpublished_corrupt_frame");

  // Frame 63 is the last append frame.  A subsequent change stages a base in
  // the other slot before publishing its control record.  Restoring the old
  // record models an interrupted publication: the staged new slot must stay
  // unreachable and the old committed history must replay exactly.
  ScopedPersistentRoot rolloverRoot;
  MetricsStore rolloverMetrics;
  rolloverMetrics.record(8, 0xB1, 1, 0, 0);
  Vector<ProdigyMetricSample> expectedA = {};
  Vector<ProdigyMetricSample> expectedB = {};
  String rawA = {};
  {
    ProdigyPersistentStateStore rolloverStore(rolloverRoot.path);
    bool saved = save(rolloverStore, rolloverMetrics, 0xC101);
    for (uint32_t frame = 1; saved && frame <= ProdigyMetricCheckpointRef::lastFrame; ++frame)
    {
      rolloverMetrics.record(8, 0xB1, 1, int64_t(frame), frame);
      saved = save(rolloverStore, rolloverMetrics, 0xC101);
    }
    rolloverMetrics.exportSamples(expectedA);
    suite.expect(saved, "metric_checkpoint_reaches_last_append_frame_before_rollover");
    rolloverStore.close();
  }
  {
    TidesDB raw(rolloverRoot.path, TidesDB::Durability::full);
    String failure = {};
    ProdigyPersistentStoredBrainSnapshot stored = {};
    suite.expect(raw.read("brain"_ctv, "snapshot"_ctv, rawA, &failure) &&
                     BitseryEngine::deserializeSafe(rawA, stored) &&
                     stored.checkpoint.slot == 1 &&
                     stored.checkpoint.frame == ProdigyMetricCheckpointRef::lastFrame,
                 "metric_checkpoint_captures_published_control_at_frame_63");
    raw.close();
  }
  {
    ProdigyPersistentStateStore rolloverStore(rolloverRoot.path);
    rolloverMetrics.record(8, 0xB1, 1, int64_t(ProdigyMetricCheckpointRef::lastFrame) + 1,
                           ProdigyMetricCheckpointRef::lastFrame + 1);
    rolloverMetrics.exportSamples(expectedB);
    suite.expect(save(rolloverStore, rolloverMetrics, 0xC102),
                 "metric_checkpoint_stages_and_publishes_rollover_base");
    rolloverStore.close();
  }
  {
    TidesDB raw(rolloverRoot.path, TidesDB::Durability::full);
    String failure = {};
    suite.expect(raw.write("brain"_ctv, "snapshot"_ctv, rawA, &failure),
                 "metric_checkpoint_restores_previous_control_after_staged_rollover");
    raw.close();
  }
  {
    ProdigyPersistentStateStore rollbackStore(rolloverRoot.path);
    suite.expect(recovered(rollbackStore, 0xC101, expectedA),
                 "metric_checkpoint_recovers_old_control_and_history_after_interrupted_rollover");
    suite.expect(save(rollbackStore, rolloverMetrics, 0xC102) &&
                     recovered(rollbackStore, 0xC102, expectedB),
                 "metric_checkpoint_recommits_rollover_generation_after_rollback");
    rollbackStore.close();
  }
  {
    TidesDB raw(rolloverRoot.path, TidesDB::Durability::full);
    String committed, failure = {}, referencedKey = {};
    ProdigyPersistentStoredBrainSnapshot stored = {};
    const bool readCommitted = raw.read("brain"_ctv, "snapshot"_ctv, committed, &failure) &&
        BitseryEngine::deserializeSafe(committed, stored) && stored.checkpoint.slot != 0;
    referencedKey.snprintf<"metrics.v1.{itoa}.{itoa}"_ctv>(unsigned(stored.checkpoint.slot), unsigned(stored.checkpoint.frame));
    const String garbage("corrupt-referenced-metric-frame"_ctv);
    suite.expect(readCommitted && raw.write("brain"_ctv, referencedKey, garbage, &failure),
                 "metric_checkpoint_corrupts_referenced_rollover_frame");
    raw.close();

    ProdigyPersistentStateStore corruptStore(rolloverRoot.path);
    ProdigyPersistentBrainSnapshot corruptSnapshot = {};
    failure.clear();
    suite.expect(!corruptStore.loadBrainSnapshot(corruptSnapshot, &failure) && !failure.empty(),
                 "metric_checkpoint_rejects_corrupt_referenced_frame");
    failure.clear();
    suite.expect(corruptStore.removeBrainSnapshot(&failure),
                 "metric_checkpoint_removal_cleans_control_and_frames");
    corruptStore.close();

    TidesDB cleaned(rolloverRoot.path, TidesDB::Durability::full);
    String ignored = {};
    suite.expect(!cleaned.read("brain"_ctv, "snapshot"_ctv, committed, &ignored) &&
                     !cleaned.read("brain"_ctv, referencedKey, committed, &ignored) &&
                     !cleaned.read("brain"_ctv, "metrics.v1.1.63"_ctv, committed, &ignored),
                 "metric_checkpoint_removal_removes_referenced_and_prior_metric_keys");
    cleaned.close();
  }

  constexpr uint32_t containers = 200, dimensions = 3, samplesPerSeries = 6 * 60 * 60 / 5;
  constexpr uint64_t sampleCount = uint64_t(containers) * dimensions * samplesPerSeries;
  MetricsStore admissionMetrics;
  for (uint32_t container = 0; container < containers; ++container)
    for (uint32_t dimension = 0; dimension < dimensions; ++dimension)
      for (uint32_t sample = 0; sample < samplesPerSeries; ++sample)
        admissionMetrics.record(7, uint128_t(container + 1), uint64_t(dimension + 1),
                                int64_t(sample) * 5'000, sample);

  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.metricCapture = admissionMetrics.captureSnapshot();
  const uint64_t encodedSampleBytes = 44;
  const uint64_t historicalTwoEncodeCharge = snapshot.metricCapture->retainedBytes() * 2 +
      sampleCount * (sizeof(ProdigyMetricSample) + 3 * encodedSampleBytes) + 15;
  const uint64_t admitted = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
  suite.expect(snapshot.metricCapture->sampleCount() == sampleCount &&
                   historicalTwoEncodeCharge > ProdigyPersistentStateWriter::maximumRetainedBytes &&
                   admitted > 0 && admitted <= ProdigyPersistentStateWriter::maximumRetainedBytes,
               "metric_checkpoint_200x3x4320_admission_is_bounded");
  std::printf("METRIC_ADMISSION containers=%u dimensions=%u samples=%llu oldCharge=%llu newCharge=%llu limit=%llu\n",
              containers, dimensions, (unsigned long long)sampleCount,
              (unsigned long long)historicalTwoEncodeCharge, (unsigned long long)admitted,
              (unsigned long long)ProdigyPersistentStateWriter::maximumRetainedBytes);
}

// Project into the same captured package the follower submits, without opening
// a store or constructing a Brain. The cursor can advance past unassigned IDs.
static void testServingRecordProjection(TestSuite& suite)
{
  ProdigyMasterAuthorityStateTransition source = {};
  source.version = 2;
  source.runtimeState.generation = 19;
  for (ContainerState state : {ContainerState::scheduled, ContainerState::destroying})
  {
    BrainReplicatedContainerRuntimeState member = {};
    member.machineUUID = 51;
    member.plan.uuid = 100 + source.servingRuntimeStates.size();
    member.plan.applicationName.assign("Inventory"_ctv);
    member.plan.state = state;
    member.plan.createdAtMs = 123456;
    member.plan.restartOnFailure = true;
    member.plan.taskAttemptNumber = 9;
    member.plan.config.memoryMB = 1024;
    member.plan.config.backgroundChildMemoryPercent = 25;
    member.plan.config.isolatedChildMemoryMB = 256;
    member.plan.config.isolatedChildCgroups = 1;
    member.runtimeMemoryMB = 512;
    source.servingRuntimeStates.push_back(std::move(member));
  }

  ProdigyPersistentBrainSnapshot snapshot = {};
  prodigyProjectMasterAuthorityCandidate(snapshot, source);
  auto& current = snapshot.masterAuthority.servingRuntimeStates;
  auto frozen = current;
  ProdigyMasterAuthorityTransitionView view {source.runtimeState, frozen.get()};
  view.version = source.version;
  String owned, projected;
  BitseryEngine::serialize(owned, source);
  BitseryEngine::serialize(projected, view);
  suite.expect(owned.size() && projected.equals(owned) && &current.get() == &frozen.get(),
               "serving_projection_matches_owned_restart_and_teardown_records");

  auto retained = [](const auto& states) {
    ProdigyPersistentStateWriter::RetainedSchemaVisitor visitor;
    visitor.frozenServingStates(states);
    return visitor.ok() ? visitor.retained() : uint64_t(0);
  };
  const auto before = retained(frozen);
  source.servingRuntimeStates.clear();
  prodigyProjectMasterAuthorityCandidate(snapshot, source);
  String again;
  BitseryEngine::serialize(again, view);
  suite.expect(current.empty() && before > retained(current) && before == retained(frozen) && again.equals(owned),
               "serving_projection_clear_preserves_sealed_bytes_and_retained_charge");

  ProdigyMasterAuthorityStateTransition restored = {};
  const bool decoded = BitseryEngine::deserializeSafe(again, restored);
  auto matches = [](const auto& member, uint128_t uuid, ContainerState state) {
    const auto& plan = member.plan;
    return plan.uuid == uuid && member.machineUUID == 51 && plan.applicationName.equals("Inventory"_ctv) &&
        plan.state == state && plan.createdAtMs == 123456 && plan.restartOnFailure && plan.taskAttemptNumber == 9 &&
        plan.config.memoryMB == 1024 && member.runtimeMemoryMB == 512 &&
        plan.config.backgroundChildMemoryPercent == 25 && plan.config.isolatedChildMemoryMB == 256 &&
        plan.config.isolatedChildCgroups == 1;
  };
  suite.expect(decoded && restored.servingRuntimeStates.size() == 2 &&
                   matches(restored.servingRuntimeStates[0], 100, ContainerState::scheduled) &&
                   matches(restored.servingRuntimeStates[1], 101, ContainerState::destroying),
               "serving_projection_round_trip_keeps_attempt_and_distinct_observed_budget");
}

static void testApplicationIDCandidateProjection(TestSuite& suite)
{
  ProdigyPersistentBrainSnapshot snapshot = {};
  auto& package = snapshot.masterAuthority;
  package.reservedApplicationIDsByName.insert_or_assign("Inventory"_ctv, 31);
  package.reservedApplicationNamesByID.insert_or_assign(31, "Inventory"_ctv);
  package.nextReservableApplicationID = 70;
  auto hasReservation = [&](uint16_t id, const String& name) {
    const auto forward = package.reservedApplicationIDsByName.find(name);
    const auto reverse = package.reservedApplicationNamesByID.find(id);
    return forward != package.reservedApplicationIDsByName.end() && forward->second == id &&
           reverse != package.reservedApplicationNamesByID.end() && reverse->second.equals(name);
  };

  ProdigyMasterAuthorityStateTransition candidate = {};
  // Legacy transitions carry no reservation tail. They still project the new
  // generation, leaving the two captured indexes and the exact cursor intact.
  for (uint8_t version = 1; version <= 11; ++version)
  {
    candidate.version = version;
    candidate.runtimeState.generation = version;
    prodigyProjectMasterAuthorityCandidate(snapshot, candidate);
    suite.expect(package.runtimeState.generation == version && package.nextReservableApplicationID == 70 &&
                     package.reservedApplicationIDsByName.size() == 1 && package.reservedApplicationNamesByID.size() == 1 &&
                     hasReservation(31, "Inventory"_ctv),
                 "legacy_candidate_preserves_application_id_reservations_and_cursor");
  }

  auto ordinary = package;
  // Use the production writer view and the owned reader. Reuse the same
  // destination on duplicate delivery so an appended or stale row is visible.
  ProdigyMasterAuthorityStateTransition source = {};
  ProdigyMasterAuthorityTransitionView view {source.runtimeState, source.servingRuntimeStates};
  auto projectFrame = [&](const String& bytes) {
    if (!BitseryEngine::deserializeSafe(bytes, candidate) || candidate.version != 12 ||
        candidate.applicationIDs.cursor != view.applicationIDs.cursor ||
        candidate.applicationIDs.entries != view.applicationIDs.entries) return false;
    prodigyProjectMasterAuthorityCandidate(snapshot, candidate);
    return package.runtimeState.generation == source.runtimeState.generation &&
           package.nextReservableApplicationID == view.applicationIDs.cursor &&
           package.reservedApplicationIDsByName.size() == view.applicationIDs.entries.size() &&
           package.reservedApplicationNamesByID.size() == view.applicationIDs.entries.size();
  };
  source.runtimeState.generation = 11;
  view.applicationIDs.cursor = 70;
  view.applicationIDs.entries.emplace_back(31, "Inventory"_ctv);
  String first;
  BitseryEngine::serialize(first, view);
  suite.expect(projectFrame(first) && hasReservation(31, "Inventory"_ctv),
               "v12_single_application_id_wire_round_trip");

  source.runtimeState.generation = 12;
  view.applicationIDs.cursor = 140;
  view.applicationIDs.entries.emplace_back(91, "Archive"_ctv);
  String both;
  BitseryEngine::serialize(both, view);
  auto projectBoth = [&] {
    return projectFrame(both) && hasReservation(31, "Inventory"_ctv) && hasReservation(91, "Archive"_ctv);
  };
  suite.expect(projectBoth(), "v12_candidate_projects_both_application_id_indexes_and_exact_cursor");
  suite.expect(projectBoth(), "v12_duplicate_frame_preserves_application_id_indexes_and_cursor");

  bytell_hash_set<String> pendingNames;
  bytell_hash_set<uint16_t> pendingIDs;
  pendingNames.insert("Inventory"_ctv);
  pendingNames.insert("Unconfirmed"_ctv);
  pendingIDs.insert(31);
  pendingIDs.insert(91);
  prodigyRetireConfirmedApplicationIDMarkers(candidate.applicationIDs, pendingNames, pendingIDs);
  suite.expect(pendingNames.size() == 1 && pendingNames.contains("Unconfirmed"_ctv) &&
                   pendingIDs.size() == 1 && pendingIDs.contains(91),
               "v12_follower_retires_only_confirmed_pairs");
  pendingNames.insert("Archive"_ctv);
  pendingIDs.erase(91);
  prodigyRetireConfirmedApplicationIDMarkers(candidate.applicationIDs, pendingNames, pendingIDs);
  suite.expect(pendingNames.size() == 2 && pendingNames.contains("Archive"_ctv) && pendingIDs.empty(),
               "v12_follower_preserves_name_without_paired_id");

  using Admission = BrainBase::UpdateSelfPersistenceAdmission;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, nullptr, true) == Admission::backpressured &&
                   ProdigyBrain::applicationIDSnapshotAdmission(package, &ordinary, false) == Admission::admitted,
               "v12_candidate_excludes_competing_ordinary_projection");
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "v12_cached_candidate_refuses_stale_ordinary_projection");
  ordinary = package;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::admitted,
               "v12_ordinary_projection_resumes_after_reconciliation");
  --ordinary.runtimeState.generation;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "v12_cached_candidate_retains_generation");
  ordinary.runtimeState.generation += 2;
  --ordinary.nextReservableApplicationID;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "v12_newer_snapshot_cannot_rewind_cursor");
  ++ordinary.nextReservableApplicationID;
  ordinary.reservedApplicationNamesByID.erase(91);
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "v12_newer_snapshot_retains_reverse_index");
  ordinary.reservedApplicationNamesByID.insert_or_assign(91, "Archive"_ctv);
  ordinary.reservedApplicationIDsByName.insert_or_assign("Archive"_ctv, 92);
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "v12_newer_snapshot_retains_forward_index");

  // A durable follower snapshot can precede live apply. A newer ordinary
  // projection must retain the receipt at every subsequent generation.
  DeltaMachineBudget budget = {};
  budget.operationID.assign("123e4567-e89b-42d3-a456-426614174001"_ctv);
  budget.schema.assign("small"_ctv);
  budget.delta = 3;
  ordinary = package;
  ++ordinary.runtimeState.generation;
  suite.expect(prodigyInsertMachineBudgetReceipt(package.runtimeState.machineBudgetReceipts, budget, 13,
                                                package.runtimeState.generation), "budget_snapshot_receipt_staged");
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "budget_snapshot_cannot_drop_cached_receipt");
  ordinary.runtimeState.machineBudgetReceipts = package.runtimeState.machineBudgetReceipts;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::admitted,
               "budget_snapshot_retains_cached_receipt");
  if (!ordinary.runtimeState.machineBudgetReceipts.empty()) ++ordinary.runtimeState.machineBudgetReceipts[0].budget;
  suite.expect(ProdigyBrain::applicationIDSnapshotAdmission(ordinary, &package, false) == Admission::rejected,
               "budget_snapshot_cannot_rewrite_cached_result");

  candidate.runtimeState.generation = 13;
  candidate.applicationIDs.cursor = UINT16_MAX;
  // A projected snapshot must own both indexes even if its input is a view.
  uint8_t backing[] = "LastMember";
  constexpr auto length = sizeof(backing) - 1;
  candidate.applicationIDs.entries.emplace_back(UINT16_MAX, String(backing, length, Copy::no, length));
  prodigyProjectMasterAuthorityCandidate(snapshot, candidate);
  backing[0] = 'X';
  candidate.applicationIDs.entries.clear();
  suite.expect(package.runtimeState.generation == 13 && package.nextReservableApplicationID == UINT16_MAX &&
                   package.reservedApplicationIDsByName.size() == 3 && package.reservedApplicationNamesByID.size() == 3 &&
                   hasReservation(31, "Inventory"_ctv) && hasReservation(91, "Archive"_ctv) &&
                   hasReservation(UINT16_MAX, "LastMember"_ctv),
               "v12_candidate_retains_owned_names_and_saturated_application_id_cursor");
}

static void testSnapshotReservationProfileNormalizesTopologyCapacity(TestSuite& suite)
{
  const ProdigyPersistentBrainSnapshot savedSnapshot = persistedBrainSnapshot;
  const ProdigyPersistentBootState savedBootState = persistentBootState;
  const bool savedHaveSnapshot = havePersistedBrainSnapshot;

  persistedBrainSnapshot = {};
  persistedBrainSnapshot.brainConfig.machineReservedResources = prodigyMachineReservedResources;
  ClusterMachine staleMachine = {};
  staleMachine.uuid = 0xCA9702;
  staleMachine.isBrain = true;
  staleMachine.totalLogicalCores = 4;
  staleMachine.totalMemoryMB = 8192;
  staleMachine.totalStorageMB = 32'768;
  // Under any profile a 4-core machine owns 2 cores: the Neuron keeps the
  // first 2 (prodigyNeuronReservedLogicalCoreCount). The stale value is 0, so
  // only a re-derivation reaches 2.
  staleMachine.ownedLogicalCores = 0;
  staleMachine.ownedMemoryMB = 4096;
  staleMachine.ownedStorageMB = 28'672;
  persistedBrainSnapshot.topology.machines.push_back(staleMachine);
  havePersistedBrainSnapshot = true;
  persistentBootState = {};

  ProdigyHostControlNetwork network;
  {
    ProdigyBrain brain(network, {});
    BrainConfig candidateConfig = brain.brainConfig;
    candidateConfig.machineReservedResources = prodigySmokeMachineReservedResources;
    ProdigyPersistentBrainSnapshot candidate =
        brain.buildPersistentBrainSnapshot(nullptr, &candidateConfig);

    suite.expect(
        candidate.brainConfig.machineReservedResources == prodigySmokeMachineReservedResources,
        "reservation_profile_snapshot_uses_candidate_config");
    suite.expect(
        candidate.topology.machines.size() == 1,
        "reservation_profile_snapshot_preserves_topology");
    if (candidate.topology.machines.size() == 1)
    {
      const ClusterMachine& normalized = candidate.topology.machines[0];
      // The smoke profile still leaves the Neuron its reserved cores
      // (prodigyNeuronReservedLogicalCoreCount: 2 of 4).
      suite.expect(normalized.ownedLogicalCores == 4 - prodigyNeuronReservedLogicalCoreCount(4),
                   "reservation_profile_snapshot_normalizes_owned_cores");
      suite.expect(normalized.ownedMemoryMB == 8192,
                   "reservation_profile_snapshot_normalizes_owned_memory");
      suite.expect(normalized.ownedStorageMB == 32'768,
                   "reservation_profile_snapshot_normalizes_owned_storage");
    }
    suite.expect(
        brain.brainConfig.machineReservedResources == prodigyMachineReservedResources,
        "reservation_profile_snapshot_does_not_mutate_live_config");
  }
  (void)network.shutdown();

  persistedBrainSnapshot = savedSnapshot;
  persistentBootState = savedBootState;
  havePersistedBrainSnapshot = savedHaveSnapshot;
}

// A Cold member that detects an authenticated replication-history gap
// quarantines itself and asks for a reseed. Neuron relays that report to the
// master only over the current AEGIS-authenticated control stream, stamped
// with its enrolled cluster. A cluster on any other internal transport has no
// credential: Neuron must drop (and name) the report rather than relay it.
static void testNeuronStatefulReseedRelayRequiresAuthenticatedAEGISMaster(TestSuite& suite)
{
  constexpr uint128_t neuronUUID = uint128_t(0x7181);
  constexpr uint128_t brainUUID = uint128_t(0x7182);
  PersistenceRing ring = {};
  ProjectionReceiptTestNeuron neuron = {};
  NeuronBrainControlStream stream = {};
  ProdigyTransportTLSStream remote = {};
  const ProdigyTransportCredentialBootstrap credentials = projectionCredentialBootstrap(neuronUUID, brainUUID, 10);
  reserveProjectionTransport(stream);
  reserveProjectionTransport(remote);
  const bool authenticated = beginProjectionBrainControlTransport(neuron, stream, remote, credentials);
  suite.expect(authenticated, "neuron_reseed_relay_uses_authenticated_aegis_control_stream");
  if (!authenticated) return;
  stream.connected = true;
  stream.tlsPeerVerified = true;
  stream.tlsPeerUUID = brainUUID;
  stream.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  stream.isFixedFile = false;
  // The assertion is the exact relayed frame; suppress send submission.
  stream.pendingSend = true;
  neuron.brain = &stream;

  Container container = {};
  container.plan.uuid = uint128_t(0x7183);
  container.plan.config.applicationID = 4;
  container.plan.config.versionID = 1;
  container.plan.isStateful = true;
  container.plan.shardGroup = 0;
  container.plan.nShardGroups = 1;

  // Exactly what the quarantined member publishes through its hub.
  ProdigyStatefulStoreReseed member = {};
  member.response = member.required = true;
  member.targetContainerUUID = container.plan.uuid;
  member.targetDeploymentID = container.plan.config.deploymentID();
  member.applicationID = container.plan.config.applicationID;
  member.storeKind = DeploymentIdentityStoreKind::kv;
  member.shardGroup = 0;
  member.nShardGroups = 1;
  suite.expect(prodigyStatefulStoreReseedValid(member, true), "neuron_reseed_member_report_is_a_valid_local_report");
  String memberBytes = {}, containerFrame = {};
  BitseryEngine::serialize(memberBytes, member);
  Message::construct(containerFrame, ContainerTopic::statefulStoreReseed, memberBytes);
  Message *published = reinterpret_cast<Message *>(containerFrame.data());
  suite.expect(ProdigyIngressValidation::validateContainerPayloadForNeuron(published->topic, published->args, published->terminal()),
               "neuron_reseed_member_frame_passes_container_ingress");

  auto relayedReport = [&](ProdigyStatefulStoreReseed& relayed) {
    if (stream.wBuffer.size() < sizeof(Message)) return false;
    auto *message = reinterpret_cast<Message *>(stream.wBuffer.data());
    if (message->topic != uint16_t(NeuronTopic::statefulStoreReseed) ||
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal())) return false;
    uint8_t *args = message->args;
    String bytes = {};
    Message::extractToStringView(args, bytes);
    return args == message->terminal() && BitseryEngine::deserializeSafe(bytes, relayed);
  };

  neuron.containerHandler(&container, published);
  ProdigyStatefulStoreReseed relayed = {};
  auto expected = member;
  expected.targetClusterUUID = credentials.self.clusterUUID;
  suite.expect(relayedReport(relayed) && relayed == expected && relayed.targetClusterUUID != 0 &&
               prodigyStatefulStoreReseedValid(relayed),
               "neuron_reseed_relays_member_quarantine_with_enrolled_cluster");

  stream.wBuffer.clear();
  auto otherShard = member;
  otherShard.shardGroup = 1; otherShard.nShardGroups = 2;
  String otherBytes = {};
  BitseryEngine::serialize(otherBytes, otherShard);
  const char *reason = neuron.relayStatefulStoreReseed(&container, otherBytes, true);
  suite.expect(reason != nullptr && std::strcmp(reason, "report-shard-does-not-match-container") == 0 && stream.wBuffer.size() == 0,
               "neuron_reseed_drops_report_for_another_shard");

  // After an in-place swap the container runs the successor's deployment: a
  // report still stamped with the deployment it replaced is refused by name,
  // and one stamped with the current deployment relays.
  {
    const uint64_t replaced = container.plan.config.deploymentID();
    const uint64_t savedVersion = container.plan.config.versionID;
    container.plan.config.versionID = savedVersion + 1;
    container.inPlaceReplacedDeploymentID = replaced;
    String staleBytes = {};
    BitseryEngine::serialize(staleBytes, member);
    reason = neuron.relayStatefulStoreReseed(&container, staleBytes, true);
    suite.expect(reason != nullptr && std::strcmp(reason, "stale-predecessor-identity-after-in-place-swap") == 0 &&
                     stream.wBuffer.size() == 0,
                 "neuron_reseed_refuses_by_name_a_report_stamped_with_the_replaced_deployment");
    auto current = member;
    current.targetDeploymentID = container.plan.config.deploymentID();
    String currentBytes = {};
    BitseryEngine::serialize(currentBytes, current);
    ProdigyStatefulStoreReseed relayedCurrent = {};
    suite.expect(neuron.relayStatefulStoreReseed(&container, currentBytes, true) == nullptr &&
                     relayedReport(relayedCurrent) && relayedCurrent.targetDeploymentID == container.plan.config.deploymentID(),
                 "neuron_reseed_relays_a_report_stamped_with_the_swapped_in_deployment");
    stream.wBuffer.clear();
    auto unrelated = member;
    unrelated.targetDeploymentID = replaced + (uint64_t(7) << 0);
    String unrelatedBytes = {};
    BitseryEngine::serialize(unrelatedBytes, unrelated);
    reason = neuron.relayStatefulStoreReseed(&container, unrelatedBytes, true);
    suite.expect(reason != nullptr && std::strcmp(reason, "report-deployment-does-not-match-container") == 0,
                 "neuron_reseed_names_an_unrelated_deployment_mismatch");
    container.plan.config.versionID = savedVersion;
    container.inPlaceReplacedDeploymentID = 0;
    stream.wBuffer.clear();
  }

  stream.tlsPeerUUID = brainUUID + 1;
  reason = neuron.relayStatefulStoreReseed(&container, memberBytes, true);
  suite.expect(reason != nullptr && std::strcmp(reason, "master-peer-not-authorized") == 0 && stream.wBuffer.size() == 0,
               "neuron_reseed_drops_report_for_unenrolled_master");
  stream.tlsPeerUUID = brainUUID;

  // A TLS-profile cluster carries no transport credential: the relay has no
  // authentication to offer and the master's quarantine stays absent.
  neuron.controlTransportCredentials = {};
  neuron.containerHandler(&container, published);
  reason = neuron.relayStatefulStoreReseed(&container, memberBytes, true);
  suite.expect(reason != nullptr && std::strcmp(reason, "control-transport-not-aegis") == 0 && stream.wBuffer.size() == 0,
               "neuron_reseed_fails_closed_without_aegis_control_transport");

  neuron.controlTransportCredentials = credentials;
  suite.expect(neuron.relayStatefulStoreReseed(&container, memberBytes, true) == nullptr &&
               relayedReport(relayed) && relayed == expected,
               "neuron_reseed_republish_relays_again_once_authenticated");

  neuron.brain = nullptr;
  ::close(stream.fd);
  stream.fd = -1;
}

static void testNeuronTransportCredentialPeerProjectionDurabilityAndStreamFence(TestSuite& suite)
{
  constexpr uint128_t neuronUUID = uint128_t(0x7105);
  constexpr uint128_t brainUUID = uint128_t(0x7104);
  PersistenceRing ring = {};
  ProjectionReceiptTestNeuron neuron = {};
  NeuronBrainControlStream stream = {};
  ProdigyTransportTLSStream remote = {};
  const ProdigyTransportCredentialBootstrap original = projectionCredentialBootstrap(neuronUUID, brainUUID, 10);
  reserveProjectionTransport(stream);
  reserveProjectionTransport(remote);
  const bool authenticated = beginProjectionBrainControlTransport(neuron, stream, remote, original);
  suite.expect(authenticated, "runtime_persistence_projection_uses_authenticated_aegis_control_stream");
  if (!authenticated) return;
  stream.connected = true;
  stream.tlsPeerVerified = true;
  stream.tlsPeerUUID = brainUUID;
  stream.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  stream.isFixedFile = false;
  neuron.brain = &stream;

  ProdigyTransportCredentialBootstrap projection = original;
  OPENSSL_cleanse(projection.self.secret, sizeof(projection.self.secret));
  projection.committedAuthorityGeneration = 11;
  projection.authorizedPeers.push_back(projectionEnrollment(0x7106, uint128_t(0x7107), 11));
  neuron.controlTransportCredentials = original;
  auto hasAck = [&](uint128_t expectedNonce, bool expectedAcceptance) {
    if (stream.wBuffer.empty()) return false;
    auto *message = reinterpret_cast<Message *>(stream.wBuffer.data());
    if (message->topic != uint16_t(NeuronTopic::transportCredentialPeersAck) ||
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal())) return false;
    uint8_t *args = message->args;
    uint128_t nonce = 0;
    uint64_t generation = 0;
    uint8_t accepted = 0;
    Message::extractArg<ArgumentNature::fixed>(args, nonce);
    Message::extractArg<ArgumentNature::fixed>(args, generation);
    Message::extractArg<ArgumentNature::fixed>(args, accepted);
    return nonce == expectedNonce && generation == projection.committedAuthorityGeneration &&
        accepted == uint8_t(expectedAcceptance);
  };

  neuron.receiveTransportCredentialPeerProjection(0x7108, projection);
  suite.expect(neuron.projectionPersistenceCalls == 1 && neuron.transportPeerProjectionPersistencePending &&
                   neuron.controlTransportCredentials.committedAuthorityGeneration == original.committedAuthorityGeneration &&
                   stream.wBuffer.size() == 0,
               "runtime_persistence_projection_waits_for_durable_receipt_before_install_or_ack");

  // Suppress actual send submission: the assertion is about the receiver's
  // exact ACK frame, and this fixture has no remote message owner.
  stream.pendingSend = true;
  neuron.finishProjectionPersistence(true);
  suite.expect(!neuron.transportPeerProjectionPersistencePending &&
                   neuron.controlTransportCredentials.committedAuthorityGeneration == projection.committedAuthorityGeneration &&
                   neuron.controlTransportCredentials.authorizedPeers.size() == projection.authorizedPeers.size() &&
                   std::memcmp(neuron.controlTransportCredentials.self.secret, original.self.secret,
                               sizeof(original.self.secret)) == 0 && hasAck(0x7108, true),
               "runtime_persistence_projection_installs_durable_public_revision_and_preserves_self_secret");

  stream.wBuffer.clear();
  stream.pendingSend = false;
  neuron.controlTransportCredentials = original;
  neuron.receiveTransportCredentialPeerProjection(0x7109, projection);
  stream.pendingSend = true;
  neuron.finishProjectionPersistence(false);
  suite.expect(neuron.controlTransportCredentials.committedAuthorityGeneration == original.committedAuthorityGeneration &&
                   std::memcmp(neuron.controlTransportCredentials.self.secret, original.self.secret,
                               sizeof(original.self.secret)) == 0 && hasAck(0x7109, false),
               "runtime_persistence_projection_failed_receipt_preserves_existing_credentials");

  stream.wBuffer.clear();
  stream.pendingSend = false;
  neuron.controlTransportCredentials = original;
  neuron.receiveTransportCredentialPeerProjection(0x7110, projection);
  stream.ioGeneration += 1;
  stream.pendingSend = true;
  neuron.finishProjectionPersistence(true);
  suite.expect(neuron.controlTransportCredentials.committedAuthorityGeneration == original.committedAuthorityGeneration &&
                   stream.wBuffer.size() == 0,
               "runtime_persistence_projection_replaced_authenticated_stream_cannot_install_or_ack");

  neuron.receiveTransportCredentialPeerProjection(0x7111, projection);
  stream.connectionLifetime = std::make_shared<uint8_t>(0);
  neuron.finishProjectionPersistence(true);
  suite.expect(neuron.controlTransportCredentials.committedAuthorityGeneration == original.committedAuthorityGeneration &&
                   stream.wBuffer.size() == 0,
               "runtime_persistence_projection_retired_stream_token_fences_same_address_and_generation");

  ::close(stream.fd);
  stream.fd = -1;
}

static void testNeuronTransportCredentialLifecycleProjectionDurabilityAndCandidateFence(TestSuite& suite)
{
  constexpr uint128_t neuronUUID = uint128_t(0x7135), brainUUID = uint128_t(0x7134);
  PersistenceRing ring = {};
  (void)ring;
  ProjectionReceiptTestNeuron neuron = {};
  NeuronBrainControlStream stream = {};
  ProdigyTransportTLSStream remote = {};
  const auto original = projectionCredentialBootstrap(neuronUUID, brainUUID, 10);
  const auto prepared = projectionCredentialRotation(original, 0x7140);
  auto active = prepared;
  active.operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::active;
  active.operation.predecessor.state = ProdigyTransportCredentialEnrollmentState::revoked;
  active.operation.successor.state = ProdigyTransportCredentialEnrollmentState::active;
  active.operation.activationGeneration = active.operation.transitionGeneration = prepared.operation.transitionGeneration + 1;
  active.committedAuthorityGeneration = active.target.committedAuthorityGeneration = active.operation.transitionGeneration;
  reserveProjectionTransport(stream);
  reserveProjectionTransport(remote);
  const bool authenticated = beginProjectionBrainControlTransport(neuron, stream, remote, original);
  suite.expect(authenticated, "runtime_transport_lifecycle_uses_scoped_current_control_stream");
  if (!authenticated) return;
  stream.connected = true;
  stream.tlsPeerVerified = true;
  stream.tlsPeerUUID = brainUUID;
  stream.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  neuron.brain = &stream;

  ProdigyTransportCredentialBootstrap unchanged = {};
  bool revoked = false;
  auto identityRewrite = prepared;
  ++identityRewrite.operation.predecessor.nodeUUID;
  auto operationRewrite = prepared;
  ++operationRewrite.operation.successor.operationUUID;
  suite.expect(!neuron.prepareTransportCredentialLifecycleProjection(active, unchanged, revoked) &&
      !neuron.prepareTransportCredentialLifecycleProjection(identityRewrite, unchanged, revoked) &&
      !neuron.prepareTransportCredentialLifecycleProjection(operationRewrite, unchanged, revoked),
      "runtime_transport_lifecycle_requires_exact_stage_identity_and_operation");

  neuron.receiveTransportCredentialLifecycleProjection(0x7141, prepared);
  const bool awaitingFailedReceipt = neuron.lifecycleProjectionPersistenceCalls == 1 &&
      neuron.transportPeerProjectionPersistencePending &&
      neuron.controlTransportCredentialLifecycleProjection.protocolVersion == 0 &&
      neuron.controlTransportCredentials.self.operationUUID == original.self.operationUUID;
  stream.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(false);
  suite.expect(awaitingFailedReceipt && projectionLifecycleAck(stream, 0x7141,
      prepared.committedAuthorityGeneration, false) &&
      neuron.controlTransportCredentialLifecycleProjection.protocolVersion == 0,
      "runtime_transport_lifecycle_failed_receipt_does_not_stage_or_install");
  stream.wBuffer.clear();

  neuron.receiveTransportCredentialLifecycleProjection(0x7142, prepared);
  ++stream.ioGeneration;
  stream.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(true);
  suite.expect(neuron.controlTransportCredentialLifecycleProjection.protocolVersion == 0 && stream.wBuffer.empty(),
      "runtime_transport_lifecycle_stale_io_receipt_cannot_stage_or_ack");

  neuron.receiveTransportCredentialLifecycleProjection(0x7143, prepared);
  stream.connectionLifetime = std::make_shared<uint8_t>(0);
  stream.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(true);
  suite.expect(neuron.controlTransportCredentialLifecycleProjection.protocolVersion == 0 && stream.wBuffer.empty(),
      "runtime_transport_lifecycle_retired_connection_receipt_cannot_stage_or_ack");

  neuron.receiveTransportCredentialLifecycleProjection(0x7144, prepared);
  const bool awaitingStage = neuron.transportPeerProjectionPersistencePending &&
      neuron.lifecycleProjectionPersistenceCalls == 4 && neuron.controlTransportCredentials.self.operationUUID == original.self.operationUUID;
  stream.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(true);
  suite.expect(awaitingStage && projectionLifecycleAck(stream, 0x7144, prepared.committedAuthorityGeneration, true) &&
      neuron.controlTransportCredentialLifecycleProjection.operation.lifecyclePhase == ProdigyTransportCredentialLifecyclePhase::prepared &&
      neuron.controlTransportCredentials.self.operationUUID == original.self.operationUUID,
      "runtime_transport_lifecycle_durable_stage_preserves_current_credential_until_activation");
  stream.wBuffer.clear();
  stream.pendingSend = false;

  auto secretRewrite = prepared;
  secretRewrite.target.self.secret[0] ^= 1;
  suite.expect(!neuron.prepareTransportCredentialLifecycleProjection(secretRewrite, unchanged, revoked),
      "runtime_transport_lifecycle_durable_stage_pins_exact_successor_secret");

  NeuronBrainControlStream alternating = {};
  ProdigyTransportTLSStream alternatingRemote = {};
  reserveProjectionTransport(alternating);
  reserveProjectionTransport(alternatingRemote);
  const bool oldAuthenticated = beginProjectionBrainControlTransport(neuron, alternating, alternatingRemote, original, false);
  alternating.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  suite.expect(oldAuthenticated && !alternating.transportLifecycleCandidate,
      "runtime_transport_lifecycle_first_staged_reconnect_retains_current_credential");

  NeuronBrainControlStream candidate = {};
  ProdigyTransportTLSStream candidateRemote = {};
  reserveProjectionTransport(candidate);
  reserveProjectionTransport(candidateRemote);
  const bool candidateAuthenticated = beginProjectionBrainControlTransport(neuron, candidate, candidateRemote,
      prepared.target, false);
  candidate.connected = candidateAuthenticated;
  candidate.tlsPeerVerified = candidateAuthenticated;
  candidate.tlsPeerUUID = brainUUID;
  candidate.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  neuron.brain = &candidate;
  suite.expect(candidateAuthenticated && candidate.transportLifecycleCandidate && candidate.wBuffer.empty(),
      "runtime_transport_lifecycle_candidate_awaits_activation_before_control");

  neuron.brain = &candidate;
  candidate.wBuffer.clear();
  neuron.receiveTransportCredentialLifecycleProjection(0x7146, active);
  const bool awaitingActivation = neuron.transportPeerProjectionPersistencePending &&
      neuron.lifecycleProjectionPersistenceCalls == 5;
  candidate.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(true);
  suite.expect(awaitingActivation && projectionLifecycleAck(candidate, 0x7146, active.committedAuthorityGeneration, true) &&
      !candidate.closeAfterTransportLifecycleAck && !candidate.transportLifecycleCandidate &&
      neuron.controlPeerCurrentlyAuthorized(brainUUID) &&
      neuron.controlTransportCredentials.self.operationUUID == active.operation.successor.operationUUID &&
      neuron.controlTransportCredentialLifecycleProjection.operation.lifecyclePhase == ProdigyTransportCredentialLifecyclePhase::active,
      "runtime_transport_lifecycle_candidate_activates_only_after_exact_durable_stage");

  const auto revocation = projectionCredentialRevocation(neuron.controlTransportCredentials, 0x7150);
  candidate.wBuffer.clear();
  candidate.pendingSend = false;
  neuron.receiveTransportCredentialLifecycleProjection(0x7151, revocation);
  candidate.pendingSend = true;
  neuron.finishLifecycleProjectionPersistence(true);
  NeuronBrainControlStream blocked = {};
  reserveProjectionTransport(blocked);
  suite.expect(projectionLifecycleAck(candidate, 0x7151, revocation.committedAuthorityGeneration, true) &&
      neuron.controlTransportCredentialLifecycleProjection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke &&
      neuron.controlTransportCredentials.self.secretIsZero() &&
      !neuron.beginAcceptedBrainTransportTLS(&blocked) && !blocked.transportAEGISEnabled(),
      "runtime_transport_lifecycle_terminal_revocation_blocks_reconnect_without_tls_fallback");

  ::close(stream.fd);
  ::close(candidate.fd);
  ::close(alternating.fd);
  stream.fd = candidate.fd = alternating.fd = -1;
}

static void testPersistentMachineFragmentRegistry(TestSuite& suite)
{
  constexpr uint128_t localClusterUUID = uint128_t(0x73b1);
  constexpr uint64_t authorityGeneration = 12;
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = localClusterUUID;
  snapshot.masterAuthority.runtimeState.generation = authorityGeneration;
  snapshot.masterAuthority.runtimeState.machineFragmentAssignments.push_back({uint128_t(0x73b2), 0x000001u});
  snapshot.masterAuthority.runtimeState.machineFragmentAssignments.push_back({uint128_t(0x73b3), 0x000002u});

  ScopedPersistentRoot root = {};
  ProdigyPersistentStateStore store(root.path);
  String failure = {};
  const bool saved = store.saveBrainSnapshot(snapshot, &failure);
  store.close();
  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot restored = {};
  const bool restartRoundTrip = saved && reopened.loadBrainSnapshot(restored, &failure) &&
      restored.masterAuthority.runtimeState.machineFragmentAssignments ==
          snapshot.masterAuthority.runtimeState.machineFragmentAssignments;
  reopened.close();

  ProdigyPersistentBrainSnapshot publicSnapshot = {};
  ProdigyPersistentBrainSnapshotSecrets secrets = {};
  String malformedFailure = {};
  ProdigyPersistentBrainSnapshot malformedMachineFragments = snapshot;
  malformedMachineFragments.masterAuthority.runtimeState.machineFragmentAssignments.push_back(
      {uint128_t(0x73b4), 0x01000000u});
  const bool malformedMachineFragmentsWriteRejected =
      !prodigyExtractPersistentBrainSnapshotSecrets(
          malformedMachineFragments, publicSnapshot, secrets, &malformedFailure) &&
      malformedFailure.equals("persistent brain snapshot machine fragment registry is malformed"_ctv);
  ProdigyPersistentBrainSnapshot duplicateMachineFragments = snapshot;
  duplicateMachineFragments.masterAuthority.runtimeState.machineFragmentAssignments[1].fragment =
      duplicateMachineFragments.masterAuthority.runtimeState.machineFragmentAssignments[0].fragment;
  malformedFailure.clear();
  const bool duplicateMachineFragmentsWriteRejected =
      !prodigyExtractPersistentBrainSnapshotSecrets(
          duplicateMachineFragments, publicSnapshot, secrets, &malformedFailure) &&
      malformedFailure.equals("persistent brain snapshot machine fragment registry is malformed"_ctv);
  secrets.clear();

  suite.expect(restartRoundTrip && malformedMachineFragmentsWriteRejected && duplicateMachineFragmentsWriteRejected,
               "runtime_persistence_machine_fragment_registry_roundtrip_and_validation");
}

static void testPersistentLateLaunchHealthGrace(TestSuite& suite)
{
  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = uint128_t(0x74c1);
  auto& state = snapshot.masterAuthority.runtimeState;
  state.generation = 13;
  state.lateLaunchHealthGraces.push_back({uint128_t(0x74c2), 0x74c3000000000001, 1'800'000'000'000});
  ScopedPersistentRoot root = {};
  String failure = {};
  ProdigyPersistentStateStore store(root.path);
  const bool saved = store.saveBrainSnapshot(snapshot, &failure);
  store.close();
  ProdigyPersistentStateStore reopened(root.path);
  ProdigyPersistentBrainSnapshot restored = {};
  suite.expect(saved && reopened.loadBrainSnapshot(restored, &failure) &&
                   restored.masterAuthority.runtimeState.lateLaunchHealthGraces == state.lateLaunchHealthGraces,
               "runtime_persistence_restores_held_launch_with_original_expiry");
  reopened.close();

  ProdigyMasterAuthorityRuntimeState olderState = {};
  olderState.generation = state.generation + 1;
  String bytes = {};
  BitseryEngine::serialize(bytes, olderState);
  auto decoded = state;
  suite.expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded == olderState && decoded.lateLaunchHealthGraces.empty(),
               "runtime_persistence_old_authority_layout_clears_held_launches");

  auto invalid = state;
  invalid.lateLaunchHealthGraces.push_back(invalid.lateLaunchHealthGraces[0]);
  BitseryEngine::serialize(bytes, invalid);
  suite.expect(!BitseryEngine::deserializeSafe(bytes, decoded),
               "runtime_persistence_rejects_duplicate_held_launch_UUIDs");
}

// A worker that exec'd under one master holds that master's carrier binding.
// When that master fails, its successor reaches the worker over a fresh,
// authenticated control stream. Without a re-bind, every reset and route
// replay from the successor is refused and its carrier solicitation goes
// unanswered, so the worker is stranded. The successor may re-bind exactly
// that carrier to itself under a newer authority generation; anything else is
// refused by name and leaves the inherited binding in place.
// Defect 2 (a): a Brain machine's Neuron seals its Brain's exec only under a
// binding from the currently authenticated master on the exact source.
static void testBrainMachineExecCarrierAuthority(TestSuite& suite)
{
  constexpr uint128_t neuronUUID = uint128_t(0x71a1);
  constexpr uint128_t masterUUID = uint128_t(0x71a2);
  PersistenceRing ring = {};
  const ProdigyTransportCredentialBootstrap credentials = projectionCredentialBootstrap(neuronUUID, masterUUID, 10);

  ProdigyWorkerBundleTransitionBinding binding = {};
  binding.operationID = uint128_t(0x5e1a10e0);
  binding.sourceBundleSHA256.assign("1111111111111111111111111111111111111111111111111111111111111111"_ctv);
  binding.targetBundleSHA256.assign("2222222222222222222222222222222222222222222222222222222222222222"_ctv);
  binding.clusterUUID = credentials.self.clusterUUID;
  binding.masterUUID = masterUUID;
  binding.masterBootNs = 1000;
  binding.authorityGeneration = 9;
  suite.expect(prodigyWorkerBundleTransitionBindingValid(binding), "brain_machine_carrier_fixture_binding_valid");

  std::vector<std::unique_ptr<NeuronBrainControlStream>> streams;
  auto withBrainMachine = [&](const char *name, auto&& body) {
    ProjectionReceiptTestNeuron neuron = {};
    NeuronBrainControlStream& stream = *streams.emplace_back(std::make_unique<NeuronBrainControlStream>());
    ProdigyTransportTLSStream remote = {};
    reserveProjectionTransport(stream);
    reserveProjectionTransport(remote);
    const bool authenticated = beginProjectionBrainControlTransport(neuron, stream, remote, credentials);
    suite.expect(authenticated, name);
    if (!authenticated) return;
    stream.connected = true;
    stream.tlsPeerVerified = true;
    stream.tlsPeerUUID = masterUUID;
    stream.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    stream.isFixedFile = false;
    stream.pendingSend = true;
    neuron.brain = &stream;
    neuron.isBrain = true;
    neuron.inheritWorkerExecCarrierForTest(binding, binding.sourceBundleSHA256);
    neuron.dropWorkerExecCarrierForTest();
    neuron.holdBrainMachineBindingForTest(binding, stream.ioGeneration);
    body(neuron, stream);
    neuron.brain = nullptr;
    if (!Ring::socketIsClosing(&stream)) ::close(stream.fd);
  };
  using Seal = NeuronBase::BundleExecCarrierSeal;

  withBrainMachine("brain_machine_carrier_current_authenticates", [&](auto& neuron, auto& stream) {
    suite.expect(neuron.brainMachineBindingCurrentForTest(), "brain_machine_binding_current_from_its_master");
    stream.tlsPeerUUID = neuronUUID;
    suite.expect(!neuron.brainMachineBindingCurrentForTest(), "brain_machine_binding_requires_its_master_as_peer");
    stream.tlsPeerUUID = masterUUID;
    neuron.isBrain = false;
    ProdigyPreparedBundleInstall install;
    install.bundleDigest = binding.targetBundleSHA256;
    suite.expect(!neuron.brainMachineBindingCurrentForTest() &&
                     neuron.sealBrainMachineBundleExecCarrier(install) == Seal::unbound,
                 "worker_neuron_never_seals_a_brain_machine_carrier");
    neuron.isBrain = true;
  });
  withBrainMachine("brain_machine_carrier_source_authenticates", [&](auto& neuron, auto&) {
    neuron.inheritWorkerExecCarrierForTest(binding, binding.targetBundleSHA256);
    neuron.dropWorkerExecCarrierForTest();
    suite.expect(!neuron.brainMachineBindingCurrentForTest(), "brain_machine_binding_requires_the_installed_source");
  });
  withBrainMachine("brain_machine_carrier_unbound_authenticates", [&](auto& neuron, auto&) {
    neuron.holdBrainMachineBindingForTest({}, 0);
    ProdigyPreparedBundleInstall install;
    install.bundleDigest = binding.targetBundleSHA256;
    suite.expect(neuron.sealBrainMachineBundleExecCarrier(install) == Seal::unbound && !neuron.workerExecCarrierHeldForTest(),
                 "brain_machine_without_a_binding_execs_without_a_carrier");
  });
  withBrainMachine("brain_machine_carrier_wrong_target_authenticates", [&](auto& neuron, auto&) {
    ProdigyPreparedBundleInstall install;
    install.bundleDigest = binding.sourceBundleSHA256;
    suite.expect(neuron.sealBrainMachineBundleExecCarrier(install) == Seal::refused &&
                     neuron.brainMachineBindingForTest().empty() && !neuron.workerExecCarrierHeldForTest(),
                 "brain_machine_refuses_a_carrier_for_another_prepared_target");
  });
  withBrainMachine("brain_machine_carrier_unprovable_install_authenticates", [&](auto& neuron, auto&) {
    // An install that was never prepared cannot prove its predecessor.
    ProdigyPreparedBundleInstall install;
    install.bundleDigest = binding.targetBundleSHA256;
    suite.expect(neuron.sealBrainMachineBundleExecCarrier(install) == Seal::refused &&
                     neuron.brainMachineBindingForTest().empty() && !neuron.workerExecCarrierHeldForTest(),
                 "brain_machine_refuses_a_carrier_without_a_provable_predecessor");
  });

  // The master-issued binding (marker 2) on a Brain machine: store-only.
  auto deliver = [](ProjectionReceiptTestNeuron& neuron, auto... args) {
    String frame = {};
    Message::construct(frame, args...);
    neuron.neuronHandler(reinterpret_cast<Message *>(frame.data()));
  };
  auto encode = [](const ProdigyWorkerBundleTransitionBinding& value) {
    auto wire = value;
    String encoded = {};
    (void)BitseryEngine::serialize(encoded, wire);
    return encoded;
  };
  auto storeReceipts = [&](NeuronBrainControlStream& stream, uint32_t& others) {
    uint32_t stored = 0;
    others = 0;
    for (uint64_t offset = 0; offset + sizeof(Message) <= stream.wBuffer.size();)
    {
      auto *message = reinterpret_cast<Message *>(stream.wBuffer.data() + offset);
      if (message->size < sizeof(Message)) break;
      ProdigyIngressValidation::WorkerBundleResetReceipt receipt = {};
      if (message->topic == uint16_t(NeuronTopic::transitionToNewBundle) &&
          ProdigyIngressValidation::decodeWorkerBundleResetReceipt(message->args, message->terminal(), receipt) &&
          receipt.marker == ProdigyIngressValidation::solicitWorkerBundleResetReceipt && receipt.binding == binding)
        stored += 1;
      else
        others += 1;
      offset += message->size;
    }
    return stored;
  };
  withBrainMachine("brain_machine_binding_receipt_authenticates", [&](auto& neuron, auto& stream) {
    neuron.holdBrainMachineBindingForTest({}, 0);
    uint32_t others = 0;
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::boundWorkerBundleTransition,
            encode(binding));
    suite.expect(neuron.brainMachineBindingForTest() == binding && neuron.brainMachineBindingCurrentForTest() &&
                     !neuron.workerExecCarrierHeldForTest() && !neuron.brainCommandsRejectedForTest() &&
                     storeReceipts(stream, others) == 1 && others == 0,
                 "brain_machine_neuron_stores_the_binding_and_acknowledges_only_that");
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::boundWorkerBundleTransition,
            encode(binding));
    suite.expect(neuron.brainMachineBindingForTest() == binding && storeReceipts(stream, others) == 2 && others == 0,
                 "brain_machine_neuron_reacknowledges_the_binding_it_holds");
  });
  withBrainMachine("brain_machine_binding_foreign_master_authenticates", [&](auto& neuron, auto& stream) {
    neuron.holdBrainMachineBindingForTest({}, 0);
    auto foreign = binding;
    foreign.masterUUID = neuronUUID;
    uint32_t others = 0;
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::boundWorkerBundleTransition,
            encode(foreign));
    suite.expect(neuron.brainMachineBindingForTest().empty() && storeReceipts(stream, others) == 0 && others == 0,
                 "brain_machine_neuron_refuses_a_binding_not_from_its_master");
  });
  withBrainMachine("brain_machine_binding_inherited_authenticates", [&](auto& neuron, auto& stream) {
    neuron.holdBrainMachineBindingForTest({}, 0);
    auto older = binding;
    older.operationID = uint128_t(0x5e1a10df);
    neuron.inheritWorkerExecCarrierForTest(older, binding.sourceBundleSHA256);
    uint32_t others = 0;
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::boundWorkerBundleTransition,
            encode(binding));
    suite.expect(neuron.brainMachineBindingForTest().empty() && storeReceipts(stream, others) == 0 && others == 0 &&
                     neuron.inheritedWorkerCarrierBindingForTest() && *neuron.inheritedWorkerCarrierBindingForTest() == older,
                 "brain_machine_neuron_keeps_an_unretired_carrier_binding");
  });
  for (auto& stream : streams) (void)stream.release();
}

static void testPromotedMasterRebindsInheritedWorkerCarrier(TestSuite& suite)
{
  constexpr uint128_t neuronUUID = uint128_t(0x7191);
  constexpr uint128_t promotedUUID = uint128_t(0x7192);
  constexpr uint128_t crashedUUID = uint128_t(0x7193);
  PersistenceRing ring = {};
  const ProdigyTransportCredentialBootstrap credentials = projectionCredentialBootstrap(neuronUUID, promotedUUID, 10);

  ProdigyWorkerBundleTransitionBinding crashed = {};
  crashed.operationID = uint128_t(0x5e1a0c40);
  crashed.sourceBundleSHA256.assign("1111111111111111111111111111111111111111111111111111111111111111"_ctv);
  crashed.targetBundleSHA256.assign("2222222222222222222222222222222222222222222222222222222222222222"_ctv);
  crashed.clusterUUID = credentials.self.clusterUUID;
  crashed.masterUUID = crashedUUID;
  crashed.masterBootNs = 1000;
  crashed.authorityGeneration = 7;
  ProdigyWorkerBundleTransitionBinding promoted = crashed;
  promoted.masterUUID = promotedUUID;
  promoted.masterBootNs = 2000;
  promoted.authorityGeneration = 8;
  suite.expect(prodigyWorkerBundleTransitionBindingValid(crashed) &&
                   prodigyWorkerBundleTransitionBindingValid(promoted),
               "worker_carrier_rebind_fixture_bindings_valid");

  // One fresh post-exec worker per case, reached by the promoted master over
  // a real AEGIS-authenticated control stream.
  // Ring tracks a queued close by the stream's address and this fixture never
  // drives the ring, so a refused case would leave its address "closing" for
  // every later case. Each case owns a stream at an address never reused.
  std::vector<std::unique_ptr<NeuronBrainControlStream>> streams;
  auto withWorker = [&](const char *name, auto&& body) {
    ProjectionReceiptTestNeuron neuron = {};
    NeuronBrainControlStream& stream = *streams.emplace_back(std::make_unique<NeuronBrainControlStream>());
    ProdigyTransportTLSStream remote = {};
    reserveProjectionTransport(stream);
    reserveProjectionTransport(remote);
    const bool authenticated = beginProjectionBrainControlTransport(neuron, stream, remote, credentials);
    suite.expect(authenticated, name);
    if (!authenticated) return;
    stream.connected = true;
    stream.tlsPeerVerified = true;
    stream.tlsPeerUUID = promotedUUID;
    stream.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    stream.isFixedFile = false;
    // The assertions read the queued frames; suppress send submission.
    stream.pendingSend = true;
    neuron.brain = &stream;
    neuron.inheritWorkerExecCarrierForTest(crashed, crashed.targetBundleSHA256);
    suite.expect(!Ring::socketIsClosing(&stream), "worker_carrier_rebind_fixture_stream_starts_open");
    body(neuron, stream);
    neuron.brain = nullptr;
    if (!Ring::socketIsClosing(&stream)) ::close(stream.fd);
  };
  auto deliver = [](ProjectionReceiptTestNeuron& neuron, auto... args) {
    String frame = {};
    Message::construct(frame, args...);
    neuron.neuronHandler(reinterpret_cast<Message *>(frame.data()));
  };
  auto encode = [](const ProdigyWorkerBundleTransitionBinding& binding) {
    auto wire = binding;
    String encoded = {};
    (void)BitseryEngine::serialize(encoded, wire);
    return encoded;
  };
  auto boundReset = [&](const ProdigyWorkerBundleTransitionBinding& binding) {
    ProdigyBoundWorkerSwitchboardReset proof = {};
    proof.binding = binding;
    proof.machineUUID = neuronUUID;
    proof.sequence = 1;
    String serialized = {};
    (void)BitseryEngine::serialize(serialized, proof);
    return serialized;
  };
  auto solicitationAnswered = [&](NeuronBrainControlStream& stream, const ProdigyWorkerBundleTransitionBinding& expected) {
    if (stream.wBuffer.size() < sizeof(Message)) return false;
    auto *message = reinterpret_cast<Message *>(stream.wBuffer.data());
    ProdigyIngressValidation::WorkerBundleResetReceipt receipt = {};
    return message->topic == uint16_t(NeuronTopic::transitionToNewBundle) &&
        ProdigyIngressValidation::decodeWorkerBundleResetReceipt(message->args, message->terminal(), receipt) &&
        receipt.marker == ProdigyIngressValidation::solicitWorkerBundleResetReceipt && receipt.binding == expected;
  };
  auto keepsCrashed = [&](ProjectionReceiptTestNeuron& neuron) {
    const auto *binding = neuron.inheritedWorkerCarrierBindingForTest();
    return binding && *binding == crashed;
  };

  // Without a re-bind the promoted master cannot reach the inherited carrier.
  withWorker("worker_carrier_refusal_unbound_reset_authenticates", [&](auto& neuron, auto&) {
    deliver(neuron, NeuronTopic::resetSwitchboardState);
    suite.expect(neuron.brainCommandsRejectedForTest() && keepsCrashed(neuron),
                 "inherited_carrier_refuses_promoted_master_unbound_reset");
  });
  withWorker("worker_carrier_refusal_bound_reset_authenticates", [&](auto& neuron, auto&) {
    deliver(neuron, NeuronTopic::resetSwitchboardState, boundReset(promoted));
    suite.expect(neuron.brainCommandsRejectedForTest() && keepsCrashed(neuron),
                 "inherited_carrier_refuses_reset_bound_to_promoted_master");
  });
  withWorker("worker_carrier_refusal_crashed_binding_authenticates", [&](auto& neuron, auto&) {
    deliver(neuron, NeuronTopic::resetSwitchboardState, boundReset(crashed));
    suite.expect(neuron.brainCommandsRejectedForTest() && keepsCrashed(neuron),
                 "inherited_carrier_refuses_crashed_master_binding_from_promoted_stream");
  });
  withWorker("worker_carrier_refusal_solicitation_authenticates", [&](auto& neuron, auto& stream) {
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::solicitWorkerBundleResetReceipt);
    suite.expect(stream.wBuffer.size() == 0 && !neuron.brainCommandsRejectedForTest() && keepsCrashed(neuron),
                 "inherited_carrier_leaves_promoted_master_solicitation_unanswered");
  });

  // The promoted master re-binds the exact carrier, and then owns it.
  withWorker("worker_carrier_rebind_authenticates", [&](auto& neuron, auto& stream) {
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::rebindWorkerBundleResetCarrier,
            encode(promoted));
    const auto *binding = neuron.inheritedWorkerCarrierBindingForTest();
    suite.expect(binding && *binding == promoted && !neuron.brainCommandsRejectedForTest() && stream.wBuffer.size() == 0,
                 "promoted_master_rebinds_inherited_worker_carrier");
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::solicitWorkerBundleResetReceipt);
    suite.expect(solicitationAnswered(stream, promoted),
                 "rebound_carrier_answers_promoted_master_solicitation");
    stream.wBuffer.clear();
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::rebindWorkerBundleResetCarrier,
            encode(promoted));
    auto again = promoted;
    again.authorityGeneration += 1;
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::rebindWorkerBundleResetCarrier,
            encode(again));
    suite.expect(*neuron.inheritedWorkerCarrierBindingForTest() == promoted,
                 "rebound_carrier_refuses_rebind_once_engaged_on_the_stream");
  });

  // Anything other than that exact carrier from that master is refused.
  struct Refusal { const char *name; std::function<void(ProdigyWorkerBundleTransitionBinding&)> mutate;
                   uint128_t streamPeer; };
  const Refusal refusals[] = {
      {"rebind_refuses_another_operation", [](auto& b) { b.operationID += 1; }, promotedUUID},
      {"rebind_refuses_another_target_bundle", [](auto& b) {
         b.targetBundleSHA256.assign("3333333333333333333333333333333333333333333333333333333333333333"_ctv); }, promotedUUID},
      {"rebind_refuses_another_source_bundle", [](auto& b) {
         b.sourceBundleSHA256.assign("4444444444444444444444444444444444444444444444444444444444444444"_ctv); }, promotedUUID},
      {"rebind_refuses_another_cluster", [](auto& b) { b.clusterUUID += 1; }, promotedUUID},
      {"rebind_refuses_an_older_or_equal_authority_generation", [&](auto& b) {
         b.authorityGeneration = crashed.authorityGeneration; }, promotedUUID},
      {"rebind_refuses_a_master_other_than_the_stream_peer", [](auto&) {}, crashedUUID},
      {"rebind_refuses_a_binding_naming_another_master", [&](auto& b) { b.masterUUID = crashedUUID; }, promotedUUID},
  };
  for (const auto& refusal : refusals)
  {
    withWorker(refusal.name, [&](auto& neuron, auto& stream) {
      auto offered = promoted;
      refusal.mutate(offered);
      stream.tlsPeerUUID = refusal.streamPeer;
      deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::rebindWorkerBundleResetCarrier,
              encode(offered));
      stream.tlsPeerUUID = promotedUUID;
      suite.expect(keepsCrashed(neuron) && stream.wBuffer.size() == 0, refusal.name);
    });
  }
  withWorker("rebind_refuses_without_an_inherited_carrier", [&](auto& neuron, auto& stream) {
    neuron.dropWorkerExecCarrierForTest();
    deliver(neuron, NeuronTopic::transitionToNewBundle, ProdigyIngressValidation::rebindWorkerBundleResetCarrier,
            encode(promoted));
    suite.expect(!neuron.inheritedWorkerCarrierBindingForTest() && stream.wBuffer.size() == 0,
                 "rebind_refuses_without_an_inherited_carrier");
  });
  // A refused stream may still have a queued close naming its address; keep
  // every stream alive for the rest of the process.
  for (auto& stream : streams) (void)stream.release();
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "acme-lineage-byte-backpressure",
        "application-id-candidate",
        "authority-commit-backpressure",
        "brain-machine-exec-carrier",
        "bundle-exec-runtime-snapshot",
        "local-recovery-artifact-lease",
        "local-recovery-backpressure",
        "machine-fragment-registry",
        "management-endpoint",
        "metric-checkpoint",
        "ordinary-snapshot-backpressure",
        "reentrant-update-persistence",
        "reservation-profile-snapshot",
        "serving-record-projection",
        "snapshot-capture-scale",
        "stateupload-inventory-diagnostics",
        "topology-snapshot-overlap",
        "worker-carrier-rebind",
        "writer-schema-detachment"}) == false) return 2;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "serving-record-projection") == 0)
  {
    TestSuite suite;
    testServingRecordProjection(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "application-id-candidate") == 0)
  {
    TestSuite suite;
    testApplicationIDCandidateProjection(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;
  suite.expect(std::string(reinterpret_cast<const char *>(persistentStateStore.path().data()), persistentStateStore.path().size()) ==
                   runtimePersistenceUnitGlobalStateRoot.state,
               "runtime_global_state_store_stays_in_test_root");
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "brain-machine-exec-carrier") == 0)
  {
    testBrainMachineExecCarrierAuthority(suite);
    std::printf("BRAIN_MACHINE_EXEC_CARRIER_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "worker-carrier-rebind") == 0)
  {
    testPromotedMasterRebindsInheritedWorkerCarrier(suite);
    std::printf("WORKER_CARRIER_REBIND_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "bundle-exec-runtime-snapshot") == 0)
  {
    testBundleExecPersistsResetRuntimeCoordinator(suite);
    testBundleExecRetriesLocalStateBackpressure(suite);
    testBundleExecDigestWaitsForArtifactSlot(suite);
    std::printf("BUNDLE_EXEC_RUNTIME_SNAPSHOT_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "reservation-profile-snapshot") == 0)
  {
    testSnapshotReservationProfileNormalizesTopologyCapacity(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "machine-fragment-registry") == 0)
  {
    testPersistentMachineFragmentRegistry(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "snapshot-capture-scale") == 0)
  {
    measureSnapshotCaptureAtScale(suite, 20, 10, 200);
    measureSnapshotCaptureAtScale(suite, 200, 100, 2000);
    measureSnapshotCaptureAtScale(suite, 400, 200, 4000);
    measureSnapshotCaptureAtScale(suite, 400, 200, 4000, 50);
    measureSnapshotCaptureAtScale(suite, 400, 200, 4000, 200);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "stateupload-inventory-diagnostics") == 0)
  {
    testAuthenticatedStateUploadInventoryDiagnostics(suite);
    testVolatileStatelessPlannerReservationRecoveryBarrier(suite);
    std::printf("STATEUPLOAD_INVENTORY_DIAGNOSTICS_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  testExplicitBrainSnapshotResetSkipsInvalidSnapshotDecode(suite);
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "reentrant-update-persistence") == 0)
  {
    testProductionUpdateProgressDefersReentrantPersistenceUntilArtifactLeaseReleases(suite);
    std::printf("REENTRANT_UPDATE_PERSISTENCE_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "local-recovery-artifact-lease") == 0)
  {
    testLocalBundleRecoveryDefersCheckpointUntilArtifactLeaseReleases(suite);
    std::printf("LOCAL_RECOVERY_ARTIFACT_LEASE_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "authority-commit-backpressure") == 0)
  {
    testAuthorityCommitWaitsOutWriterBackpressure(suite);
    testAuthorityCommitBurstCoalesces(suite);
    std::printf("AUTHORITY_COMMIT_BACKPRESSURE_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "local-recovery-backpressure") == 0)
  {
    testLocalBundleRecoveryRetriesOnlySynchronousBackpressure(suite);
    std::printf("LOCAL_RECOVERY_BACKPRESSURE_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "topology-snapshot-overlap") == 0)
  {
    testProductionTopologySnapshotOverlap(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "ordinary-snapshot-backpressure") == 0)
  {
    testProductionOrdinarySnapshotBackpressureCoalesces(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "acme-lineage-byte-backpressure") == 0)
  {
    testProductionACMELineageByteBackpressureRecoversAndRestores(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "writer-schema-detachment") == 0)
  {
    testPersistentWriterPreservesTransportLifecycleSchema(suite);
    testPersistentWriterDetachesViewBackedSchemaFields(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "management-endpoint") == 0)
  {
    testManagementEndpointStoreRoundTrip(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "metric-checkpoint") == 0)
  {
    testMetricCheckpointPersistence(suite);
    testLargeMetricHistoryUsesImmutableAsyncCapture(suite);
    return suite.failed == 0 ? 0 : 1;
  }
  testServingRecordProjection(suite);
  testApplicationIDCandidateProjection(suite);
  testProductionUpdateProgressDefersReentrantPersistenceUntilArtifactLeaseReleases(suite);
  testLocalBundleRecoveryDefersCheckpointUntilArtifactLeaseReleases(suite);
  testLocalBundleRecoveryRetriesOnlySynchronousBackpressure(suite);
  testAuthorityCommitWaitsOutWriterBackpressure(suite);
  testAuthorityCommitBurstCoalesces(suite);
  testAuthenticatedStateUploadInventoryDiagnostics(suite);
  testVolatileStatelessPlannerReservationRecoveryBarrier(suite);
  testFollowerMetricIngestionTrimsBeforePersistence(suite);
  testLargeMetricHistoryUsesImmutableAsyncCapture(suite);
  testMetricCheckpointPersistence(suite);
  testProductionPersistenceAPI(suite);
  testPersistentWriterPreservesTransportLifecycleSchema(suite);
  testManagementEndpointStoreRoundTrip(suite);
  testTerminalLocalBrainFenceOverridesOlderSnapshot(suite);
  testProductionPersistenceAdmissionFromArtifactCompletion(suite);
  testProductionOrdinarySnapshotBackpressureCoalesces(suite);
  testProductionACMELineageByteBackpressureRecoversAndRestores(suite);
  testProductionTopologySnapshotOverlap(suite);
  testPersistentWriterDetachesViewBackedSchemaFields(suite);
  testPersistentWriterRetainedAccountingChargesManyShortStrings(suite);
  testNeuronOSUpdateUsesOwnedReceiptDrivenRequest(suite);
  testRuntimeAwareBrainActivatesOnlyTheAsyncPersistenceOwner(suite);
  testRuntimeProvisioningCallsStayIndependent(suite);
  testRuntimeAwareBrainDefersProviderReplacementAcrossSuspension(suite);
  testRuntimeAwareNeuronActivatesOnlyTheAsyncPersistenceOwner(suite);
  testBootPersistenceAdmissionRejectionHasNoReceipt(suite);
  testNeuronTransportCredentialPeerProjectionDurabilityAndStreamFence(suite);
  testNeuronStatefulReseedRelayRequiresAuthenticatedAEGISMaster(suite);
  testPromotedMasterRebindsInheritedWorkerCarrier(suite);
  testBrainMachineExecCarrierAuthority(suite);
  testNeuronTransportCredentialLifecycleProjectionDurabilityAndCandidateFence(suite);
  testPersistentMachineFragmentRegistry(suite);
  testPersistentLateLaunchHealthGrace(suite);
  testBundleExecPersistsResetRuntimeCoordinator(suite);
  testBundleExecRetriesLocalStateBackpressure(suite);
  testBundleExecDigestWaitsForArtifactSlot(suite);
  return suite.failed == 0 ? 0 : 1;
}
