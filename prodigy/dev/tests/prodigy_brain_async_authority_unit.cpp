#include <prodigy/dev/tests/test_selector.h>
#include <cstdint>
#include <time.h>

// Change only this fixture's wall-clock reads. Kernel Ring deadlines and the
// host/guest clocks remain untouched, so a clock correction is deterministic.
static int64_t peerTestRealtimeOffsetSeconds = 0;
static int peerTestClockGettime(clockid_t clock, struct timespec *value) noexcept
{
  const int result = ::clock_gettime(clock, value);
  if (result == 0 && clock == CLOCK_REALTIME) value->tv_sec += peerTestRealtimeOffsetSeconds;
  return result;
}
#define clock_gettime peerTestClockGettime
#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/neuron.hub.h>
#include <prodigy/brain/brain.h>
#include <prodigy/persistent.writer.h>
#undef clock_gettime

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <thread>
#include <vector>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

using Clock = std::chrono::steady_clock;
static uint64_t micros(Clock::duration duration)
{
  return std::chrono::duration_cast<std::chrono::microseconds>(duration).count();
}
class Suite {
public:
  int failed = 0;
  void expect(bool ok, const char *name)
  {
    dprintf(ok ? STDOUT_FILENO : STDERR_FILENO, "%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++failed;
  }
};

class TestRing final : public TimeoutDispatcher {
public:
  RingDispatcher dispatcher;
  TimeoutPacket tick = {}, deadline = {}, drain = {};
  std::function<void()> onTick;
  bool timedOut = false;
  TestRing()
  {
    Ring::interfacer = &dispatcher; Ring::lifecycler = &dispatcher;
    Ring::exit = false; Ring::shuttingDown = false;
    Ring::createRing(64, 128, 8, 2, -1, -1, 8);
    tick.dispatcher = deadline.dispatcher = drain.dispatcher = this;
  }
  void arm(TimeoutPacket& packet, uint64_t ms)
  {
    packet.clear(); packet.setTimeoutMs(ms); Ring::queueTimeout(&packet);
  }
  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet == &tick && onTick) onTick();
    if (packet == &deadline) { timedOut = true; Ring::exit = true; }
    if (packet == &drain) Ring::exit = true;
  }
  void drainStoppedIO()
  {
    onTick = {}; arm(drain, 25); Ring::exit = false; Ring::start();
  }
  void shutdown()
  {
    Ring::shutdownForExec();
  }
  ~TestRing()
  {
    // Peer cleanup still uses the dispatcher after kernel Ring teardown.
    Ring::interfacer = nullptr; Ring::lifecycler = nullptr;
    RingDispatcher::dispatcher = nullptr;
  }
};

class LocalNeuron final : public NeuronBase {
public:
  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String *) override { return false; }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
};

enum class Scenario { success, snapshotFailure, bootFailure, epochChange, reusedConnection, ownershipFailure, ownershipEpochChange };
static const char *scenarioName(Scenario scenario)
{
  switch (scenario) {
    case Scenario::success: return "success";
    case Scenario::snapshotFailure: return "snapshot-failure";
    case Scenario::bootFailure: return "boot-failure";
    case Scenario::epochChange: return "authority-epoch-change";
    case Scenario::reusedConnection: return "disconnected-reused-connection";
    case Scenario::ownershipFailure: return "ownership-failure";
    case Scenario::ownershipEpochChange: return "ownership-epoch-change";
  }
  return "invalid";
}

class AsyncAuthorityBrain final : public Brain {
public:
  ProdigyPersistentStateWriter *writer = nullptr;
  std::atomic<bool> ownershipDurable = false, snapshotDurable = false, bootDurable = false;
  uint32_t applied = 0, claimCalls = 0, candidateCalls = 0, completions = 0;
  bool effectBeforeDurability = false;

  void respinApplication(ApplicationDeployment *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  void spinApplicationFin(ApplicationDeployment *) override {}
  void onMasterAuthorityRuntimeStateApplied() override
  {
    ++applied;
    effectBeforeDurability |= !ownershipDurable || !snapshotDurable || !bootDurable;
  }
  bool usesAsyncMasterAuthorityPersistence() const override { return true; }
  UpdateSelfPersistenceAdmission claimLocalClusterOwnershipAsync(
      uint128_t clusterUUID, std::function<void(bool)> completion) override
  {
    ++claimCalls;
    ProdigyPersistentLocalBrainState local;
    local.uuid = selfBrainUUID(); local.ownerClusterUUID = clusterUUID;
    const uint64_t retainedBytes = 4 * sizeof(local) + 4096;
    const ProdigyArtifactIO::Admission admission = writer->admission(retainedBytes);
    if (admission == ProdigyArtifactIO::Admission::jobCapacity ||
        admission == ProdigyArtifactIO::Admission::byteCapacity)
      return UpdateSelfPersistenceAdmission::backpressured;
    if (admission != ProdigyArtifactIO::Admission::admitted)
      return UpdateSelfPersistenceAdmission::rejected;
    const bool submitted = writer->submitLocalBrainState(std::move(local), retainedBytes,
        [this, completion = std::move(completion)](auto&& result) mutable {
          completion(result.durable); ++completions;
        });
    return submitted ? UpdateSelfPersistenceAdmission::admitted : UpdateSelfPersistenceAdmission::rejected;
  }
  bool persistMasterAuthorityTransitionCandidate(const ProdigyMasterAuthorityStateTransition& candidate,
                                                 std::function<void(bool)> completion) override
  {
    ++candidateCalls;
    effectBeforeDurability |= !ownershipDurable;
    ProdigyPersistentBrainSnapshot snapshot;
    snapshot.brainConfig = candidate.brainConfig;
    snapshot.masterAuthority.runtimeState = candidate.runtimeState;
    // This tiny fixture has one empty machine witness, no artifacts or secrets.
    const uint64_t retainedBytes = 4 * sizeof(snapshot) + 4 * sizeof(ProdigyPersistentBootState) + 65536;
    return writer->submitSnapshot(std::move(snapshot), {}, retainedBytes,
        [this, completion = std::move(completion)](auto&& result) mutable {
          completion(result.durable && result.snapshotDurable && result.bootStateDurable); ++completions;
        });
  }
  void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
  {
    // Exercise the production master receipt shape: master changes snapshot the
    // current authority state before the writer can acknowledge it.
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig = brainConfig;
    snapshot.masterAuthority.runtimeState = masterAuthorityRuntimeState;
    const uint64_t retainedBytes = 4 * sizeof(snapshot) + 4 * sizeof(ProdigyPersistentBootState) + 65536;
    const bool admitted = writer->submitSnapshot(std::move(snapshot), {}, retainedBytes,
        [completion](auto&& result) mutable {
          if (completion) completion(result.durable && result.snapshotDurable && result.bootStateDurable);
        });
    if (!admitted && completion) completion(false);
  }
};

// Both endpoints use the production framing parser, including partial/coalesced
// reads. The Ring endpoint is dispatched by Brain::recvHandler/sendHandler.
class PeerFixture {
public:
  BrainView peer, received;
  int fds[2] = {-1, -1};
  bool open(Brain& brain, uint128_t uuid, bool master)
  {
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) != 0) return false;
    peer.fd = fds[0]; peer.fslot = Ring::adoptProcessFDIntoFixedFileSlot(fds[0], false);
    if (peer.fslot < 0) return false;
    peer.isFixedFile = true; peer.connected = true; peer.registrationFresh = true;
    peer.uuid = uuid; peer.boottimens = 1; peer.isMasterBrain = master;
    peer.existingMasterUUID = master ? uuid : uint128_t(0xCA11);
    brain.brains.insert(&peer);
    RingDispatcher::installMultiplexee(&peer, &brain);
    Ring::queueRecv(&peer);
    return true;
  }
  bool send(const String& frame)
  {
    return ::send(fds[1], frame.data(), frame.size(), MSG_NOSIGNAL) == ssize_t(frame.size());
  }
  template <typename Handler> bool read(Handler&& handler)
  {
    for (;;)
    {
      const ssize_t count = ::recv(fds[1], received.rBuffer.pTail(), received.rBuffer.remainingCapacity(), MSG_DONTWAIT);
      if (count < 0) return errno == EAGAIN || errno == EWOULDBLOCK;
      if (count == 0) return false;
      received.rBuffer.advance(count);
      bool failed = false;
      received.extractMessages<Message>([&](Message *message, bool&) { handler(message); },
          true, UINT32_MAX, 16, ProdigyWire::maxControlFrameBytes, failed);
      if (failed) return false;
    }
  }
  void closeAfterRingShutdown(Brain& brain)
  {
    brain.brains.erase(&peer); RingDispatcher::eraseMultiplexee(&peer);
    if (fds[0] >= 0) ::close(fds[0]);
    if (fds[1] >= 0) ::close(fds[1]);
  }
};

static int runScenario(Scenario scenario)
{
  Suite suite;
  dprintf(STDOUT_FILENO, "SCENARIO: %s\n", scenarioName(scenario));
  std::filesystem::create_directories(".run");
  char scratch[] = ".run/prodigy-brain-async-authority-XXXXXX";
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "private_store_created");
  if (!created) return 1;
  String path; path.assign(created);
  TestRing ring;
  ProdigyPersistentStateStore store(path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "artifact_worker_started");
  if (!io) return 1;
  LocalNeuron neuron; neuron.uuid = 0xF011; thisNeuron = &neuron;
  AsyncAuthorityBrain brain;
  brain.boottimens = 5; brain.noMasterYet = false; brain.brainConfig.clusterUUID = 0x42;
  const bool holdOwnership = scenario == Scenario::ownershipFailure || scenario == Scenario::ownershipEpochChange;
  std::atomic<bool> entered = false, release = false;
  std::atomic<uint64_t> actualHoldUs = 0;
  ProdigyPersistentStateWriter writer(store, *io, [&](auto& stateStore, auto& request) {
    if (request.writeLocalState == holdOwnership)
    {
      const auto started = Clock::now(); entered = true;
      // A bounded injected storage stall. The Ring releases it after 250 ms
      // and thirty heartbeats; the bound only keeps a broken fixture from
      // stranding teardown.
      while (!release && Clock::now() - started < std::chrono::seconds(30))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      actualHoldUs = micros(Clock::now() - started);
    }
    if (request.writeLocalState)
    {
      if (scenario == Scenario::ownershipFailure) { request.result.failure.assign("injected ownership write failure"_ctv); return; }
      request.result.durable = stateStore.saveLocalBrainState(request.localState, &request.result.failure);
      brain.ownershipDurable = request.result.durable;
      return;
    }
    if (scenario == Scenario::snapshotFailure) { request.result.failure.assign("injected snapshot write failure"_ctv); return; }
    if (!stateStore.saveBrainSnapshot(request.snapshot, &request.result.failure)) return;
    request.result.snapshotDurable = true; request.result.durable = true; brain.snapshotDurable = true;
    if (scenario == Scenario::bootFailure) { request.result.failure.assign("injected boot write failure"_ctv); return; }
    request.result.bootStateDurable = stateStore.saveBootState(request.bootState, &request.result.failure);
    brain.bootDurable = request.result.bootStateDurable;
  });
  brain.writer = &writer;
  PeerFixture authority, control;
  suite.expect(authority.open(brain, 0xCA11, true) && control.open(brain, 0xCA12, false), "ring_peer_connections_open");
  ProdigyMasterAuthorityStateTransition transition;
  transition.brainConfig.clusterUUID = 0x42; transition.runtimeState.generation = 1;
  ProdigyPersistentUpdateSelfMachineRecoveryWitness witness;
  witness.machineUUID = 0x99;
  transition.runtimeState.updateSelf.machineRecoveryWitnesses.push_back(witness);
  String serialized, expectedDigest, inbound;
  BitseryEngine::serialize(serialized, transition);
  prodigyComputeSHA256Hex(serialized, expectedDigest);
  Message::construct(inbound, BrainTopic::replicateMasterAuthorityState, serialized);
  suite.expect(authority.send(inbound), "replication_frame_sent_over_socket");

  const bool succeeds = scenario == Scenario::success;
  std::vector<uint64_t> heartbeatUs, timerUs;
  uint32_t acknowledgments = 0, blockedTicks = 0, heartbeatsDuringHold = 0;
  uint64_t pendingNonce = 0;
  bool earlyEffect = false, injected = false, wireValid = true, heldStarted = false, settled = false;
  auto heldAt = Clock::now(), heartbeatAt = heldAt, lastTick = heldAt, settledAt = heldAt;
  ring.onTick = [&] {
    const auto now = Clock::now();
    if (entered && !heldStarted) { heldStarted = true; heldAt = now; lastTick = now; }
    wireValid &= authority.read([&](Message *message) {
      if (BrainTopic(message->topic) != BrainTopic::replicateMasterAuthorityState) { wireValid = false; return; }
      uint8_t *args = message->args; String value;
      Message::extractToStringView(args, value);
      ProdigyMasterAuthorityStateTransitionAck ack;
      wireValid &= BitseryEngine::deserializeSafe(value, ack) && ack.generation == 1 &&
                   ack.peerUUID == neuron.uuid && ack.peerBootNs == brain.boottimens && ack.transitionDigest.equals(expectedDigest);
      ++acknowledgments;
      earlyEffect |= !brain.ownershipDurable || !brain.snapshotDurable || !brain.bootDurable || !brain.applied;
    });
    wireValid &= control.read([&](Message *message) {
      uint8_t *args = message->args; bool response = false; uint64_t nonce = 0;
      const bool valid = BrainTopic(message->topic) == BrainTopic::peerHeartbeat &&
          Message::extractArg<ArgumentNature::fixed>(args, response) && Message::extractArg<ArgumentNature::fixed>(args, nonce) &&
          response && pendingNonce != 0 && nonce == pendingNonce;
      wireValid &= valid;
      if (valid)
      {
        heartbeatUs.push_back(micros(now - heartbeatAt)); pendingNonce = 0;
        if (entered && !release) ++heartbeatsDuringHold;
      }
    });
    if (heldStarted && !release)
    {
      ++blockedTicks; timerUs.push_back(micros(now - lastTick)); lastTick = now;
      earlyEffect |= brain.applied != 0 || brain.masterAuthorityRuntimeStateDurable ||
          brain.masterAuthorityRuntimeState.generation != 0 || acknowledgments != 0 ||
          Brain::hasUpdateSelfRecoveryWitness(brain.capturePersistentUpdateSelfState());
      if (holdOwnership) earlyEffect |= brain.candidateCalls != 0;
      if (!injected)
      {
        if (scenario == Scenario::epochChange || scenario == Scenario::ownershipEpochChange) ++brain.masterAuthorityEpoch;
        if (scenario == Scenario::reusedConnection)
        {
          authority.peer.connected = false;
          ++authority.peer.ioGeneration; ++authority.peer.boottimens;
          authority.peer.connected = true; // same object and slot, new connection incarnation
        }
        injected = true;
      }
      if (heartbeatUs.size() < 30 && pendingNonce == 0)
      {
        String heartbeat; pendingNonce = heartbeatUs.size() + 1;
        Message::construct(heartbeat, BrainTopic::peerHeartbeat, false, pendingNonce);
        wireValid &= control.send(heartbeat); heartbeatAt = now;
      }
      if (now - heldAt >= std::chrono::milliseconds(250) && heartbeatUs.size() >= 30) release = true;
    }
    if (release && !writer.hasPending() && !brain.pendingReplicatedMasterAuthorityTransition)
    {
      if (!settled) { settled = true; settledAt = now; }
      if (now - settledAt >= std::chrono::milliseconds(25)) { Ring::exit = true; return; }
    }
    ring.arm(ring.tick, 2);
  };
  // The real durable writes around the held one take whatever the disk takes
  // (seconds per sync on a busy shared host). The bound only stops a hung
  // fixture; the Ring's responsiveness is asserted from the heartbeats.
  ring.arm(ring.tick, 2); ring.arm(ring.deadline, 600'000); Ring::start();
  release = true;
  suite.expect(!ring.timedOut && settled, "bounded_operation_completed");
  suite.expect(wireValid, "real_wire_frames_and_ack_identity_valid");
  suite.expect(actualHoldUs >= 250000 && blockedTicks >= 30, "disk_work_held_for_at_least_250ms");
  suite.expect(!earlyEffect && !brain.effectBeforeDurability, "no_ack_live_projection_or_recovery_hook_before_durability");
  const uint32_t expectedCandidates = holdOwnership ? 0 : 1;
  suite.expect(brain.claimCalls == 1 && brain.candidateCalls == expectedCandidates && brain.completions == 1 + expectedCandidates,
               "ownership_precedes_candidate_and_callbacks_complete");
  suite.expect(acknowledgments == (succeeds ? 1U : 0U) && brain.applied == (succeeds ? 1U : 0U) &&
                   brain.masterAuthorityRuntimeState.generation == (succeeds ? 1U : 0U) &&
                   brain.masterAuthorityRuntimeStateDurable == succeeds &&
                   Brain::hasUpdateSelfRecoveryWitness(brain.capturePersistentUpdateSelfState()) == succeeds,
               "only_current_fully_durable_transition_is_applied_and_acknowledged");
  auto percentile = [](std::vector<uint64_t> samples) -> uint64_t {
    if (samples.empty()) return 0;
    std::sort(samples.begin(), samples.end()); return samples[(samples.size() * 95 + 99) / 100 - 1];
  };
  const uint64_t maximum = heartbeatUs.empty() ? 0 : *std::max_element(heartbeatUs.begin(), heartbeatUs.end());
  // A Ring blocked by the held disk work would answer no heartbeat for the
  // whole 250 ms hold. Scheduling delay on a loaded host is not a stall, so
  // the bound sits well under the hold rather than at an idle-host figure.
  suite.expect(heartbeatUs.size() == 30 && heartbeatsDuringHold == 30 && maximum < 100000,
               "thirty_heartbeats_progress_under_held_disk_work_max_under_100ms");
  dprintf(1, "METRICS scenario=%s held_us=%llu heartbeat_n=%zu heartbeat_during_hold=%u heartbeat_p95_us=%llu heartbeat_max_us=%llu timer_n=%zu timer_p95_us=%llu ack=%u applied=%u\n",
      scenarioName(scenario), (unsigned long long)actualHoldUs.load(), heartbeatUs.size(), heartbeatsDuringHold,
      (unsigned long long)percentile(heartbeatUs), (unsigned long long)maximum, timerUs.size(),
      (unsigned long long)percentile(timerUs), acknowledgments, brain.applied);
  dprintf(1, "RAW_HEARTBEAT_US scenario=%s", scenarioName(scenario));
  for (auto value : heartbeatUs) dprintf(1, " %llu", (unsigned long long)value);
  dprintf(1, "\nRAW_TIMER_US scenario=%s", scenarioName(scenario));
  for (auto value : timerUs) dprintf(1, " %llu", (unsigned long long)value);
  dprintf(1, "\n");

  // Readback is deliberately after the sole store owner drains, and after a
  // close/reopen, so the assertion is against persisted records, not live fields.
  suite.expect(writer.drainForExec(), "writer_drained_before_store_readback");
  store.close();
  ProdigyPersistentBrainSnapshot recovered; String failure;
  const bool recoveredSnapshot = store.loadBrainSnapshot(recovered, &failure);
  const bool snapshotExpected = !holdOwnership && scenario != Scenario::snapshotFailure;
  suite.expect(recoveredSnapshot == snapshotExpected && (!recoveredSnapshot ||
      (recovered.masterAuthority.runtimeState.generation == 1 &&
       Brain::hasUpdateSelfRecoveryWitness(recovered.masterAuthority.runtimeState.updateSelf))), "snapshot_recovery_matches_actual_commit");
  ProdigyPersistentLocalBrainState recoveredLocal;
  failure.clear();
  const bool recoveredOwnership = store.loadLocalBrainState(recoveredLocal, &failure);
  suite.expect(recoveredOwnership == (scenario != Scenario::ownershipFailure) &&
      (!recoveredOwnership || (recoveredLocal.ownerClusterUUID == 0x42 && recoveredLocal.uuid == neuron.uuid)),
      "durable_cluster_ownership_survives_reopen");
  io->stop(); ring.drainStoppedIO(); ring.shutdown();
  authority.closeAfterRingShutdown(brain); control.closeAfterRingShutdown(brain);
  thisNeuron = nullptr; store.close();
  String secrets; resolveProdigyPersistentSecretsDBPath(path, secrets);
  std::error_code ignored;
  std::filesystem::remove_all(path.c_str(), ignored); std::filesystem::remove_all(secrets.c_str(), ignored);
  suite.expect(true, "fixture_store_worker_ring_and_peers_cleanly_stopped");
  return suite.failed ? 1 : 0;
}

class ClockProbeBrain final : public Brain {
public:
  BrainView *master = nullptr;
  bool masterClosed = false;
  void respinApplication(ApplicationDeployment *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  void spinApplicationFin(ApplicationDeployment *) override {}
  void dispatchTimeout(TimeoutPacket *packet) override
  {
    Brain::dispatchTimeout(packet);
    if (master && master->queuedCloseTransportEpoch == master->transportEpoch)
    {
      masterClosed = true;
      // Stop before recovery changes the connection. The production close
      // decision is the observed failure, not an emulated test outcome.
      Ring::exit = true;
    }
  }
};

static int runHeartbeatClockStep(int64_t correctionSeconds, bool silenceMaster)
{
  Suite suite;
  TestRing ring;
  LocalNeuron neuron; neuron.uuid = 0xF013; thisNeuron = &neuron;
  ClockProbeBrain brain;
  brain.boottimens = 8; brain.noMasterYet = false; brain.nBrains = 3;
  brain.brainConfig.clusterUUID = 0x44;
  PeerFixture master, follower;
  suite.expect(master.open(brain, 0xCA21, true) && follower.open(brain, 0xCA22, false),
               "clock_step_real_ring_peers_open");
  master.peer.noteTransportActivated(); follower.peer.noteTransportActivated();
  brain.master = &master.peer;
  uint32_t masterProbes = 0, followerProbes = 0, liveMasterResponses = 0;
  bool corrected = false, wireValid = true, completedWindow = false;
  auto correctedAt = Clock::now(), lastMasterProbe = correctedAt;
  uint64_t remoteNonce = 0;
  ring.onTick = [&] {
    const auto now = Clock::now();
    auto readPeer = [&](PeerFixture& remote, uint32_t& probes, bool quiet) {
      return remote.read([&](Message *message) {
        uint8_t *args = message->args; bool response = false; uint64_t nonce = 0;
        if (BrainTopic(message->topic) != BrainTopic::peerHeartbeat ||
            !Message::extractArg<ArgumentNature::fixed>(args, response) ||
            !Message::extractArg<ArgumentNature::fixed>(args, nonce))
        { wireValid = false; return; }
        if (response) { ++liveMasterResponses; return; }
        ++probes;
        if (!quiet) {
          String echo; Message::construct(echo, BrainTopic::peerHeartbeat, true, nonce);
          wireValid &= remote.send(echo);
        }
      });
    };
    wireValid &= readPeer(master, masterProbes, corrected && silenceMaster);
    wireValid &= readPeer(follower, followerProbes, false);
    if (!corrected && master.peer.lastHeartbeatAckNonce > 0 && follower.peer.lastHeartbeatAckNonce > 0)
    {
      peerTestRealtimeOffsetSeconds = correctionSeconds;
      corrected = true; correctedAt = now; lastMasterProbe = now;
    }
    // A live master continues sending valid traffic after the correction.
    // This distinguishes false master loss from an actually silent endpoint.
    if (corrected && !silenceMaster && now - lastMasterProbe >= std::chrono::milliseconds(100))
    {
      String probe; Message::construct(probe, BrainTopic::peerHeartbeat, false, ++remoteNonce);
      wireValid &= master.send(probe); lastMasterProbe = now;
    }
    brain.runBrainPeerHeartbeatTick();
    if (corrected && now - correctedAt >= std::chrono::milliseconds(6200))
    { completedWindow = true; Ring::exit = true; return; }
    ring.arm(ring.tick, 10);
  };
  ring.arm(ring.tick, 1); ring.arm(ring.deadline, 8000); Ring::start();
  const uint64_t elapsedUs = micros(Clock::now() - correctedAt);
  peerTestRealtimeOffsetSeconds = 0;
  suite.expect(corrected && !ring.timedOut && wireValid, "clock_step_fixture_corrected_without_wire_errors");
  suite.expect(follower.peer.queuedCloseTransportEpoch == 0 && follower.peer.transportEpoch == 1,
               "clock_step_follower_pair_stays_open");
  if (silenceMaster)
  {
    suite.expect(brain.masterClosed && elapsedUs >= 4'900'000 && elapsedUs < 5'300'000,
                 "clock_step_silent_master_still_expires_at_five_seconds");
  }
  else
  {
    suite.expect(completedWindow && !brain.masterClosed && masterProbes >= 6 && liveMasterResponses >= 50,
                 "clock_step_live_master_keeps_probing_and_does_not_reconnect");
  }
  dprintf(1, "CLOCK_STEP seconds=%lld silent=%d master_probes=%u follower_probes=%u live_master_responses=%u elapsed_us=%llu master_close=%d\n",
          (long long)correctionSeconds, int(silenceMaster), masterProbes, followerProbes,
          liveMasterResponses, (unsigned long long)elapsedUs, int(brain.masterClosed));
  ring.onTick = {}; ring.shutdown();
  master.closeAfterRingShutdown(brain); follower.closeAfterRingShutdown(brain);
  thisNeuron = nullptr;
  return suite.failed ? 1 : 0;
}

static int runMasterAuthorityReplicationLoad()
{
  Suite suite;
  std::filesystem::create_directories(".run");
  char scratch[] = ".run/prodigy-brain-async-authority-master-XXXXXX";
  char *created = ::mkdtemp(scratch);
  suite.expect(created != nullptr, "master_replication_private_store_created");
  if (!created) return 1;
  String path; path.assign(created);
  TestRing ring;
  ProdigyPersistentStateStore store(path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "master_replication_artifact_worker_started");
  if (!io) return 1;
  LocalNeuron neuron; neuron.uuid = 0xF012; thisNeuron = &neuron;
  ProdigyPersistentStateWriter writer(store, *io);
  AsyncAuthorityBrain brain;
  brain.writer = &writer;
  brain.boottimens = 7;
  brain.noMasterYet = false;
  brain.weAreMaster = true;
  brain.nBrains = 2;
  brain.brainConfig.clusterUUID = 0x43;

  // Keep 13 live plans on the master and serialize corresponding public TLS
  // records. The synthetic PEM strings exercise authority serialization only;
  // this is not a deployed-plan or certificate-validation equivalent.
  std::vector<ApplicationDeployment *> deployments;
  for (uint16_t index = 0; index < 13; ++index)
  {
    auto *deployment = new ApplicationDeployment();
    deployment->plan.config.applicationID = uint16_t(50'000 + index);
    deployment->plan.config.versionID = 1;
    const uint64_t deploymentID = deployment->plan.config.deploymentID();
    brain.deployments.insert_or_assign(deploymentID, deployment);
    deployments.push_back(deployment);

    PublicTlsCertificateState certificate = {};
    certificate.spec.applicationID = deployment->plan.config.applicationID;
    certificate.spec.deploymentID = deploymentID;
    certificate.spec.wormholeName.assign("inbound"_ctv);
    certificate.spec.identityName.snprintf<"load-tls-{}"_ctv>(index);
    certificate.spec.domains.push_back("load.example.test"_ctv);
    certificate.identity.name = certificate.spec.identityName;
    certificate.identity.generation = 1;
    certificate.identity.certPem.assign("certificate-material-for-authority-replication-load"_ctv);
    certificate.identity.keyPem.assign("private-key-material-for-authority-replication-load"_ctv);
    certificate.identity.chainPem.assign("chain-material-for-authority-replication-load"_ctv);
    certificate.identity.dnsSans = certificate.spec.domains;
    certificate.generation = 1;
    brain.masterAuthorityRuntimeState.publicTlsCertificates.push_back(std::move(certificate));
  }

  PeerFixture peer;
  suite.expect(peer.open(brain, 0xCA13, false), "master_replication_ring_peer_open");
  std::vector<uint64_t> heartbeatUs, replicationUs;
  uint64_t pendingNonce = 0;
  uint32_t replicated = 0;
  bool wireValid = true, authorityMutationPending = false, inOrder = true;
  uint64_t lastGeneration = 0;
  auto heartbeatStarted = Clock::now();
  auto replicationStarted = heartbeatStarted;
  ring.onTick = [&] {
    const auto now = Clock::now();
    wireValid &= peer.read([&](Message *message) {
      uint8_t *args = message->args;
      if (BrainTopic(message->topic) == BrainTopic::peerHeartbeat)
      {
        bool response = false; uint64_t nonce = 0;
        const bool valid = Message::extractArg<ArgumentNature::fixed>(args, response) &&
                           Message::extractArg<ArgumentNature::fixed>(args, nonce) &&
                           response && nonce == pendingNonce;
        wireValid &= valid;
        if (valid) { heartbeatUs.push_back(micros(now - heartbeatStarted)); pendingNonce = 0; }
        return;
      }
      if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState)
      {
        String serialized;
        Message::extractToStringView(args, serialized);
        ProdigyMasterAuthorityStateTransition transition = {};
        wireValid &= BitseryEngine::deserializeSafe(serialized, transition) &&
                     transition.runtimeState.publicTlsCertificates.size() == 13;
        inOrder &= transition.runtimeState.generation > lastGeneration;
        lastGeneration = transition.runtimeState.generation;
        replicationUs.push_back(micros(now - replicationStarted));
        ++replicated;
        authorityMutationPending = false;
      }
      else wireValid = false;
    });
    if (replicated < 30 && authorityMutationPending == false && writer.hasPending() == false)
    {
      replicationStarted = now;
      authorityMutationPending = true;
      brain.noteMasterAuthorityRuntimeStateChanged();
    }
    // Heartbeats probe the Ring for as long as authority writes are in
    // flight: durable writes run on the I/O worker and must never hold it.
    if (pendingNonce == 0 && (heartbeatUs.size() < 30 || replicated < 30))
    {
      pendingNonce = heartbeatUs.size() + 1;
      String heartbeat;
      Message::construct(heartbeat, BrainTopic::peerHeartbeat, false, pendingNonce);
      wireValid &= peer.send(heartbeat);
      heartbeatStarted = now;
    }
    if (replicated >= 30 && heartbeatUs.size() >= 30 && writer.hasPending() == false) { Ring::exit = true; return; }
    ring.arm(ring.tick, 1);
  };
  // Each receipt waits for durable writes, whose latency belongs to the disk
  // (seconds per sync on a busy shared host). The bound only stops a hung
  // fixture; the Ring's responsiveness is asserted from the heartbeats.
  ring.arm(ring.tick, 1); ring.arm(ring.deadline, 600'000); Ring::start();
  auto p95 = [](std::vector<uint64_t> samples) {
    std::sort(samples.begin(), samples.end());
    return samples.empty() ? uint64_t(0) : samples[(samples.size() * 95 + 99) / 100 - 1];
  };
  suite.expect(!ring.timedOut && replicated == 30 && heartbeatUs.size() >= 30 && inOrder,
               "master_replication_thirty_authority_receipts_complete_in_order");
  std::vector<uint64_t> sortedHeartbeats = heartbeatUs;
  std::sort(sortedHeartbeats.begin(), sortedHeartbeats.end());
  const uint64_t slowestHeartbeatUs = sortedHeartbeats.empty() ? 0 : sortedHeartbeats.back();
  suite.expect(!sortedHeartbeats.empty() && slowestHeartbeatUs < 100'000,
               "master_replication_ring_answers_heartbeats_while_writes_are_in_flight");
  suite.expect(wireValid && peer.peer.connected && peer.peer.queuedCloseTransportEpoch == 0 &&
                   peer.peer.processedCloseTransportEpoch == 0,
               "master_replication_keeps_peer_open_and_frames_valid");
  dprintf(1, "METRICS master_authority_replication deployments=13 public_tls=13 replication_n=%zu replication_p95_us=%llu heartbeat_n=%zu heartbeat_p95_us=%llu heartbeat_max_us=%llu\n",
          replicationUs.size(), (unsigned long long)p95(replicationUs), heartbeatUs.size(),
          (unsigned long long)p95(heartbeatUs), (unsigned long long)slowestHeartbeatUs);
  dprintf(1, "RAW_MASTER_REPLICATION_US");
  for (uint64_t sample : replicationUs) dprintf(1, " %llu", (unsigned long long)sample);
  dprintf(1, "\nRAW_MASTER_HEARTBEAT_US");
  for (uint64_t sample : heartbeatUs) dprintf(1, " %llu", (unsigned long long)sample);
  dprintf(1, "\n");
  suite.expect(writer.drainForExec(), "master_replication_writer_drained");
  io->stop(); ring.drainStoppedIO(); ring.shutdown();
  peer.closeAfterRingShutdown(brain);
  for (ApplicationDeployment *deployment : deployments) delete deployment;
  brain.deployments.clear();
  thisNeuron = nullptr; store.close();
  String secrets; resolveProdigyPersistentSecretsDBPath(path, secrets);
  std::error_code ignored;
  std::filesystem::remove_all(path.c_str(), ignored); std::filesystem::remove_all(secrets.c_str(), ignored);
  return suite.failed ? 1 : 0;
}

// Keep the authority effects fixture independent of Ring, stores, sockets
// and the process scenarios below. Stop at the final Neuron eligibility check.
class EffectProbeBrain : public Brain {
public:
  PersistenceCompletion write;
  uint32_t writes = 0;
  mutable uint32_t grantChecks = 0;
  void respinApplication(ApplicationDeployment *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  void spinApplicationFin(ApplicationDeployment *) override {}
  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    topology = {};
    for (uint32_t i = 0; i < nBrains; ++i)
    {
      ClusterMachine member = {};
      member.uuid = selfBrainUUID() + i;
      member.isBrain = true;
      topology.machines.push_back(member);
    }
    return true;
  }
  UpdateSelfPersistenceAdmission updateSelfPersistenceAdmission() override
  {
    const auto& state = masterAuthorityRuntimeState;
    return prodigyMachineBudgetReceiptsValid(state.machineBudgetReceipts, state.generation) ?
        UpdateSelfPersistenceAdmission::admitted : UpdateSelfPersistenceAdmission::rejected;
  }
  void persistLocalRuntimeStateAsync(PersistenceCompletion completion = {}) override
  {
    ++writes;
    write = std::move(completion);
  }
  void finishWrite()
  {
    auto complete = std::move(write);
    if (complete) complete(true);
  }
  bool statefulServingResourceObservationSupported(const Machine *) const override
  {
    ++grantChecks;
    return false;
  }
};

static void testMachineBudgetOperations(Suite& suite)
{
  EffectProbeBrain brain;
  brain.masterAuthorityEpoch = 3;
  brain.nBrains = 1;
  brain.weAreMaster = brain.hasCompletedInitialMasterElection = brain.ignited = true;
  brain.noMasterYet = false;
  brain.brainConfig.clusterUUID = 0xB001;
  auto& state = brain.masterAuthorityRuntimeState;
  state.generation = 5;
  auto& schema = state.machineSchemas.emplace_back();
  schema.schema.assign("small"_ctv);
  schema.budget = 10;
  DeltaMachineBudget a = {}, b = {}, response = {};
  a.schema.assign("small"_ctv);
  a.operationID.assign("123e4567-e89b-42d3-a456-426614174002"_ctv);
  a.delta = 3;
  b.schema.assign(a.schema);
  b.operationID.assign("123e4567-e89b-42d3-a456-426614174001"_ctv);
  b.delta = -1;
  Vector<ProdigyManagedMachineSchema> previous;
  auto stage = [&](const DeltaMachineBudget& request) {
    response = {};
    return brain.stageMachineBudgetDelta(request, response, previous);
  };
  auto confirm = [&] {
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.highestWrittenMasterAuthorityGenerationEpoch = brain.masterAuthorityEpoch;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.committedAuthorityGeneration = state.generation;
  };
  suite.expect(!stage(a) && !response.success && state.machineSchemas[0].budget == 10 &&
                   state.machineBudgetReceipts.empty(), "budget_identified_requires_opt_in");
  brain.authorityCommitTimeoutMs = 100;
  brain.hasCompletedInitialMasterElection = false;
  suite.expect(!stage(a) && !response.success, "budget_identified_requires_established_authority");
  brain.hasCompletedInitialMasterElection = true;
  brain.nBrains = 2;
  suite.expect(!stage(a) && !response.success && !response.failure.empty() &&
                   state.machineSchemas[0].budget == 10 && state.machineBudgetReceipts.empty() &&
                   state.generation == 5 && !brain.writes, "budget_first_receipt_requires_every_reader_before_mutation");
  brain.nBrains = 1;
  suite.expect(stage(a) && state.machineBudgetReceipts.size() == 1 &&
                   state.machineBudgetReceipts[0].generation == 6 && state.machineSchemas[0].budget == 13,
               "budget_cap_and_receipt_staged_together");
  suite.expect(brain.machineSchemaMutationAdmission(a.operationID) == EffectProbeBrain::UpdateSelfPersistenceAdmission::admitted &&
                   state.generation == 5, "budget_preflight_measures_candidate_without_publishing");
  brain.restoreUnsubmittedMachineSchemas(a.operationID, 6, std::move(previous));
  suite.expect(state.machineSchemas[0].budget == 10 && state.machineBudgetReceipts.empty(),
               "budget_refusal_restores_cap_and_id");
  suite.expect(stage(a), "budget_unsubmitted_identity_reusable");
  ++state.generation;
  suite.expect(!stage(a) && !response.success && !response.failure.empty() && state.machineSchemas[0].budget == 13,
               "budget_uncertain_repeat_cannot_add_or_succeed");
  confirm();
  brain.nBrains = 2;
  suite.expect(!stage(a) && !response.success, "budget_cached_commit_cannot_replace_current_topology");
  brain.nBrains = 1;
  suite.expect(stage(b) && response.budget == 12, "budget_second_signed_delta");
  ++state.generation;
  suite.expect(!stage(a) && !response.success, "budget_older_receipt_requires_confirmed_projection");
  confirm();
  auto replay = [&] {
    return !stage(a) && response.success && response.replayed && response.budget == 13 &&
           response.operationID.equals(a.operationID) && response.schema.equals(a.schema) &&
           response.delta == 3 && response.hasTopology && response.topology.machines.size() == 1;
  };
  suite.expect(replay() && state.machineSchemas[0].budget == 12 && state.machineBudgetReceipts.size() == 2 &&
                   state.generation == 7 && !brain.writes, "budget_a_b_a_returns_first_result_without_another_write");
  ++a.delta;
  suite.expect(!stage(a) && !response.success && !response.replayed, "budget_operation_conflicting_delta");
  --a.delta;
  a.schema.assign("other"_ctv);
  suite.expect(!stage(a) && !response.success && !response.replayed, "budget_operation_conflicting_schema");
  a.schema.assign("small"_ctv);
  state.machineSchemas.clear();
  ++state.generation;
  confirm();
  suite.expect(replay() && state.machineSchemas.empty(), "budget_replay_survives_schema_removal");
  ++brain.masterAuthorityEpoch;
  suite.expect(!stage(a) && !response.success, "budget_previous_epoch_proof_cannot_release_reply");
  auto next = state;
  ++next.generation;
  suite.expect(Brain::machineBudgetReceiptsPreserved(state, next), "budget_later_revision_preserves_receipts");
  if (!next.machineBudgetReceipts.empty()) ++next.machineBudgetReceipts[0].budget;
  suite.expect(!Brain::machineBudgetReceiptsPreserved(state, next), "budget_later_revision_cannot_rewrite_receipt");
  next.machineBudgetReceipts.clear();
  suite.expect(!Brain::machineBudgetReceiptsPreserved(state, next), "budget_later_revision_cannot_drop_receipts");
}

static void testConditionalHandoffDecisions(Suite& suite)
{
  using Phase = ProdigyConditionalHandoffPhase;
  using State = StatefulWorkerTopologyUpgradePhase;
  ProdigyStatefulServingAuthority move = {};
  move.phase = State::relocatingMember;
  move.applicationID = 2;
  move.deploymentID = 17;
  move.operationID = 53;
  move.sourceEpoch = 7;
  auto& reply = move.conditionalHandoff;
  reply.phase = Phase::prepareStandby;
  reply.operationID = reply.newRevision = move.operationID;
  reply.deploymentID = move.deploymentID;
  reply.sourceEpoch = move.sourceEpoch;
  reply.predecessorUUID = 101;
  reply.successorUUID = 102;
  BrainReplicatedContainerRuntimeState sealed = {};
  sealed.machineUUID = 201;
  sealed.plan.uuid = reply.predecessorUUID;
  sealed.plan.fragment = 1;
  const auto source = MeshNode::addressForFragment(container_network_subnet6, 7, 201, 1);
  const auto target = MeshNode::addressForFragment(container_network_subnet6, 7, 202, 2);
  sealed.plan.addresses.emplace_back(source, uint8_t(128));
  reply.predecessorAddress = prodigyConditionalPlanAddress(sealed.plan);
  reply.successorAddress = target;
  auto uploaded = sealed.plan;
  suite.expect(reply.predecessorAddress == source && Brain::conditionalPlacementMatches(sealed, 201, uploaded),
               "handoff_address_preserves_ipv6_bytes");
  suite.expect(!Brain::conditionalPlacementMatches(sealed, 202, uploaded), "handoff_reject_other_machine");
  ++uploaded.fragment;
  suite.expect(!Brain::conditionalPlacementMatches(sealed, 201, uploaded), "handoff_reject_other_fragment");
  uploaded = sealed.plan;
  uploaded.addresses.front().network.v6[13] ^= 1;
  suite.expect(!Brain::conditionalPlacementMatches(sealed, 201, uploaded), "handoff_reject_changed_ipv6");
  reply.predecessorMachineUUID = 201;
  reply.successorMachineUUID = 202;
  reply.slot = 2;
  reply.oldRevision = reply.standbyRevision = 41;
  reply.response = true;
  ProdigyConditionalHandoff command = {};
  suite.expect(!Brain::nextConditionalHandoff(move, command), "handoff_prepare_pending");
  reply.ready = true;
  suite.expect(!Brain::nextConditionalHandoff(move, command), "handoff_requires_standby_base");
  reply.baseProof = String("00001111222233334444555566667777"_ctv);
  suite.expect(Brain::nextConditionalHandoff(move, command) && command.phase == Phase::fenceOld &&
               command.recipientUUID() == reply.predecessorUUID && command.baseProof == reply.baseProof &&
               command.predecessorAddress == source && command.successorAddress == target, "handoff_prepared_fences_original");
  reply.phase = Phase::fenceOld;
  suite.expect(!Brain::nextConditionalHandoff(move, command), "handoff_missing_fence_proof");
  reply.proof = String("0123456789abcdef0123456789abcdef"_ctv);
  suite.expect(prodigyConditionalHandoffMatches(command, reply), "handoff_originates_proof");
  suite.expect(Brain::nextConditionalHandoff(move, command) && command.phase == Phase::verifyReplacement &&
               command.recipientUUID() == reply.successorUUID && command.proof == reply.proof, "handoff_verify_same_fence");
  reply.phase = Phase::verifyReplacement;
  Brain::ConditionalHandoffSend sent{77, 100, command};
  auto pending = reply;
  pending.ready = false;
  suite.expect(prodigyConditionalHandoffMatches(command, pending) &&
               !sent.accepts(77, reply.successorUUID, pending) && sent.command == command &&
               sent.sentAtMs == 100 && !sent.resumeOperation, "handoff_pending_keeps_verification_open");
  suite.expect(!sent.accepts(78, reply.successorUUID, reply) && !sent.accepts(77, reply.predecessorUUID, reply),
               "handoff_late_reply_requires_original_stream_and_recipient");
  suite.expect(sent.accepts(77, reply.successorUUID, reply), "handoff_asynchronous_manifest_success_without_resend");
  move.revision = 67;
  sent = {};
  sent.resumeOperation = move.operationID;
  sent.resumeRevision = move.revision;
  suite.expect(sent.resumes(move) && !sent.accepts(77, reply.successorUUID, reply), "handoff_decision_consumes_one_reply");
  ++move.revision;
  suite.expect(!sent.resumes(move), "handoff_cannot_resume_stale_revision");
  --move.revision;
  ++move.operationID;
  suite.expect(!sent.resumes(move), "handoff_cannot_resume_stale_operation");
  --move.operationID;
  auto changed = reply;
  changed.baseProof = reply.proof;
  suite.expect(!prodigyConditionalHandoffMatches(command, changed), "handoff_reject_other_base");
  changed = reply;
  ++changed.predecessorAddress;
  suite.expect(!prodigyConditionalHandoffMatches(command, changed), "handoff_reject_other_source_address");
  changed = reply;
  ++changed.successorAddress;
  suite.expect(!prodigyConditionalHandoffMatches(command, changed), "handoff_reject_other_standby_address");
  changed = reply;
  changed.proof = String("fedcba9876543210fedcba9876543210"_ctv);
  suite.expect(!prodigyConditionalHandoffMatches(command, changed), "handoff_reject_other_fence");
  changed = reply;
  ++changed.successorUUID;
  suite.expect(!prodigyConditionalHandoffMatches(command, changed), "handoff_reject_other_standby");
  suite.expect(prodigyConditionalHandoffMatches(command, reply) && !Brain::nextConditionalHandoff(move, command),
               "handoff_verified_waits_for_cutover");
  move.phase = State::retiringMember;
  suite.expect(!Brain::nextConditionalHandoff(move, command), "handoff_retiring_cannot_activate");
  ProdigyContainerRetirementJournal journal = {};
  ProdigyContainerRetirementIntent intent = {};
  intent.applicationID = move.applicationID;
  intent.deploymentID = move.deploymentID;
  intent.topologyOperationID = move.operationID;
  intent.sourceEpoch = move.sourceEpoch;
  intent.targetEpoch = move.sourceEpoch + 1;
  intent.machineUUID = reply.predecessorMachineUUID;
  intent.containerUUID = reply.predecessorUUID;
  journal.intents.push_back(intent);
  suite.expect(!Brain::conditionalRetirementWitness(journal, move), "handoff_requires_physical_receipt");
  journal.intents.front().killAcked = true;
  ++journal.intents.front().topologyOperationID;
  suite.expect(!Brain::conditionalRetirementWitness(journal, move), "handoff_reject_other_retirement");
  journal.intents.front().topologyOperationID = move.operationID;
  move.phase = State::none;
  suite.expect(Brain::conditionalRetirementWitness(journal, move) && Brain::nextConditionalHandoff(move, command) &&
               command.phase == Phase::activateReplacement && command.recipientUUID() == reply.successorUUID &&
               command.proof == reply.proof && command.baseProof == reply.baseProof &&
               command.predecessorAddress == source && command.successorAddress == target,
               "handoff_steady_activates_verified_member");
  ++move.operationID;
  suite.expect(!Brain::nextConditionalHandoff(move, command), "handoff_reject_stale_grant");
  --move.operationID;
  reply.phase = Phase::activateReplacement;
  suite.expect(!sent.resumes(move) && !Brain::nextConditionalHandoff(move, command), "handoff_activation_terminal");
}

static void testPersistedApplicationIDFrontier(Suite& suite)
{
  ProdigyPersistentMasterAuthorityPackage package = {};
  const String first("firstApp"_ctv), second("secondApp"_ctv);
  auto& byName = package.reservedApplicationIDsByName;
  auto& byID = package.reservedApplicationNamesByID;
  byName.emplace(second, 42);
  byName.emplace(first, 41);
  byID.emplace(41, first);
  byID.emplace(42, second);
  package.nextReservableApplicationID = 70;

  ProdigyApplicationIDFrontier saved;
  suite.expect(prodigyCaptureApplicationIDFrontier(package, saved) && saved.cursor == 70 &&
               saved.entries.size() == 2 && saved.entries[0].first == 41 && saved.entries[0].second.equals(first) &&
               saved.entries[1].first == 42 && saved.entries[1].second.equals(second) &&
               saved.entries[0].second.data() != byID.find(41)->second.data() &&
               saved.entries[1].second.data() != byID.find(42)->second.data(),
               "application_id_persisted_frontier_owns_sorted_names_and_preserves_cursor");

  ProdigyApplicationIDFrontier out;
  auto capture = [&] { return prodigyCaptureApplicationIDFrontier(package, out); };
  package.nextReservableApplicationID = 42;
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_stale_cursor");
  package.nextReservableApplicationID = 0;
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_missing_cursor");
  package.nextReservableApplicationID = 70;
  byName.erase(first);
  suite.expect(!capture(), "application_id_persisted_frontier_requires_forward_index");
  byName.emplace(first, 41);
  byID.erase(42);
  suite.expect(!capture(), "application_id_persisted_frontier_requires_reverse_index");
  byID.emplace(42, second);
  byName.insert_or_assign(first, uint16_t(42));
  byName.insert_or_assign(second, uint16_t(41));
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_inverted_pairs");
  byName.insert_or_assign(first, uint16_t(41));
  byName.insert_or_assign(second, uint16_t(43));
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_stale_forward_index");
  byName.insert_or_assign(second, uint16_t(42));
  byID.insert_or_assign(42, String("previousApp"_ctv));
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_stale_reverse_index");
  byName.erase(second);
  const String invalid("invalid name"_ctv);
  byName.emplace(invalid, 42);
  byID.insert_or_assign(42, invalid);
  suite.expect(!capture(), "application_id_persisted_frontier_rejects_malformed_name_in_both_indexes");
}

static void testApplicationIDUnionPreflight(Suite& suite)
{
  ClusterTopology topology = {};
  std::vector<std::pair<uint128_t, ProdigyApplicationIDFrontier>> histories;
  for (uint128_t id : {1u, 2u, 3u})
  {
    auto& member = topology.machines.emplace_back();
    member.isBrain = true;
    member.uuid = id;
    histories.emplace_back(id, ProdigyApplicationIDFrontier{});
  }
  auto preflight = [&] { return prodigyPreflightApplicationIDUnion(topology, 3, histories); };
  const String first("firstApp"_ctv), second("secondApp"_ctv);
  histories[0].second.cursor = 42;
  histories[0].second.entries.emplace_back(41, first);
  histories[1].second.cursor = 43;
  histories[1].second.entries.emplace_back(42, second);
  histories[2].second.cursor = 70;
  histories[2].second.entries.emplace_back(41, first);
  const auto proposal = preflight();
  suite.expect(proposal && proposal->cursor == 70 && proposal->entries.size() == 2 &&
               proposal->entries[0] == histories[0].second.entries[0] &&
               proposal->entries[1] == histories[1].second.entries[0] &&
               histories[0].second.cursor == 42 && histories[1].second.entries.size() == 1,
               "application_id_union_preserves_exact_pairs_and_highest_cursor");
  std::swap(histories[0], histories[1]);
  const auto reversed = preflight();
  suite.expect(proposal && reversed && reversed->entries == proposal->entries && reversed->cursor == proposal->cursor,
               "application_id_union_order_independent");

  std::swap(histories[0], histories[1]);
  auto& alternate = histories[1].second;
  alternate.entries[0].first = 41;
  suite.expect(!preflight(), "application_id_union_rejects_id_collision");
  alternate.entries[0].first = 42;
  // Copies of _ctv names are read-only views. Rebind instead of writing into them.
  alternate.entries[0].second = first;
  suite.expect(prodigyApplicationIDFrontierValid(alternate) && !preflight(),
               "application_id_union_rejects_name_collision");
  alternate.entries[0].second = second;
  alternate.cursor = 42;
  suite.expect(!preflight(), "application_id_union_rejects_invalid_input_even_if_max_cursor_covers_it");
  alternate.entries[0].first = UINT16_MAX;
  const auto withFinalID = preflight();
  suite.expect(withFinalID && withFinalID->cursor == 70 && withFinalID->entries.size() == 2 &&
               withFinalID->entries.back().first == UINT16_MAX && withFinalID->entries.back().second.equals(second),
               "application_id_union_explicit_final_id_with_space");
  histories[0].second.cursor = UINT16_MAX;
  const auto exhausted = preflight();
  suite.expect(exhausted && withFinalID && exhausted->cursor == UINT16_MAX &&
               exhausted->entries == withFinalID->entries, "application_id_union_preserves_exhausted_history");
  if (exhausted)
  {
    EffectProbeBrain brain;
    prodigyInstallApplicationIDs(*exhausted, brain.reservedApplicationIDsByName,
                                 brain.reservedApplicationNamesByID, brain.nextReservableApplicationID);
    uint16_t a = 0, b = 0;
    suite.expect(brain.takeNextReservableApplicationID() == 0 && brain.nextReservableApplicationID == UINT16_MAX &&
                 brain.resolveReservedApplicationID(first, a) && a == 41 &&
                 brain.resolveReservedApplicationID(second, b) && b == UINT16_MAX,
                 "application_id_exhaustion_stops_allocation_without_losing_saved_ids");
  }
  alternate.entries.clear();
  suite.expect(preflight().has_value(), "application_id_union_final_id_still_available");
  alternate.cursor = 0;
  suite.expect(!preflight(), "application_id_union_missing_cursor");
  alternate.cursor = 1;
  histories[1].first = 1;
  suite.expect(!preflight(), "application_id_union_duplicate_voter");
  histories[1].first = 4;
  suite.expect(!preflight(), "application_id_union_wrong_voter");
  histories[1].first = 2;
  topology.machines[1].uuid = 1;
  suite.expect(!preflight(), "application_id_union_duplicate_topology_identity");
  topology.machines[1].uuid = 2;
  histories.pop_back();
  suite.expect(!preflight(), "application_id_union_missing_history");
}

static void testApplicationIDTopologyReceipts(Suite& suite)
{
  ClusterTopology topology = {};
  for (uint128_t id : {3u, 1u, 2u})
  {
    ClusterMachine member = {};
    member.isBrain = true;
    member.uuid = id;
    topology.machines.push_back(member);
  }
  const String modern("\x0c"_ctv), legacy("\x0b"_ctv);
  const String prior("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  const String current("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  String second = prior, third = prior;
  auto voters = [&](const String& transition, const String& digest, uint128_t local = 1) {
    return Brain::applicationIDVoters(topology, local, 3, transition, digest,
        [&](const ClusterMachine& member, const String& required) {
          return member.uuid == 2 ? second.equals(required) : third.equals(required);
        });
  };
  const auto approved = voters(modern, prior);
  suite.expect(approved == std::vector<uint128_t>{1, 2, 3}, "application_id_exact_v12_all_voters_approve");
  suite.expect(voters(legacy, prior).empty(), "application_id_legacy_receipts_do_not_prove_reader_support");
  suite.expect(voters(modern, current).empty(), "application_id_prior_approval_cannot_confirm_new_snapshot");
  second = current;
  suite.expect(voters(modern, current).empty(), "application_id_majority_cannot_replace_last_digest");
  third = current;
  suite.expect(voters(modern, current) == approved, "application_id_all_new_digests_confirm_same_membership");
  std::swap(topology.machines[0].uuid, topology.machines[1].uuid);
  suite.expect(voters(modern, current) == approved, "application_id_reordered_members_retain_approval");
  suite.expect(voters(modern, current, 0).empty(), "application_id_unknown_local_identity_blocks_approval");
  std::swap(topology.machines[0].uuid, topology.machines[1].uuid);
  topology.machines[0].uuid = 4;
  suite.expect(voters(modern, current) != approved, "application_id_member_replacement_invalidates_approval");
  topology.machines[0].uuid = 2;
  suite.expect(voters(modern, current).empty(), "application_id_duplicate_member_is_not_a_vote");
  topology.machines[0].uuid = 3;
  topology.machines[1].uuid = 4;
  suite.expect(voters(modern, current).empty(), "application_id_missing_local_voter_blocks_approval");

  ProdigyApplicationIDFrontier frontier = {};
  frontier.cursor = 3;
  frontier.entries.emplace_back(1, String("firstApp"_ctv));
  frontier.entries.emplace_back(2, String("secondApp"_ctv));
  suite.expect(prodigyApplicationIDFrontierValid(frontier), "application_id_distinct_mapping_valid");
  frontier.entries[1].first = 1;
  suite.expect(!prodigyApplicationIDFrontierValid(frontier), "application_id_duplicate_id_rejected");
  frontier.entries[1].first = 2;
  frontier.entries[1].second.assign("firstApp"_ctv);
  suite.expect(!prodigyApplicationIDFrontierValid(frontier), "application_id_duplicate_name_rejected");
}

// Use the transmitted v12 bytes for receipts. A follower's local authority
// projection can contain its own coordinator fields and is not the receipt.
static bool applicationIDMappingConverges(unsigned voters)
{
  // Each voter starts with the selected mesh's reservations, including DNS.
  // Exercise an explicit ID above that range and the next automatic allocation.
  EffectProbeBrain leader;
  ProdigyApplicationIDFrontier initial;
  if (!leader.captureApplicationIDFrontier(initial) || initial.cursor > UINT16_MAX - 3) return false;
  const uint16_t firstID = initial.cursor + 1;
  const uint16_t secondID = firstID + 1;
  auto configure = [voters, firstID](EffectProbeBrain& brain) {
    brain.nBrains = voters;
    brain.authorityCommitTimeoutMs = 100;
    brain.hasCompletedInitialMasterElection = true;
    brain.brainConfig.clusterUUID = 0xB001;
    brain.conditionalSlotApplications.insert(firstID);
  };
  configure(leader);
  ClusterTopology topology = {};
  if (!leader.loadAuthoritativeClusterTopology(topology)) return false;
  auto followers = std::make_unique<EffectProbeBrain[]>(voters - 1);
  for (unsigned i = 0; i < voters - 1; ++i) configure(followers[i]);

  auto& state = leader.masterAuthorityRuntimeState;
  state.generation = 1;
  auto confirm = [&](uint16_t cursor, size_t added) {
    String bytes, digest;
    if (!leader.serializeCurrentMasterAuthorityTransition(bytes, digest)) return false;
    const auto approved = Brain::applicationIDVoters(topology, leader.selfBrainUUID(), voters, bytes, digest,
        [&](const ClusterMachine& member, const String& required) {
          const auto index = member.uuid - leader.selfBrainUUID() - 1;
          if (index >= voters - 1) return false;
          auto& follower = followers[size_t(index)];
          ProdigyMasterAuthorityStateTransition incoming = {};
          Brain::PreparedMasterAuthorityTransition prepared;
          String receipt;
          if (!prodigyComputeSHA256Hex(bytes, receipt) || !receipt.equals(required) ||
              !BitseryEngine::deserializeSafe(bytes, incoming) || incoming.version != 12 ||
              incoming.runtimeState.generation != state.generation ||
              incoming.runtimeState.machineBudgetReceipts != state.machineBudgetReceipts ||
              incoming.runtimeState.deploymentVersionReservations != state.deploymentVersionReservations ||
              !follower.prepareReplicatedMasterAuthorityTransition(incoming, prepared) ||
              !prepared.runtime.shouldApply || !prepared.applicationIDsUnchanged(follower)) return false;
          // Carry the prepared values to the next revision without running apply hooks.
          follower.masterAuthorityRuntimeState = std::move(prepared.runtime.runtimeState);
          prodigyInstallApplicationIDs(prepared.applicationIDs, follower.reservedApplicationIDsByName,
                                       follower.reservedApplicationNamesByID, follower.nextReservableApplicationID);
          ProdigyApplicationIDFrontier installed;
          return follower.captureApplicationIDFrontier(installed) && installed.cursor == cursor &&
                 installed.entries.size() == initial.entries.size() + added && installed.entries == incoming.applicationIDs.entries;
        });
    return approved.size() == voters;
  };
  if (!confirm(initial.cursor, 0)) return false;
  const String first("firstApp"_ctv), second("secondApp"_ctv);
  ++state.generation;
  if (!leader.reserveApplicationIDMapping(first, firstID) || !confirm(secondID, 1)) return false;
  // Keep the first assignment through v46 and then v47 inside v12.
  ++state.generation;
  DeltaMachineBudget request = {};
  request.schema.assign("small"_ctv);
  request.operationID.assign("123e4567-e89b-42d3-a456-426614174002"_ctv);
  request.delta = 3;
  if (!prodigyInsertMachineBudgetReceipt(state.machineBudgetReceipts, request, 13, state.generation) ||
      !confirm(secondID, 1)) return false;
  ++state.generation;
  auto& reservation = state.deploymentVersionReservations.emplace_back();
  reservation.applicationID = firstID;
  reservation.highWaterVersionID = 1;
  reservation.artifactSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  reservation.planSHA256.assign(reservation.artifactSHA256);
  reservation.conditionalGenesisEligible = true;
  if (!leader.reserveApplicationIDMapping(second, leader.takeNextReservableApplicationID()) || !confirm(secondID + 1, 2)) return false;
  ++state.generation;
  if (!leader.reserveApplicationIDMapping(first, firstID) || !confirm(secondID + 1, 2)) return false;
  for (unsigned i = 0; i < voters - 1; ++i)
  {
    uint16_t a = 0, b = 0;
    if (!followers[i].resolveReservedApplicationID(first, a) || a != firstID ||
        !followers[i].resolveReservedApplicationID(second, b) || b != secondID) return false;
  }
  return true;
}

static void testAutomaticApplicationID(Suite& suite)
{
  EffectProbeBrain brain;
  constexpr uint16_t probe = MeshRegistry::sourceBaselineProbeID;
  // A saved cursor can still point at a free probe ID after a preset upgrade.
  brain.reservedApplicationNamesByID.clear();
  brain.reservedApplicationIDsByName.clear();
  brain.nextReservableApplicationID = probe;
  const auto automatic = brain.takeNextReservableApplicationID();
  const uint16_t expected = MeshRegistry::sourceBaselineProbeDeclared ? uint16_t(probe + 1) : probe;
  suite.expect(automatic == expected,
               "application_id_automatic_skips_only_declared_probe");
  const String name = "explicitProbe"_ctv;
  uint16_t resolved = 0;
  suite.expect(brain.reserveApplicationIDMapping(name, probe) &&
                   brain.resolveReservedApplicationID(name, resolved) && resolved == probe &&
                   brain.takeNextReservableApplicationID() != probe &&
                   brain.resolveReservedApplicationID(name, resolved) && resolved == probe,
               "application_id_explicit_probe_binding_remains_stable");
}

static void testBoundedApplicationID(Suite& suite)
{
  EffectProbeBrain brain;
  brain.masterAuthorityEpoch = 3;
  brain.weAreMaster = brain.hasCompletedInitialMasterElection = brain.ignited = true;
  brain.noMasterYet = false;
  brain.brainConfig.clusterUUID = 0xB001;
  brain.authorityCommitTimeoutMs = 30'000;
  brain.nextReservableApplicationID = 41000;
  ApplicationIDReserveRequest request = {};
  request.applicationName.assign("stagingApp"_ctv);
  ApplicationIDReserveResponse reply = {};
  unsigned replies = 0;
  auto submit = [&] {
    brain.reserveBoundedApplicationID(request, [&](ApplicationIDReserveResponse result) {
      reply = std::move(result);
      ++replies;
    });
  };
  auto expire = [&] { brain.observeAuthorityCommits(Time::msSinceBoot() + brain.authorityCommitTimeoutMs); };

  brain.nBrains = 2;
  submit();
  suite.expect(replies == 1 && !reply.success && !reply.applicationID && !brain.writes &&
                   brain.nextReservableApplicationID == 41000 && !brain.reservedApplicationIDsByName.contains(request.applicationName),
               "application_id_unsupported_topology_cannot_mutate");
  brain.nBrains = 1;
  submit();
  uint16_t resolved = 0;
  suite.expect(replies == 1 && brain.writes == 1 && brain.nextReservableApplicationID == 41001 &&
                   !brain.isApplicationIDReserved(41000) && !brain.resolveReservedApplicationID(request.applicationName, resolved),
               "application_id_unconfirmed_mapping_cannot_authorize_dependents");
  submit();
  suite.expect(replies == 2 && !reply.success && !reply.applicationID && brain.writes == 1,
               "application_id_pending_retry_never_confirms");
  brain.finishWrite();
  suite.expect(replies == 3 && reply.success && reply.created && reply.applicationID == 41000 &&
                   brain.isApplicationIDReserved(41000) && brain.resolveReservedApplicationID(request.applicationName, resolved) &&
                   resolved == 41000, "application_id_confirmed_snapshot_releases_mapping");

  request.requestedApplicationID = 41000;
  brain.nBrains = 2;
  submit();
  suite.expect(replies == 4 && !reply.success && !reply.applicationID && brain.writes == 1,
               "application_id_multi_voter_retry_never_echoes_unproved_id");
  brain.nBrains = 1;
  submit();
  suite.expect(replies == 4 && brain.writes == 2 && brain.nextReservableApplicationID == 41001,
               "application_id_exact_retry_requires_own_receipt");
  brain.finishWrite();
  suite.expect(replies == 5 && reply.success && !reply.created && reply.applicationID == 41000,
               "application_id_exact_retry_confirms_original");
  submit();
  ++brain.nextReservableApplicationID;
  brain.finishWrite();
  expire();
  suite.expect(replies == 6 && !reply.success && !reply.applicationID, "application_id_changed_cursor_blocks_success");
  submit();
  brain.reservedApplicationNamesByID.insert_or_assign(41000, String("different"_ctv));
  brain.finishWrite();
  expire();
  suite.expect(replies == 7 && !reply.success && !reply.applicationID, "application_id_changed_reverse_blocks_success");
  brain.reservedApplicationNamesByID.insert_or_assign(41000, request.applicationName);
  submit();
  brain.reservedApplicationIDsByName.insert_or_assign(request.applicationName, uint16_t(41001));
  brain.finishWrite();
  expire();
  suite.expect(replies == 8 && !reply.success && !reply.applicationID, "application_id_changed_forward_blocks_success");
  brain.reservedApplicationIDsByName.insert_or_assign(request.applicationName, uint16_t(41000));

  request.applicationName.assign("laterApp"_ctv);
  request.requestedApplicationID = 41010;
  submit();
  auto delayed = std::move(brain.write);
  brain.commitMasterAuthorityStateChangeAsync({});
  brain.finishWrite();
  suite.expect(replies == 8 && !brain.isApplicationIDReserved(41010), "application_id_generation_alone_is_insufficient");
  expire();
  if (delayed) delayed(true);
  suite.expect(replies == 9 && !reply.success && !reply.applicationID && !brain.isApplicationIDReserved(41010),
               "application_id_late_receipt_cannot_settle_expired_reply");
  // The commit queued behind the delayed write is issued once that write
  // settles; drain it so the retry below has its own write.
  brain.finishWrite();
  submit();
  brain.finishWrite();
  suite.expect(replies == 10 && reply.success && !reply.created && reply.applicationID == 41010 &&
                   brain.nextReservableApplicationID == 41011 && brain.isApplicationIDReserved(41010),
               "application_id_reproof_after_timeout_preserves_cursor");
  submit();
  brain.advanceMasterAuthorityEpoch();
  brain.finishWrite();
  suite.expect(replies == 11 && !reply.success && !reply.applicationID && !brain.applicationIDWritePending,
               "application_id_epoch_loss_invalidates_late_proof");
  const auto writes = brain.writes;
  request.requestedApplicationID = 41012;
  submit();
  suite.expect(replies == 12 && !reply.success && !reply.applicationID && brain.writes == writes &&
                   brain.nextReservableApplicationID == 41011, "application_id_conflicting_retry_cannot_move_cursor");
  request.requestedApplicationID = 41010;
  submit();
  brain.nBrains = 2;
  brain.finishWrite();
  expire();
  suite.expect(replies == 13 && !reply.success && !reply.applicationID, "application_id_topology_change_blocks_release");
}

#include "authority_enrollment_round_tests.h"
#include "authority_enrollment_boot_tests.h"
#include "authority_enrollment_wire_tests.h"
#include "authority_enrollment_store_tests.h"
#include "authority_enrollment_storage_tests.h"

static int runBoundedAuthorityEffects()
{
  Suite suite;
  LocalNeuron neuron;
  neuron.uuid = 0xB011;
  auto *saved = thisNeuron;
  thisNeuron = &neuron;
  testMachineBudgetOperations(suite);
  testConditionalHandoffDecisions(suite);
  testPersistedApplicationIDFrontier(suite);
  testApplicationIDUnionPreflight(suite);
  testAuthorityEnrollmentRounds(suite);
  testAuthorityEnrollmentPersistence(suite);
  testAuthorityEnrollmentBoot(suite);
  testAuthorityEnrollmentWire(suite);
  testAuthorityEnrollmentStore(suite);
  testAuthorityEnrollmentStorage(suite);
  testWriterLocalEnrollment(suite);
  testApplicationIDTopologyReceipts(suite);
  suite.expect(applicationIDMappingConverges(2), "application_id_two_voter_v12_mapping_and_receipt");
  suite.expect(applicationIDMappingConverges(3), "application_id_three_voter_v12_mapping_and_receipt");
  testAutomaticApplicationID(suite);
  testBoundedApplicationID(suite);
  {
    EffectProbeBrain brain;
    using Receipt = EffectProbeBrain::RuntimePersistenceResult;
    brain.masterAuthorityEpoch = 7;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.fenceUnconfirmedSnapshot();
    suite.expect(!brain.authorityWriterFenced() && brain.masterAuthorityEpoch == 7,
                 "legacy_snapshot_confirmation_policy_unchanged");
    brain.authorityCommitTimeoutMs = 100;
    brain.masterAuthorityRuntimeState.generation = 9;
    brain.durableMasterAuthorityRuntimeStateGeneration = 8;
    suite.expect(!brain.applicationIDFrontierReady(), "older_durability_does_not_publish_current_cursor");
    brain.durableMasterAuthorityRuntimeStateGeneration = 9;
    suite.expect(brain.applicationIDFrontierReady(), "confirmed_cursor_ready_for_reconciliation");
    brain.masterAuthorityPersistencePending = 1;
    brain.fenceUnconfirmedSnapshot();
    suite.expect(!brain.applicationIDFrontierReady(), "unconfirmed_cursor_cannot_escape_on_reconnect");
    unsigned callbacks = 0;
    // The outstanding write admitted in epoch 7 covers the one pending request.
    EffectProbeBrain::MasterAuthorityCommitRequest request = {};
    request.epoch = 7;
    request.generation = 1;
    request.completion = [&](Receipt result) { if (result == Receipt::indeterminate && brain.authorityWriterFenced()) ++callbacks; };
    brain.masterAuthorityCommitCovers.push_back(std::move(request));
    brain.masterAuthorityCommitInFlight = true;
    brain.settleMasterAuthorityCommit(7, 1, Receipt::indeterminate);
    brain.fenceUnconfirmedSnapshot();
    suite.expect(callbacks == 1 && brain.masterAuthorityEpoch == 8 &&
                     !brain.masterAuthorityRuntimeStateDurable && !brain.masterAuthorityPersistencePending &&
                     brain.authorityWriterFenced(),
                 "unconfirmed_snapshot_stays_fenced_after_drain");
  }
  for (unsigned voters : {1u, 2u})
  {
    EffectProbeBrain brain;
    brain.masterAuthorityEpoch = 3;
    brain.nBrains = voters;
    brain.weAreMaster = brain.hasCompletedInitialMasterElection = brain.ignited = true;
    brain.noMasterYet = false;
    brain.brainConfig.clusterUUID = 0xB001;
    brain.authorityCommitTimeoutMs = 30'000;
    auto expire = [&] { brain.observeAuthorityCommits(Time::msSinceBoot() + brain.authorityCommitTimeoutMs); };
    ProdigySingleHolderRecord holder = {};
    holder.service = MeshServices::constrainPrefixToGroup(
        MeshServices::generateStatefulService(123, MeshStatefulRole::clients), 0);
    holder.generation = 1;
    holder.holderUUID = 0xF001;
    brain.singleHolderRuntimeState.push_back(holder);
    unsigned made = 0, held = 0;
    brain.commitSingleHolderRuntimeStateAsync([&](bool durable) { durable ? ++made : ++held; });
    suite.expect(!made && !held && brain.authorityCommitWaiters.size() == 1 &&
                     brain.masterAuthorityRuntimeState.singleHolders == brain.singleHolderRuntimeState,
                 "holder_waits_for_its_authority_record");
    brain.finishWrite();
    suite.expect(made == (voters == 1) && !held, "holder_local_receipt_only_suffices_for_sole_voter");
    expire();
    suite.expect(made + held == 1 && held == (voters == 2) && brain.authorityCommitWaiters.empty(),
                 "holder_missing_peer_keeps_make_closed");

    Machine machine;
    ContainerView member;
    member.uuid = holder.holderUUID;
    member.deploymentID = (uint64_t(123) << 48) | 1;
    member.machine = &machine;
    brain.containers.insert_or_assign(member.uuid, &member);
    auto dispatch = [&] { return brain.dispatchResizeGrant(&member, 2, 256, 512, false, 10); };
    suite.expect(dispatch() && dispatch() && brain.writes == 2 &&
                     brain.pendingResizeGrants.size() == 1 && brain.authorityCommitWaiters.size() == 1 &&
                     !brain.grantChecks, "resize_same_delta_shares_one_write_and_wait");
    brain.finishWrite();
    suite.expect(brain.grantChecks == (voters == 1) && brain.pendingResizeGrants.size() == (voters == 2),
                 "resize_local_receipt_does_not_bypass_quorum");
    expire();
    suite.expect(brain.pendingResizeGrants.empty() && brain.authorityCommitWaiters.empty() &&
                     brain.grantChecks == (voters == 1), "resize_timeout_cannot_grant");
    if (voters == 2)
    {
      suite.expect(dispatch() && brain.writes == 2 && brain.authorityCommitWaiters.size() == 1 &&
                       !brain.grantChecks, "resize_retry_after_timeout_cannot_bypass_quorum");
      brain.advanceMasterAuthorityEpoch();
      suite.expect(brain.pendingResizeGrants.empty() && brain.authorityCommitWaiters.empty() &&
                       !brain.grantChecks, "resize_epoch_loss_retires_pending_grant");
    }
    else
    {
      auto *record = brain.resizeAdoptionRecord(member.uuid);
      if (record)
      {
        record->answered = true;
        record->outcome = uint8_t(ProdigyResizeOutcome::adopted);
        record->adoptedCores = record->cores;
        record->adoptedMemoryMB = record->memoryMB;
        record->adoptedStorageMB = record->storageMB;
        brain.noteMasterAuthorityRuntimeStateChanged();
        suite.expect(dispatch() && brain.grantChecks == 1 && brain.authorityCommitWaiters.size() == 1,
                     "resize_adopted_replay_waits_for_record_revision");
        brain.finishWrite();
        suite.expect(brain.grantChecks == 2 && brain.pendingResizeGrants.empty(),
                     "resize_adopted_replay_reaches_eligibility_after_commit");
      }
      else suite.expect(false, "resize_adopted_record_exists");
    }
    const uint64_t nextDeltaID = brain.masterAuthorityRuntimeState.nextResizeDeltaID;
    brain.masterAuthorityRuntimeState.nextResizeDeltaID = UINT64_MAX;
    suite.expect(brain.dispatchResizeGrant(&member, 3, 256, 512, false, 10) &&
                     brain.pendingResizeGrants.empty(), "resize_exhaustion_blocks_unversioned_fallback");
    brain.masterAuthorityRuntimeState.nextResizeDeltaID = nextDeltaID;
    brain.containers.erase(member.uuid);

    // A local update receipt must not stop the member before a preceding
    // move has opened the new holder's gate.
    brain.singleHolderCommitting.insert(holder.service);
    brain.singleHolderUndurable.insert(holder.service);
    ProdigyStatefulInPlaceUpdateOperation update = {};
    update.predecessorDeploymentID = member.deploymentID;
    update.successorDeploymentID = member.deploymentID + 1;
    update.containerUUID = member.uuid;
    update.machineUUID = 0xF002;
    update.issuedAtMs = 1;
    brain.statefulInPlaceUpdateRuntimeState.push_back(update);
    unsigned issued = 0, refused = 0;
    brain.commitStatefulInPlaceUpdateRuntimeStateAsync([&](bool ok) { ok ? ++issued : ++refused; });
    brain.finishWrite();
    suite.expect(!issued && !refused && brain.authorityCommitWaiters.size() == 1,
                 "in_place_update_waits_for_holder_move");
    brain.singleHolderCommitting.erase(holder.service);
    brain.singleHolderUndurable.erase(holder.service);
    brain.observeAuthorityCommits();
    suite.expect(issued == (voters == 1) && !refused, "in_place_update_requires_own_quorum");
    brain.advanceMasterAuthorityEpoch();
    suite.expect(issued == (voters == 1) && !refused && brain.authorityCommitWaiters.empty(),
                 "in_place_epoch_loss_is_not_a_definitive_refusal");

    const auto beforeConfig = brain.writes;
    unsigned confirmed = 0, uncertain = 0;
    auto reply = [&](Brain::AuthorityCommitOutcome outcome, const String& failure) {
      if (outcome == Brain::AuthorityCommitOutcome::committed) ++confirmed;
      else if (!failure.empty()) ++uncertain;
    };
    brain.awaitManagementEndpointConfiguration(true, reply);
    brain.awaitManagementEndpointConfiguration(false, reply);
    suite.expect(!confirmed && !uncertain && brain.writes == beforeConfig + 1 &&
                     brain.authorityCommitWaiters.size() == 2, "config_retry_waits_without_another_write");
    brain.finishWrite();
    suite.expect(confirmed == (voters == 1 ? 2u : 0u) && !uncertain, "config_both_replies_require_quorum");
    expire();
    suite.expect(confirmed + uncertain == 2 && uncertain == (voters == 2 ? 2u : 0u) &&
                     brain.authorityCommitWaiters.empty(), "config_missing_peer_is_indeterminate");
    brain.awaitManagementEndpointConfiguration(false, reply);
    suite.expect(brain.writes == beforeConfig + 1 && confirmed == (voters == 1 ? 3u : 0u) &&
                     brain.authorityCommitWaiters.size() == (voters == 2), "config_repeat_requires_committed_revision");
    brain.advanceMasterAuthorityEpoch();
    suite.expect(uncertain == (voters == 2 ? 3u : 0u) && brain.authorityCommitWaiters.empty(),
                 "config_epoch_loss_settles_retry");
    if (voters == 1)
    {
      brain.awaitManagementEndpointConfiguration(true, reply);
      auto older = std::move(brain.write);
      brain.awaitManagementEndpointConfiguration(true, reply);
      if (older) older(true);
      brain.finishWrite();
      suite.expect(confirmed == 4 && uncertain == 1 && brain.authorityCommitWaiters.empty(),
                   "config_newer_revision_cannot_confirm_replaced_value");
    }

    ProdigyDeploymentPlacementPolicy policy = {};
    policy.applicationID = 123;
    policy.versionID = 8;
    policy.operationID.assign("123e4567-e89b-42d3-a456-426614174002"_ctv);
    policy.eligibleMachineUUIDs.push_back(0xA001);
    auto prior = policy;
    prior.versionID = 7;
    prior.operationID.assign("123e4567-e89b-42d3-a456-426614174001"_ctv);
    brain.masterAuthorityRuntimeState.deploymentPlacementPolicies.push_back(prior);
    const auto cluster = brain.brainConfig.clusterUUID;
    brain.brainConfig.clusterUUID = 0;
    suite.expect(!brain.placementPolicyAuthorityReady() && !brain.placementPolicyReadyForAdmission(prior),
                 "placement_missing_cluster_blocks_update_and_admission");
    const auto timeout = brain.authorityCommitTimeoutMs;
    brain.authorityCommitTimeoutMs = 0;
    suite.expect(brain.placementPolicyAuthorityReady() && brain.placementPolicyReadyForAdmission(prior),
                 "placement_legacy_bootstrap_behavior_unchanged");
    brain.authorityCommitTimeoutMs = timeout;
    brain.brainConfig.clusterUUID = cluster;
    brain.hasCompletedInitialMasterElection = false;
    suite.expect(!brain.placementPolicyAuthorityReady() && !brain.placementPolicyReadyForAdmission(prior),
                 "placement_unestablished_authority_cannot_replay");
    brain.hasCompletedInitialMasterElection = true;
    brain.nBrains = 0;
    suite.expect(!brain.placementPolicyAuthorityReady() && !brain.placementPolicyReadyForAdmission(prior),
                 "placement_requires_a_configured_voter");
    brain.nBrains = voters;
    const auto beforePolicy = brain.writes;
    unsigned accepted = 0, unresolved = 0;
    auto answer = [&](Brain::AuthorityCommitOutcome outcome, const String&) {
      outcome == Brain::AuthorityCommitOutcome::committed ? ++accepted : ++unresolved;
    };
    const uint64_t revision = brain.masterAuthorityRuntimeState.generation + 1;
    brain.awaitPlacementPolicyCommit(policy, false, revision, answer);
    brain.awaitPlacementPolicyCommit(policy, true, revision, answer);
    suite.expect(!accepted && !unresolved && brain.writes == beforePolicy + 1 &&
                     !brain.placementPolicyReadyForAdmission(policy) && !brain.placementPolicyReadyForAdmission(policy),
                 "placement_first_spin_and_retry_blocked_before_write");
    suite.expect(brain.placementPolicyReadyForAdmission(prior),
                 "placement_prior_successor_unaffected_by_pending_write");
    brain.finishWrite();
    suite.expect(accepted == (voters == 1 ? 2u : 0u) && brain.placementPolicyReadyForAdmission(policy) == (voters == 1),
                 "placement_admission_and_both_replies_require_quorum");
    expire();
    suite.expect(unresolved == (voters == 2 ? 2u : 0u) && brain.placementPolicyReadyForAdmission(policy) == (voters == 1),
                 "placement_wait_timeout_does_not_release_policy");
    if (voters == 2)
    {
      brain.awaitPlacementPolicyCommit(policy, true, revision, answer);
      brain.advanceMasterAuthorityEpoch();
      suite.expect(!accepted && unresolved == 3 && brain.writes == beforePolicy + 1 &&
                       !brain.placementPolicyReadyForAdmission(policy), "placement_epoch_loss_keeps_pending_policy_closed");
    }
    else
    {
      auto later = policy;
      later.versionID = 9;
      later.operationID.assign("123e4567-e89b-42d3-a456-426614174003"_ctv);
      brain.awaitPlacementPolicyCommit(later, false, revision + 1, answer);
      expire();
      suite.expect(brain.placementPolicyReadyForAdmission(policy) && !brain.placementPolicyReadyForAdmission(later),
                   "placement_unrelated_write_preserves_committed_policy");
      brain.finishWrite();
      suite.expect(brain.placementPolicyReadyForAdmission(later) && accepted == 2 && unresolved == 1 &&
                       brain.pendingPlacementPolicyGenerations.empty(), "placement_late_commit_allows_retry_without_second_reply");
    }

    TaskExecutionRecord task = {};
    task.executionID = (uint64_t(125) << 48) | 7;
    task.applicationID = 125;
    task.versionID = 7;
    task.fingerprint.assign("task-stage-identity"_ctv);
    task.acceptedAtMs = task.updatedAtMs = 123;
    task.state = TaskExecutionState::accepted;
    unsigned resumed = 0;
    auto stage = [&](bool create) {
      auto owner = std::make_shared<Brain::PendingMothershipSpinArtifact>();
      owner->deploymentID = task.executionID;
      owner->authorityEpoch = brain.masterAuthorityEpoch;
      owner->requestFrame.assign("original-frame"_ctv);
      brain.pendingMothershipSpinArtifacts.insert_or_assign(task.executionID, owner);
      brain.awaitTaskStage(owner, task, create, [&] { ++resumed; });
      return owner;
    };
    auto pending = stage(true);
    suite.expect(!resumed && brain.deploymentAdmissionPending(task.executionID) &&
                     brain.authorityCommitWaiters.size() == 1 && brain.taskStageMatches(*pending),
                 "task_stage_owned_before_local_receipt");
    expire();
    suite.expect(!resumed && pending->requestFrame.empty() && brain.authorityCommitWaiters.empty() &&
                     brain.deploymentAdmissionPending(task.executionID) && !brain.canRetryTaskStage(*pending) &&
                     brain.pendingMothershipSpinArtifacts.contains(task.executionID) &&
                     brain.pendingMothershipSpinArtifacts.find(task.executionID)->second == pending,
                 "task_stage_missing_completion_keeps_owner_after_deadline");
    brain.finishWrite();
    suite.expect(!resumed && brain.canRetryTaskStage(*pending) == (voters == 1),
                 "task_stage_late_receipt_never_resumes_original");
    auto savedExecution = brain.masterAuthorityRuntimeState.taskExecutions.find(task.executionID);
    if (savedExecution == brain.masterAuthorityRuntimeState.taskExecutions.end())
    {
      suite.expect(false, "task_stage_missing_acceptance");
      continue;
    }
    auto& savedTask = savedExecution->second;
    ++savedTask.acceptedAtMs;
    suite.expect(!brain.taskStageMatches(*pending) && !brain.canRetryTaskStage(*pending),
                 "task_stage_retry_requires_same_acceptance");
    savedTask.acceptedAtMs = task.acceptedAtMs;
    savedTask.fingerprint.assign("replacement"_ctv);
    suite.expect(!brain.taskStageMatches(*pending, true), "task_stage_replacement_blocks_final_admission");
    savedTask.fingerprint = task.fingerprint;
    ++savedTask.attemptsStarted;
    suite.expect(!brain.taskReadyForAdmission(task.executionID, savedTask) && !brain.taskStageMatches(*pending, true),
                 "task_stage_attempt_cannot_be_readmitted");
    --savedTask.attemptsStarted;
    if (voters == 1)
    {
      const auto writes = brain.writes;
      pending = stage(false);
      brain.observeAuthorityCommits();
      suite.expect(resumed == 1 && brain.writes == writes && pending->taskAdmissionDurable &&
                       brain.deploymentAdmissionPending(task.executionID) && !brain.canRetryTaskStage(*pending),
                   "task_stage_exact_retry_resumes_once_and_still_needs_plan_commit");
    }

    ++task.executionID;
    ++task.versionID;
    pending = stage(true);
    auto negative = std::move(brain.write);
    if (negative) negative(false);
    suite.expect(!pending->taskAdmissionDurable && brain.taskStageMatches(*pending) &&
                     brain.authorityCommitWaiters.size() == 1, "task_stage_negative_local_receipt_never_rolls_back");
    expire();
    suite.expect(resumed == (voters == 1) && !brain.canRetryTaskStage(*pending) &&
                     brain.taskStageMatches(*pending) && brain.deploymentAdmissionPending(task.executionID),
                 "task_stage_negative_receipt_deadline_keeps_identity");
    ++task.executionID;
    ++task.versionID;
    pending = stage(true);
    brain.advanceMasterAuthorityEpoch();
    brain.finishWrite();
    suite.expect(resumed == (voters == 1) && pending->requestFrame.empty() && !brain.canRetryTaskStage(*pending) &&
                     brain.deploymentAdmissionPending(task.executionID) && brain.authorityCommitWaiters.empty(),
                 "task_stage_epoch_loss_fences_late_local_completion");
  }
  thisNeuron = saved;
  return suite.failed ? EXIT_FAILURE : EXIT_SUCCESS;
}

int main()
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"bounded-authority-effects"}) == false) return 2;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "bounded-authority-effects") == 0)
    return runBoundedAuthorityEffects();
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  // Ring owns process-wide slots. Separate children give every case a fresh
  // Ring, Brain, writer failure latch, and private TidesDB directory.
  int failed = runBoundedAuthorityEffects() != EXIT_SUCCESS;
  for (Scenario scenario : {Scenario::success, Scenario::snapshotFailure, Scenario::bootFailure,
                           Scenario::epochChange, Scenario::reusedConnection,
                           Scenario::ownershipFailure, Scenario::ownershipEpochChange})
  {
    const pid_t child = ::fork();
    if (child == 0) ::_exit(runScenario(scenario));
    int status = 0;
    if (child < 0 || ::waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) ++failed;
  }
  for (auto [correction, quiet] : {std::pair<int64_t, bool>{-20, false}, {20, false}, {-20, true}})
  {
    const pid_t child = ::fork();
    if (child == 0) ::_exit(runHeartbeatClockStep(correction, quiet));
    int status = 0;
    if (child < 0 || ::waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) ++failed;
  }
  failed += runMasterAuthorityReplicationLoad() != 0;
  dprintf(1, "ASYNC_AUTHORITY_RESULT failed_scenarios=%d\n", failed);
  return failed ? 1 : 0;
}
