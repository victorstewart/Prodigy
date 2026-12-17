#include <includes.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/multiplexer.h>
#include <networking/ring.h>
#include <networking/time.h>
#include <prodigy/artifact.io.h>
#include <prodigy/persistent.state.h>
#include <prodigy/persistent.writer.h>

#include <atomic>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include <vector>

#include <prodigy/dev/tests/persistence_fixture.h>

#include <prodigy/dev/tests/test_selector.h>

// Ring deadlines in this unit are hang guards, not latency budgets. Each test
// asserts its property (durable, complete, ordered, read back whole) once the
// Ring exits; on a loaded shared host one synced write can take seconds.
static constexpr uint64_t asyncPersistenceHangGuardMs = 60'000;

static ProdigyPersistentBootState bootState(const char *user)
{
  ProdigyPersistentBootState state = {};
  state.bootstrapSshUser.assign(user);
  return state;
}

static constexpr uint64_t bootRequestBytes = 4 * sizeof(ProdigyPersistentBootState) + 4096;
static constexpr uint64_t snapshotRequestBytes = 4 * sizeof(ProdigyPersistentBrainSnapshot) + bootRequestBytes;

static String persistenceView(String& backing)
{
  return String(const_cast<uint8_t *>(backing.data()), backing.size(), Copy::no, backing.size());
}

static void corruptPersistenceBacking(String& backing)
{
  std::memset(const_cast<uint8_t *>(backing.data()), '!', backing.size());
}

static void testPersistentWriterOwnsVersionedAuthorityState(TestSuite& suite)
{
  String witnessBootstrap = {}; witnessBootstrap.assign("witness-bootstrap"_ctv);
  String noticeName = {}; noticeName.assign("credential-name"_ctv);
  String noticeProvider = {}; noticeProvider.assign("credential-provider"_ctv);
  String deploymentBlob = {}; deploymentBlob.assign("deployment-blob-sha"_ctv);
  String failedReason = {}; failedReason.assign("terminal-failure"_ctv);
  String scalerName = {}; scalerName.assign("terminal-scaler"_ctv);
  String cancellationOperationID = {}; cancellationOperationID.assign("00000000-0000-4000-8000-000000000001"_ctv);
  String reservedName = {}; reservedName.assign("reserved-name"_ctv);
  String reservedValue = {}; reservedValue.assign("reserved-value"_ctv);

  ProdigyPersistentBrainSnapshot snapshot = {};
  snapshot.brainConfig.clusterUUID = 0xa551;
  snapshot.masterAuthority.runtimeState.generation = 9;
  ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
  witness.machineUUID = 0xa552;
  witness.containerBootstraps.push_back(persistenceView(witnessBootstrap));
  snapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.push_back(std::move(witness));
  ApiCredentialExpiryNotice notice = {};
  notice.stableID = 7;
  notice.applicationID = 91;
  notice.name = persistenceView(noticeName);
  notice.provider = persistenceView(noticeProvider);
  snapshot.masterAuthority.runtimeState.apiCredentialExpiryNotices.push_back(std::move(notice));
  DeploymentPlan plan = {};
  plan.config.applicationID = 91;
  plan.config.versionID = 1;
  plan.config.containerBlobSHA256 = persistenceView(deploymentBlob);
  snapshot.masterAuthority.deploymentPlans.insert_or_assign(0x5b000000000001ULL, std::move(plan));
  FailedDeploymentRecord failed = {};
  failed.reason = persistenceView(failedReason);
  failed.applicationID = 91;
  failed.deploymentID = (uint64_t(91) << 48) | 1;
  failed.hasTerminalReport = true;
  ScalerState scaler = {};
  scaler.name = persistenceView(scalerName);
  failed.terminalReport.lastScalerStates.push_back(std::move(scaler));
  failed.hasOperatorCancellation = true;
  failed.operationID = persistenceView(cancellationOperationID);
  failed.successorDeploymentID = (uint64_t(91) << 48) | 2;
  failed.cancellationPhase = CancelDeploymentPhase::accepted;
  failed.cancellationGeneration = 1;
  snapshot.masterAuthority.failedDeployments.insert_or_assign(failed.deploymentID, std::move(failed));
  snapshot.masterAuthority.reservedApplicationIDsByName.insert_or_assign(persistenceView(reservedName), 91);
  snapshot.masterAuthority.reservedApplicationNamesByID.insert_or_assign(91, persistenceView(reservedValue));

  ProdigyPersistentBrainSnapshot emptySnapshot = {};
  const uint64_t emptyBytes = ProdigyPersistentStateWriter::retainedBytesFor(emptySnapshot);
  const uint64_t richBytes = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
  const bool detached = ProdigyPersistentStateWriter::detach(snapshot);
  corruptPersistenceBacking(witnessBootstrap);
  corruptPersistenceBacking(noticeName);
  corruptPersistenceBacking(noticeProvider);
  corruptPersistenceBacking(deploymentBlob);
  corruptPersistenceBacking(failedReason);
  corruptPersistenceBacking(scalerName);
  corruptPersistenceBacking(cancellationOperationID);
  corruptPersistenceBacking(reservedName);
  corruptPersistenceBacking(reservedValue);

  const auto planIt = snapshot.masterAuthority.deploymentPlans.find(0x5b000000000001ULL);
  const auto failedIt = snapshot.masterAuthority.failedDeployments.find((uint64_t(91) << 48) | 1);
  const auto reservedIDIt = snapshot.masterAuthority.reservedApplicationIDsByName.find("reserved-name"_ctv);
  const auto reservedNameIt = snapshot.masterAuthority.reservedApplicationNamesByID.find(91);
  const bool owned = detached && richBytes > emptyBytes && richBytes <= ProdigyPersistentStateWriter::maximumRetainedBytes &&
      snapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.size() == 1 &&
      snapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0].containerBootstraps[0].equals("witness-bootstrap"_ctv) &&
      snapshot.masterAuthority.runtimeState.apiCredentialExpiryNotices.size() == 1 &&
      snapshot.masterAuthority.runtimeState.apiCredentialExpiryNotices[0].name.equals("credential-name"_ctv) &&
      snapshot.masterAuthority.runtimeState.apiCredentialExpiryNotices[0].provider.equals("credential-provider"_ctv) &&
      planIt != snapshot.masterAuthority.deploymentPlans.end() && planIt->second.config.containerBlobSHA256.equals("deployment-blob-sha"_ctv) &&
      failedIt != snapshot.masterAuthority.failedDeployments.end() && failedIt->second.reason.equals("terminal-failure"_ctv) &&
      failedIt->second.terminalReport.lastScalerStates.size() == 1 &&
      failedIt->second.terminalReport.lastScalerStates[0].name.equals("terminal-scaler"_ctv) &&
      failedIt->second.operationID.equals("00000000-0000-4000-8000-000000000001"_ctv) &&
      reservedIDIt != snapshot.masterAuthority.reservedApplicationIDsByName.end() && reservedIDIt->second == 91 &&
      reservedNameIt != snapshot.masterAuthority.reservedApplicationNamesByID.end() && reservedNameIt->second.equals("reserved-value"_ctv);
  suite.expect(owned, "async_persistence_writer_owns_versioned_authority_fields_and_sorted_maps");

  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  bool completed = false;
  bool durable = false;
  ProdigyPersistentBrainSnapshot recovered = {};
  String failure = {};
  bool admitted = false;
  if (io)
  {
    ProdigyPersistentStateWriter writer(store, *io);
    admitted = writer.submitSnapshot(snapshot, {}, richBytes, [&](auto&& result) {
      durable = result.durable && result.snapshotDurable && result.bootStateDurable;
      completed = true;
      Ring::exit = true;
    });
    ring.armDeadline(asyncPersistenceHangGuardMs);
    Ring::start();
    suite.expect(!ring.timedOut && admitted && completed && durable && writer.drainForExec(),
                 "async_persistence_versioned_authority_writer_completes_durable_snapshot");
    io->stop();
    ring.drainStoppedIO();
  }
  store.close();
  ProdigyPersistentStateStore reopened(root.path);
  const bool recoveredOK = owned && io != nullptr && admitted && completed && durable &&
      reopened.loadBrainSnapshot(recovered, &failure);
  const auto recoveredPlan = recovered.masterAuthority.deploymentPlans.find(0x5b000000000001ULL);
  const auto recoveredFailed = recovered.masterAuthority.failedDeployments.find((uint64_t(91) << 48) | 1);
  const auto recoveredReservedID = recovered.masterAuthority.reservedApplicationIDsByName.find("reserved-name"_ctv);
  const auto recoveredReservedName = recovered.masterAuthority.reservedApplicationNamesByID.find(91);
  suite.expect(recoveredOK && recovered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.size() == 1 &&
                   recovered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0].containerBootstraps[0].equals("witness-bootstrap"_ctv) &&
                   recovered.masterAuthority.runtimeState.apiCredentialExpiryNotices.size() == 1 &&
                   recovered.masterAuthority.runtimeState.apiCredentialExpiryNotices[0].name.equals("credential-name"_ctv) &&
                   recoveredPlan != recovered.masterAuthority.deploymentPlans.end() &&
                   recoveredPlan->second.config.containerBlobSHA256.equals("deployment-blob-sha"_ctv) &&
                   recoveredFailed != recovered.masterAuthority.failedDeployments.end() &&
                   recoveredFailed->second.reason.equals("terminal-failure"_ctv) &&
                   recoveredFailed->second.terminalReport.lastScalerStates.size() == 1 &&
                   recoveredFailed->second.terminalReport.lastScalerStates[0].name.equals("terminal-scaler"_ctv) &&
                   recoveredFailed->second.operationID.equals("00000000-0000-4000-8000-000000000001"_ctv) &&
                   recoveredReservedID != recovered.masterAuthority.reservedApplicationIDsByName.end() &&
                   recoveredReservedName != recovered.masterAuthority.reservedApplicationNamesByID.end() &&
                   recoveredReservedName->second.equals("reserved-value"_ctv),
               "async_persistence_versioned_authority_fields_survive_private_tidesdb_reopen");
  reopened.close();
}

static void testPersistentWriterRetainsOwnedStorage(TestSuite& suite)
{
  for (MemoryType memory : {MemoryType::heap, MemoryType::mmap})
  {
    ProdigyPersistentBrainSnapshot snapshot = {};
    String bundle(4096, memory);
    bundle.assign("already-owned-runtime-bundle"_ctv);
    const uint8_t *ownedAddress = bundle.data();
    static_assert(std::is_same_v<decltype(std::declval<ProdigyUpdateBundle&>().data()), const uint8_t *>);
    static_assert(!std::is_convertible_v<const ProdigyUpdateBundle&, const String&>);
    ProdigyPersistentBrainSnapshot duplicate = {};
    String expectedDigest = {}, actualDigest = {};
    {
      ProdigyUpdateBundle live;
      suite.expect(prodigyComputeSHA256Hex(bundle, expectedDigest) && live.take(std::move(bundle)),
                   "async_persistence_bundle_seals_owned_storage");
      snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob = live;
      duplicate.masterAuthority.runtimeState.updateSelf.bundleBlob = live;
      suite.expect(live.assign("replacement"_ctv), "async_persistence_bundle_replaces_live_owner");
      live.clear();
    }
    const auto& captured = duplicate.masterAuthority.runtimeState.updateSelf.bundleBlob;
    suite.expect(captured.data() == ownedAddress && prodigyComputeSHA256Hex(captured, actualDigest) &&
                     actualDigest == expectedDigest, "async_persistence_bundle_capture_survives_live_replacement");
    const uint64_t before = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
    suite.expect(ProdigyPersistentStateWriter::detach(snapshot) &&
                     snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.data() == ownedAddress &&
                     snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.equals("already-owned-runtime-bundle"_ctv) &&
                     ProdigyPersistentStateWriter::retainedBytesFor(snapshot) == before,
                 memory == MemoryType::heap ? "async_persistence_detach_keeps_owned_heap_bundle_without_recopy" :
                                             "async_persistence_detach_keeps_owned_mmap_bundle_without_recopy");
  }
  {
    ProdigyPersistentBrainSnapshot small = {}, large = {};
    String spare(1 << 20, MemoryType::heap);
    spare.assign("x"_ctv);
    auto& payload = large.masterAuthority.runtimeState.updateSelf.bundleBlob;
    suite.expect(small.masterAuthority.runtimeState.updateSelf.bundleBlob.assign("x"_ctv) &&
                     payload.take(std::move(spare)), "async_persistence_capacity_fixture");
    auto duplicate = large;
    const auto largeBytes = ProdigyPersistentStateWriter::retainedBytesFor(large);
    const auto smallBytes = ProdigyPersistentStateWriter::retainedBytesFor(small);
    suite.expect(smallBytes && largeBytes >= smallBytes + (1 << 19) &&
                     ProdigyPersistentStateWriter::retainedBytesFor(duplicate) == largeBytes,
                 "async_persistence_shared_bundle_charges_spare_capacity_per_request");
    suite.expect(!payload.assign(payload.data(), uint64_t(UINT32_MAX) + 1) && payload.equals("x"_ctv),
                 "async_persistence_failed_bundle_capture_preserves_prior_owner");
    ProdigyPersistentUpdateSelfState candidate = {}, previous = {};
    constexpr uint8_t input[] = {65, 0, 66};
    String bytes = {};
    candidate.workerFailure.assign("tail"_ctv);
    suite.expect(candidate.bundleBlob.assign(input, sizeof(input)) && previous.bundleBlob.assign("prior"_ctv) &&
                     BitseryEngine::serialize(bytes, candidate), "async_persistence_bundle_codec_fixture");
    if (bytes.size() > 1)
    {
      suite.expect(!BitseryEngine::deserializeSafe(bytes.data(), bytes.data() + bytes.size() - 1, previous) &&
                       previous.bundleBlob.equals("prior"_ctv), "async_persistence_truncated_tail_keeps_prior_bundle");
      suite.expect(BitseryEngine::deserializeSafe(bytes, previous) && previous == candidate,
                   "async_persistence_embedded_nul_bundle_and_tail_roundtrip");
    }
  }
  for (bool readOnly : {false, true})
  {
    char backing[] = "borrowed-runtime-bundle";
    ProdigyPersistentBrainSnapshot snapshot = {};
    auto& state = snapshot.masterAuthority.runtimeState.updateSelf;
    auto& bundle = state.bundleBlob;
    // Keep a raw view on the normal writer detach path as well.
    if (readOnly) state.workerFailure.setInvariant(static_cast<const char *>(backing), sizeof(backing) - 1);
    else state.workerFailure.setInvariant(backing, sizeof(backing) - 1);
    const uint8_t *borrowedAddress = state.workerFailure.data();
    String view = state.workerFailure;
    suite.expect(bundle.take(std::move(view)), "async_persistence_bundle_captures_borrowed_input");
    const bool detached = ProdigyPersistentStateWriter::detach(snapshot);
    std::memset(backing, '!', sizeof(backing) - 1);
    suite.expect(detached && state.workerFailure.data() != borrowedAddress && state.workerFailure.ownsMemory() &&
                     state.workerFailure.equals("borrowed-runtime-bundle"_ctv) &&
                     bundle.data() != borrowedAddress && bundle.owned() &&
                     bundle.equals("borrowed-runtime-bundle"_ctv),
                 readOnly ? "async_persistence_detach_copies_readonly_bundle_before_backing_changes" :
                            "async_persistence_detach_copies_view_bundle_before_backing_changes");
  }
}

static uint64_t p95(const std::vector<uint64_t>& samples)
{
  if (samples.empty()) return 0;
  std::vector<uint64_t> sorted = samples;
  std::sort(sorted.begin(), sorted.end());
  return sorted[(sorted.size() * 95 + 99) / 100 - 1];
}

static void runUpdateBundleWriterMeasurement(TestSuite& suite, const char *bundlePath)
{
  if (bundlePath == nullptr || bundlePath[0] == '\0') return;
  String bundle = {};
  Filesystem::openReadAtClose(-1, String(bundlePath), bundle);
  String expectedDigest = {};
  String failure = {};
  suite.expect(bundle.empty() == false && prodigyComputeSHA256Hex(bundle, expectedDigest, &failure),
               "async_persistence_bundle_measurement_reads_and_hashes_runtime_bundle");
  if (bundle.empty() || expectedDigest.empty()) return;

  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "async_persistence_bundle_measurement_starts_writer");
  if (!io) return;
  ProdigyPersistentStateWriter writer(store, *io);
  std::vector<uint64_t> submissionUs = {};
  std::vector<uint64_t> completionUs = {};
  std::vector<uint64_t> timerUs = {};
  uint32_t completed = 0;
  bool durable = true;
  ProdigyUpdateBundle liveBundle;
  // Budget the detached payload, public-state copy, and serialized buffers.
  const uint64_t retainedBytes = 4 * uint64_t(bundle.size()) + snapshotRequestBytes +
      (bundle.tentativeCapacity() - bundle.size());
  std::chrono::steady_clock::time_point previousTick = std::chrono::steady_clock::now();
  std::function<void()> submitNext = {};
  submitNext = [&] {
    const auto started = std::chrono::steady_clock::now();
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID = 0xA51CULL;
    snapshot.masterAuthority.runtimeState.generation = uint64_t(completed + 1);
    // Seal the input inside the first timed sample. The coordinator retains
    // the same payload across all ten captures, including the first receipt.
    if (completed == 0 && !liveBundle.take(std::move(bundle)))
    {
      suite.expect(false, "async_persistence_bundle_capture_failed");
      durable = false;
      Ring::exit = true;
      return;
    }
    snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob = liveBundle;
    snapshot.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 = expectedDigest;
    const bool admitted = writer.submitSnapshot(std::move(snapshot), bootState("bundle-measurement"), retainedBytes,
        [&, started](auto&& result) {
          const auto finished = std::chrono::steady_clock::now();
          completionUs.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(finished - started).count()));
          durable = durable && result.durable && result.snapshotDurable && result.bootStateDurable;
          ++completed;
          if (completed < 10) submitNext();
          else if (timerUs.size() >= 30) Ring::exit = true;
        });
    const auto submitted = std::chrono::steady_clock::now();
    submissionUs.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(submitted - started).count()));
    durable = durable && admitted;
    if (!admitted) Ring::exit = true;
  };
  ring.tickAction = [&] {
    const auto now = std::chrono::steady_clock::now();
    timerUs.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(now - previousTick).count()));
    previousTick = now;
    if (completed == 10 && timerUs.size() >= 30) Ring::exit = true;
    else ring.armTick(2);
  };
  submitNext();
  ring.armTick(2);
  ring.armDeadline(10'000);
  Ring::start();
  uint64_t maxSubmissionUs = 0;
  uint64_t maxTimerUs = 0;
  for (uint64_t sample : submissionUs) maxSubmissionUs = std::max(maxSubmissionUs, sample);
  for (uint64_t sample : timerUs) maxTimerUs = std::max(maxTimerUs, sample);
  dprintf(STDERR_FILENO, "async_persistence_bundle bytes=%llu submission_us=", (unsigned long long)liveBundle.size());
  for (uint64_t sample : submissionUs) dprintf(STDERR_FILENO, "%llu,", (unsigned long long)sample);
  dprintf(STDERR_FILENO, " completion_us=");
  for (uint64_t sample : completionUs) dprintf(STDERR_FILENO, "%llu,", (unsigned long long)sample);
  dprintf(STDERR_FILENO, " timer_us=");
  for (uint64_t sample : timerUs) dprintf(STDERR_FILENO, "%llu,", (unsigned long long)sample);
  dprintf(STDERR_FILENO, " timer_p95_us=%llu timer_max_us=%llu\n", (unsigned long long)p95(timerUs), (unsigned long long)maxTimerUs);
  ProdigyPersistentBrainSnapshot loaded = {};
  String loadedDigest = {};
  failure.clear();
  const bool readback = store.loadBrainSnapshot(loaded, &failure) &&
      prodigyComputeSHA256Hex(loaded.masterAuthority.runtimeState.updateSelf.bundleBlob, loadedDigest, &failure) &&
      loadedDigest.equals(expectedDigest);
  suite.expect(!ring.timedOut && completed == 10 && durable && completionUs.size() == 10 && readback,
               "async_persistence_bundle_measurement_ten_durable_receipts_and_exact_digest_readback");
  suite.expect(timerUs.size() >= 30 && p95(timerUs) <= 10'000 && maxTimerUs < 50'000 && maxSubmissionUs < 10'000,
               "async_persistence_bundle_measurement_durable_writer_latency_contract");
  suite.expect(writer.drainForExec(), "async_persistence_bundle_measurement_drains_writer");
  io->stop();
  ring.drainStoppedIO();
}

static void runUpdateBundleBackpressureMeasurement(TestSuite& suite, const char *bundlePath)
{
  if (bundlePath == nullptr || bundlePath[0] == '\0') return;
  String bundle = {};
  Filesystem::openReadAtClose(-1, String(bundlePath), bundle);
  suite.expect(bundle.size() == 34'931'059,
                "async_persistence_backpressure_reads_runtime6_sized_bundle");
  if (bundle.size() != 34'931'059) return;

  PersistenceRing ring;
  ScopedPersistentRoot root;
  ProdigyPersistentStateStore store(root.path);
  auto io = ProdigyArtifactIO::startOwned();
  suite.expect(io != nullptr, "async_persistence_backpressure_starts_writer");
  if (!io) return;
  ProdigyPersistentStateWriter writer(store, *io);
  auto snapshotWithBundle = [&bundle](uint64_t generation) {
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.masterAuthority.runtimeState.generation = generation;
    snapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.assign(bundle.data(), bundle.size());
    snapshot.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"_ctv;
    return snapshot;
  };
  auto requestBytesFor = [](ProdigyPersistentBrainSnapshot& snapshot) {
    ProdigyPersistentBootState boot = {};
    const uint64_t snapshotBytes = ProdigyPersistentStateWriter::retainedBytesFor(snapshot);
    const uint64_t bootBytes = ProdigyPersistentStateWriter::retainedBytesFor(boot);
    return snapshotBytes && bootBytes && snapshotBytes <= ProdigyPersistentStateWriter::maximumRetainedBytes - bootBytes
        ? snapshotBytes + bootBytes : uint64_t(0);
  };
  ProdigyPersistentBrainSnapshot first = snapshotWithBundle(1);
  const uint64_t requestBytes = requestBytesFor(first);
  suite.expect(requestBytes != 0 && requestBytes < ProdigyPersistentStateWriter::maximumRetainedBytes,
                "async_persistence_backpressure_uses_exact_schema_accounting");
  if (!requestBytes)
  {
    io->stop();
    ring.drainStoppedIO();
    return;
  }

  // The runtime bundle size may admit more than two snapshots under the
  // 512 MiB owner budget. Fill the actual smaller byte/job bound, then prove
  // the next request is transiently rejected and every admitted request drains.
  const uint32_t byteAdmissionCount = static_cast<uint32_t>(ProdigyPersistentStateWriter::maximumRetainedBytes / requestBytes);
  const uint32_t admittedCount = std::min(byteAdmissionCount, ProdigyArtifactIO::maximumJobs);
  suite.expect(admittedCount != 0, "async_persistence_backpressure_has_runtime6_admission_capacity");
  if (admittedCount == 0)
  {
    io->stop();
    ring.drainStoppedIO();
    return;
  }
  const ProdigyArtifactIO::Admission expectedRejection = admittedCount == ProdigyArtifactIO::maximumJobs
      ? ProdigyArtifactIO::Admission::jobCapacity : ProdigyArtifactIO::Admission::byteCapacity;
  std::fprintf(stderr, "async_persistence_backpressure requestBytes=%llu admittedCount=%u expectedAdmission=%u\n",
               static_cast<unsigned long long>(requestBytes), admittedCount, static_cast<unsigned>(expectedRejection));

  uint32_t completedReceipts = 0;
  uint32_t durableReceipts = 0;
  bool allAdmitted = true;
  for (uint32_t index = 0; index < admittedCount; ++index)
  {
    ProdigyPersistentBrainSnapshot snapshot = index == 0 ? std::move(first) : snapshotWithBundle(index + 1);
    allAdmitted &= writer.submitSnapshot(std::move(snapshot), {}, requestBytes,
        [&completedReceipts, &durableReceipts, admittedCount](auto&& result) {
          durableReceipts += result.snapshotDurable && result.bootStateDurable;
          if (++completedReceipts == admittedCount) Ring::exit = true;
        });
  }
  const ProdigyArtifactIO::Admission nextAdmission = writer.admission(requestBytes);
  const bool nextAdmitted = writer.submitSnapshot(snapshotWithBundle(admittedCount + 1), {}, requestBytes,
      [&durableReceipts](auto&& result) { durableReceipts += result.snapshotDurable && result.bootStateDurable; });
  ring.armDeadline(10'000);
  Ring::start();
  suite.expect(allAdmitted && nextAdmission == expectedRejection && nextAdmitted == false &&
                   completedReceipts == admittedCount && durableReceipts == admittedCount && writer.drainForExec(),
               "async_persistence_backpressure_rejects_only_transient_next_runtime6_snapshot");
  io->stop();
  ring.drainStoppedIO();
}

static void testLocalBrainMutationWriter(TestSuite& suite)
{
  {
    PersistenceRing ring;
    auto io = ProdigyArtifactIO::startOwned();
    suite.expect(io != nullptr, "image_turn_starts_worker");
    if (io)
    {
      ProdigyArtifactIO::ImageLease first, second;
      bool canceled = false;
      const auto owner = std::this_thread::get_id();
      bool resumedOnRing = false;
      io->whenImageTurnAvailable([&](auto lease) { first = std::move(lease); });
      io->whenImageTurnAvailable([&](auto lease) {
        resumedOnRing = std::this_thread::get_id() == owner;
        second = std::move(lease);
        Ring::exit = true;
      });
      io->whenImageTurnAvailable([&](auto lease) { canceled = !lease; });
      suite.expect(first && !second && !canceled && io->admissionState(0).retainedJobs == 0,
                   "image_turn_waits_without_occupying_worker");
      const bool admitted = io->submit(0,
          [last = std::move(first)]() mutable { last.reset(); },
          [] {}, [](std::exception_ptr) { Ring::exit = true; });
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(admitted && !ring.timedOut && resumedOnRing && second && !canceled,
                   "image_turn_worker_final_release_hands_off_once_in_order_on_ring");
      io->stop();
      suite.expect(canceled, "image_turn_cancels_queued_requests_on_shutdown");
      io.reset();
      second.reset();
      ring.drainStoppedIO();
    }
  }

  // A second mutation cannot capture a stale whole-record snapshot while the
  // first write is outstanding. Once the first durable receipt publishes its
  // candidate, its callback may synchronously submit the dependent mutation.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    ProdigyPersistentLocalBrainState cache = {};
    cache.uuid = 0x7101;
    cache.ownerClusterUUID = 0x7102;
    bool firstCallback = false;
    bool nestedAdmitted = false;
    bool nestedCallback = false;
    bool rejectedCallback = false;
    bool secondSawFirstReceipt = false;
    suite.expect(io != nullptr, "async_persistence_starts_local_mutation_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.durable = true;
      });
      const bool firstAdmitted = writer.submitLocalBrainMutation(
          cache,
          [](ProdigyPersistentLocalBrainState& candidate, String&) {
            candidate.ownerClusterUUID = 0x7103;
            return true;
          },
          [&](auto&& result) {
            firstCallback = result.durable && cache.ownerClusterUUID == 0x7103;
            nestedAdmitted = writer.submitLocalBrainMutation(
                cache,
                [&](ProdigyPersistentLocalBrainState& candidate, String&) {
                  secondSawFirstReceipt = candidate.ownerClusterUUID == 0x7103;
                  candidate.transportTLS.generation = 17;
                  return true;
                },
                [&](auto&& nestedResult) {
                  nestedCallback = nestedResult.durable && cache.ownerClusterUUID == 0x7103 &&
                      cache.transportTLS.generation == 17;
                  Ring::exit = true;
                });
            if (!nestedAdmitted) Ring::exit = true;
          });
      const ProdigyArtifactIO::Admission concurrentAdmission =
          writer.submitLocalBrainMutationWithAdmission(
          cache,
          [](ProdigyPersistentLocalBrainState& candidate, String&) {
            candidate.ownerClusterUUID = 0x7104;
            return true;
          },
          [&](auto&&) { rejectedCallback = true; });
      const bool concurrentRejected = concurrentAdmission != ProdigyArtifactIO::Admission::admitted;
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && firstAdmitted && concurrentRejected &&
                       concurrentAdmission == ProdigyArtifactIO::Admission::jobCapacity && !rejectedCallback &&
                       firstCallback && nestedAdmitted && nestedCallback && secondSawFirstReceipt &&
                       cache.ownerClusterUUID == 0x7103 && cache.transportTLS.generation == 17 &&
                       writer.drainForExec(),
                   "async_persistence_local_mutation_rejects_concurrent_then_publishes_before_nested_retry");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // A failed commit never replaces the caller's durable cache, and its
  // callback clears the mutation guard even though the writer's ordinary
  // failure latch rejects later admission without invoking that callback.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    ProdigyPersistentLocalBrainState cache = {};
    cache.uuid = 0x7201;
    cache.ownerClusterUUID = 0x7202;
    bool failedCallback = false;
    bool rejectedAfterFailureCallback = false;
    suite.expect(io != nullptr, "async_persistence_starts_local_mutation_failure_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.failure.assign("injected local mutation failure"_ctv);
      });
      const bool admitted = writer.submitLocalBrainMutation(
          cache,
          [](ProdigyPersistentLocalBrainState& candidate, String&) {
            candidate.ownerClusterUUID = 0x7203;
            return true;
          },
          [&](auto&& result) {
            failedCallback = !result.durable && cache.ownerClusterUUID == 0x7202;
            Ring::exit = true;
          });
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      const bool rejectedAfterFailure = !writer.submitLocalBrainMutation(
          cache,
          [](ProdigyPersistentLocalBrainState& candidate, String&) {
            candidate.ownerClusterUUID = 0x7204;
            return true;
          },
          [&](auto&&) { rejectedAfterFailureCallback = true; });
      suite.expect(!ring.timedOut && admitted && failedCallback && rejectedAfterFailure &&
                       !rejectedAfterFailureCallback && cache.ownerClusterUUID == 0x7202 && writer.drainForExec(),
                   "async_persistence_local_mutation_failed_write_preserves_cache_and_never_callbacks_rejection");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // `drainForExec` must continue to report the active mutation as pending.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    ProdigyPersistentLocalBrainState cache = {};
    cache.uuid = 0x7301;
    bool callback = false;
    suite.expect(io != nullptr, "async_persistence_starts_local_mutation_drain_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.durable = true;
      });
      const bool admitted = writer.submitLocalBrainMutation(
          cache,
          [](ProdigyPersistentLocalBrainState& candidate, String&) {
            candidate.ownerClusterUUID = 0x7302;
            return true;
          },
          [&](auto&& result) {
            callback = result.durable;
            Ring::exit = true;
          });
      const bool drainWhilePending = writer.drainForExec();
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && admitted && !drainWhilePending && callback && writer.drainForExec(),
                   "async_persistence_local_mutation_drain_observes_in_flight_request");
      io->stop();
      ring.drainStoppedIO();
    }
  }
}

// Keep a single private store across successive writer and Ring lifetimes.
// The normal FIFO fixture injects a commit. Here every receipt goes through
// the real worker and the next owner reads the last acknowledged boot state.
static bool testSerialBootReopen()
{
  using Writer = ProdigyPersistentStateWriter;
  constexpr uint64_t depth = Writer::maximumPendingRequests;
  constexpr uint64_t batches = 64, rounds = 16;
  if (std::getenv("PRODIGY_STATE_DB") || std::getenv("PRODIGY_STATE_SECRETS_DB")) return false;
  ScopedPersistentRoot root;
  if (root.path.empty()) return false;
  const auto owner = std::this_thread::get_id();
  auto record = [](uint64_t tag) {
    ProdigyPersistentBootState state = {};
    state.bootstrapConfig.controlSocketPath.assign(("record-" + std::to_string(tag)).c_str());
    return state;
  };
  uint64_t receipts = 0;
  for (uint64_t round = 0; round <= rounds; ++round)
  {
    ProdigyPersistentStateStore store(root.path);
    ProdigyPersistentBootState loaded = {};
    if (round && (!store.loadBootState(loaded) || !(loaded == record(receipts)))) return false;
    if (round == rounds) break;
    PersistenceRing ring;
    auto io = ProdigyArtifactIO::startOwned();
    if (!io) return false;
    Writer writer(store, *io);
    bool valid = true;
    ring.armDeadline(30'000);
    for (uint64_t batch = 0; batch < batches && valid; ++batch)
    {
      const uint64_t first = receipts + 1;
      for (uint64_t i = 0; i < depth; ++i)
      {
        auto state = record(first + i);
        const auto bytes = Writer::retainedBytesFor(state);
        const bool admitted = bytes && writer.submitBootState(std::move(state), bytes,
            [&, first, batch, i](auto&& result) {
              ++receipts;
              valid &= result.durable && result.bootStateDurable && result.failure.empty() &&
                       receipts == first + i && result.sequence == batch * depth + i + 1 &&
                       owner == std::this_thread::get_id() && writer.hasPending() &&
                       io->admissionState(0).retainedJobs == depth - i;
              if (i + 1 == depth) Ring::exit = true;
            });
        if (!admitted) { valid = false; break; }
      }
      if (!valid) break;
      Ring::exit = false;
      Ring::start();
      const auto empty = io->admissionState(0);
      valid &= !ring.timedOut && !writer.hasPending() && !empty.retainedJobs && !empty.retainedBytes &&
               receipts == first + depth - 1 && store.loadBootState(loaded) && loaded == record(receipts);
    }
    const bool drained = writer.drainForExec();
    io->stop();
    ring.drainStoppedIO();
    if (!valid || !drained) return false;
  }
  std::printf("serial receipts=%llu batches=%llu reopens=%llu\n", static_cast<unsigned long long>(receipts),
              static_cast<unsigned long long>(rounds * batches), static_cast<unsigned long long>(rounds));
  return receipts == rounds * batches * depth;
}

int main()
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"serial-boot-reopen"}) == false) return 2;
  TestSuite suite;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "serial-boot-reopen") == 0)
  {
    suite.expect(testSerialBootReopen(), "async_persistence_serial_boot_reopen");
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  testPersistentWriterOwnsVersionedAuthorityState(suite);
  testPersistentWriterRetainsOwnedStorage(suite);
  testLocalBrainMutationWriter(suite);
  runUpdateBundleWriterMeasurement(suite, std::getenv("PRODIGY_TEST_RUNTIME_BUNDLE"));
  runUpdateBundleBackpressureMeasurement(suite, std::getenv("PRODIGY_TEST_PERSISTENCE_BACKPRESSURE_BUNDLE"));

  // The actual TidesDB owner remains private to the state store.  This proves
  // the default commit crosses ArtifactIO and only reports durable completion
  // after both snapshot and boot records can be reopened.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID = 0xA51CULL;
    bool complete = false;
    bool drainedInsideCompletion = true;
    bool releasedBudgetInsideCompletion = true;
    ProdigyPersistentStateWriter::Result result = {};
    suite.expect(io != nullptr && root.path.size() > 0, "async_persistence_starts_real_tidesdb_owner");
    if (io && root.path.size() > 0)
    {
      ProdigyPersistentStateWriter writer(store, *io);
      // The Ring detaches both indexes. Preparation must still find every
      // committed pair on the worker and return usable indexes to the Ring.
      auto& authority = snapshot.masterAuthority;
      authority.runtimeState.generation = 11;
      authority.runtimeState.hasCompletedInitialMasterElection = true;
      snapshot.topology.version = 1;
      auto& voter = snapshot.topology.machines.emplace_back();
      voter.isBrain = true;
      voter.uuid = 1;
      for (const char *name : {"Resolver", "Catalog", "Archive", "Indexer", "Metrics", "Gateway"})
      {
        const uint16_t id = authority.nextReservableApplicationID++;
        authority.reservedApplicationIDsByName.emplace(String(name), id);
        authority.reservedApplicationNamesByID.emplace(id, String(name));
      }
      auto& marker = snapshot.authorityEnrollment;
      ProdigyApplicationIDFrontier saved, proposal;
      ProdigyAuthorityEnrollment prepared;
      suite.expect(prodigyStartAuthorityEnrollment(marker, authority, snapshot.topology,
                       snapshot.brainConfig.clusterUUID, voter.uuid, 5000, true) &&
                       store.saveBrainSnapshot(snapshot) && prodigyCaptureApplicationIDFrontier(authority, saved) &&
                       prodigyAdvanceAuthorityEnrollment(snapshot.topology, marker, saved, {}, prepared, proposal),
                   "async_persistence_collects_enrollment_before_worker_handoff");
      marker = prepared;
      authority.runtimeState.generation = prepared.generation;
      auto matches = [&](const ProdigyPersistentBrainSnapshot& candidate) {
        ProdigyApplicationIDFrontier actual;
        return prepared.phase == ProdigyAuthorityEnrollment::Phase::prepared &&
               candidate.authorityEnrollment == prepared && candidate.masterAuthority.runtimeState.generation == prepared.generation &&
               prodigyCaptureApplicationIDFrontier(candidate.masterAuthority, actual) &&
               actual.cursor == saved.cursor && actual.entries == saved.entries;
      };
      suite.expect(writer.submitSnapshotReturningRecords(std::move(snapshot), bootState("async-writer"),
                   snapshotRequestBytes, [&](auto&& completed, auto&& written, auto&&) {
                     suite.expect(matches(written), "async_persistence_returns_enrollment_indexes_to_ring");
                     result = std::move(completed);
                     releasedBudgetInsideCompletion = writer.submitBootState(
                         bootState("reentrant-budget"), ProdigyPersistentStateWriter::maximumRetainedBytes,
                         [](auto&&) {});
                     drainedInsideCompletion = writer.drainForExec();
                     complete = true;
                     Ring::exit = true;
                   }),
                   "async_persistence_admits_real_snapshot");
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      if (complete) store.close();
      ProdigyPersistentBrainSnapshot loadedSnapshot = {};
      ProdigyPersistentBootState loadedBoot = {};
      String failure = {};
      suite.expect(!ring.timedOut && complete && result.durable && result.snapshotDurable && result.bootStateDurable &&
                       store.loadBrainSnapshot(loadedSnapshot, &failure) && store.loadBootState(loadedBoot, &failure) &&
                       matches(loadedSnapshot) && loadedSnapshot.brainConfig.clusterUUID == 0xA51CULL &&
                       loadedBoot.bootstrapSshUser.equals("async-writer"_ctv),
                   "async_persistence_completion_follows_durable_tidesdb_readback");
      suite.expect(!drainedInsideCompletion && writer.drainForExec(),
                   "async_persistence_writer_drains_only_after_completion_returns");
      suite.expect(!releasedBudgetInsideCompletion,
                   "async_persistence_callback_retains_active_payload_budget_until_return");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // A deliberately blocked commit must leave the Ring free to run thirty timer
  // turns, and completion may not leak before the worker is released.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    std::atomic<bool> entered = false;
    std::atomic<bool> release = false;
    bool completed = false;
    bool completedBeforeRelease = false;
    uint32_t ticksWhileBlocked = 0;
    suite.expect(io != nullptr, "async_persistence_starts_blocked_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [&](auto&, auto& request) {
        entered = true;
        while (!release) std::this_thread::yield();
        request.result.snapshotDurable = true;
        request.result.bootStateDurable = true;
        request.result.durable = true;
      });
      suite.expect(writer.submitSnapshot({}, bootState("blocked"), snapshotRequestBytes, [&](auto&& result) {
                     completedBeforeRelease = !release;
                     completed = result.durable;
                     Ring::exit = true;
                   }),
                   "async_persistence_admits_blocked_commit");
      suite.expect(writer.drainForExec() == false,
                   "async_persistence_exec_drain_refuses_while_worker_commit_is_pending");
      ring.tickAction = [&] {
        if (entered && !release) ++ticksWhileBlocked;
        if (ticksWhileBlocked >= 30) release = true;
        if (!Ring::exit) ring.armTick(2);
      };
      ring.armTick(2);
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && ticksWhileBlocked >= 30 && !completedBeforeRelease && completed,
                   "async_persistence_blocked_save_keeps_ring_timers_progressing_before_completion");
      release = true;
      if (!completed)
      {
        ring.timedOut = false;
        Ring::exit = false;
        ring.armDeadline(asyncPersistenceHangGuardMs);
        Ring::start();
      }
      suite.expect(writer.drainForExec(), "async_persistence_drain_waits_until_blocked_commit_completes");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // One active ArtifactIO job plus seven FIFO reservations is the persistence
  // backpressure contract.  All completion callbacks remain Ring ordered.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    std::vector<uint64_t> completions = {};
    suite.expect(io != nullptr, "async_persistence_starts_fifo_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.bootStateDurable = true;
        request.result.durable = true;
      });
      bool admitted = true;
      for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs; ++index)
      {
        admitted = admitted && writer.submitBootState(bootState("fifo"), ProdigyArtifactIO::maximumBytes / ProdigyArtifactIO::maximumJobs, [&](auto&& result) {
          completions.push_back(result.sequence);
          if (completions.size() == ProdigyArtifactIO::maximumJobs) Ring::exit = true;
        });
      }
      suite.expect(admitted && writer.hasPending() &&
                       writer.submitBootState(bootState("overflow"), ProdigyArtifactIO::maximumBytes / ProdigyArtifactIO::maximumJobs, [](auto&&) {}) == false,
                   "async_persistence_fifo_reserves_bounded_queue_and_rejects_backpressure");
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      bool ordered = completions.size() == ProdigyArtifactIO::maximumJobs;
      for (uint64_t index = 0; ordered && index < completions.size(); ++index) ordered = completions[index] == index + 1;
      suite.expect(!ring.timedOut && ordered && !writer.hasPending(), "async_persistence_fifo_completes_in_sequence_order");
      suite.expect(writer.drainForExec(), "async_persistence_fifo_drains_after_queue_completion");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // Snapshot failure, failed boot follow-up, and a throwing follow-up all
  // fence later writes. A snapshot already committed remains durable.
  for (unsigned failureMode = 0; failureMode != 3; ++failureMode)
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    std::vector<ProdigyPersistentStateWriter::Result> results = {};
    std::atomic<uint32_t> commits = 0;
    std::atomic<bool> workerPassedDependent = false;
    suite.expect(io != nullptr, "async_persistence_starts_failure_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [failureMode, &commits](auto&, auto& request) {
        ++commits;
        request.result.snapshotDurable = failureMode != 0;
        request.result.durable = failureMode != 0;
        if (failureMode == 2) throw std::runtime_error("injected boot follow-up exception");
        request.result.failure.assign("injected persistent snapshot failure"_ctv);
      });
      suite.expect(writer.submitSnapshot({}, bootState("failed"), snapshotRequestBytes, [&](auto&& result) {
                     results.push_back(std::move(result));
                     if (results.size() == 2) Ring::exit = true;
                   }) &&
                       writer.submitBootState(bootState("dependent"), bootRequestBytes, [&](auto&& result) {
                         results.push_back(std::move(result));
                         if (results.size() == 2) Ring::exit = true;
                       }),
                   "async_persistence_admits_dependent_before_snapshot_failure_is_known");
      suite.expect(io->submit(1, [&] { workerPassedDependent = true; }, [] {}, [](std::exception_ptr) {}),
                   "async_persistence_queues_post_dependent_worker_marker");
      const auto workerDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
      while (!workerPassedDependent && std::chrono::steady_clock::now() < workerDeadline) std::this_thread::yield();
      suite.expect(workerPassedDependent && commits == 1,
                   "async_persistence_worker_fences_dependent_before_any_ring_receipt");
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      const bool fenced = results.size() == 2 && results[0].durable == (failureMode != 0) &&
                          results[0].snapshotDurable == (failureMode != 0) && !results[0].bootStateDurable &&
                          !results[1].durable && results[0].failure.size() > 0 && results[1].failure.size() > 0;
      suite.expect(!ring.timedOut && fenced && writer.submitBootState(bootState("after-failure"), bootRequestBytes, [](auto&&) {}) == false,
                   "async_persistence_snapshot_failure_fences_dependents_and_latches_admission");
      suite.expect(writer.drainForExec(), "async_persistence_failure_queue_drains_before_exec");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // A continuation chained by one persistence receipt must not consume an
  // independently submitted writer job that was already accepted by
  // ArtifactIO.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    uint32_t firstCallbacks = 0;
    uint32_t secondCallbacks = 0;
    bool continuationConsumed = false;
    uint32_t continuations = 0;
    bool secondDurable = false;
    suite.expect(io != nullptr, "async_persistence_starts_independent_continuation_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.bootStateDurable = true;
        request.result.durable = true;
      });
      suite.expect(writer.submitBootState(bootState("first"), bootRequestBytes, [&](auto&&) {
                     ++firstCallbacks;
                     continuationConsumed = io->continueWith([] {}, [&] {
                       ++continuations;
                       if (secondCallbacks == 1) Ring::exit = true;
                     }, [](std::exception_ptr) { Ring::exit = true; });
                   }) &&
                       writer.submitBootState(bootState("second"), bootRequestBytes, [&](auto&& result) {
                         ++secondCallbacks;
                         secondDurable = result.durable;
                         if (continuations == 1) Ring::exit = true;
                       }),
                   "async_persistence_admits_independent_continuation_fixture");
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && continuationConsumed && continuations == 1 && firstCallbacks == 1 && secondCallbacks == 1 && secondDurable &&
                       !writer.hasPending() && writer.drainForExec(),
                   "async_persistence_continuation_preserves_independent_writer_receipt");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // A failed boot/local-state commit is the same durable fence as a failed
  // snapshot. These paths normally report only through their caller's bool,
  // so prove the writer rejects every later request after either receipt.
  for (bool localState : {false, true})
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    bool completed = false;
    bool durable = true;
    suite.expect(io != nullptr, "async_persistence_starts_boot_local_failure_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io, [](auto&, auto& request) {
        request.result.failure.assign("injected boot-or-local persistence failure"_ctv);
      });
      const bool admitted = localState
          ? writer.submitLocalBrainState({}, bootRequestBytes, [&](auto&& result) {
              completed = true; durable = result.durable; Ring::exit = true;
            })
          : writer.submitBootState(bootState("failed-boot"), bootRequestBytes, [&](auto&& result) {
              completed = true; durable = result.durable; Ring::exit = true;
            });
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      const bool laterRejected = localState
          ? writer.submitBootState(bootState("after-local-failure"), bootRequestBytes, [](auto&&) {}) == false
          : writer.submitLocalBrainState({}, bootRequestBytes, [](auto&&) {}) == false;
      suite.expect(!ring.timedOut && admitted && completed && !durable &&
                       writer.admission(bootRequestBytes) == ProdigyArtifactIO::Admission::submissionRejected &&
                       laterRejected && writer.drainForExec(),
                   localState ? "async_persistence_local_failure_latches_all_future_admission" :
                                "async_persistence_boot_failure_latches_all_future_admission");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // Existing ArtifactIO pressure is a clean admission failure: it must not
  // run the request, invoke its completion, or poison later writer admission.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    std::atomic<bool> release = false;
    std::atomic<uint32_t> completedWorkers = 0;
    bool writerCallback = false;
    suite.expect(io != nullptr, "async_persistence_starts_capacity_rejection_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io);
      bool saturated = true;
      for (uint32_t index = 0; index < ProdigyArtifactIO::maximumJobs; ++index)
      {
        saturated = saturated && io->submit(1, [&] {
          while (!release) std::this_thread::yield();
        }, [&] {
          ++completedWorkers;
          if (completedWorkers == ProdigyArtifactIO::maximumJobs) Ring::exit = true;
        }, [](std::exception_ptr) {});
      }
      suite.expect(saturated && writer.submitBootState(bootState("contended"), bootRequestBytes, [&](auto&&) { writerCallback = true; }) == false &&
                       !writer.hasPending() && writer.drainForExec(),
                   "async_persistence_artifact_capacity_rejection_is_clean_writer_backpressure");
      release = true;
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && completedWorkers == ProdigyArtifactIO::maximumJobs && !writerCallback,
                   "async_persistence_capacity_rejection_never_runs_or_callbacks_writer_request");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  // Publishing a received artifact retains its ArtifactIO lease through this
  // Ring completion.  Its durable snapshot must still be admitted and only
  // then permit the peer ACK; treating the active artifact lease as global
  // writer backpressure silently leaves the deployment unacknowledged.
  {
    PersistenceRing ring;
    ScopedPersistentRoot root;
    ProdigyPersistentStateStore store(root.path);
    auto io = ProdigyArtifactIO::startOwned();
    bool artifactPublished = false;
    bool snapshotAdmitted = false;
    bool snapshotDurable = false;
    suite.expect(io != nullptr, "async_persistence_starts_artifact_publish_receipt_writer");
    if (io)
    {
      ProdigyPersistentStateWriter writer(store, *io);
      suite.expect(io->submit(1, [] {}, [&] {
                     artifactPublished = true;
                     ProdigyPersistentBrainSnapshot snapshot = {};
                     snapshot.brainConfig.clusterUUID = 0xA51DULL;
                     snapshotAdmitted = writer.submitSnapshot(std::move(snapshot), bootState("artifact-publish"), snapshotRequestBytes,
                         [&](auto&& result) {
                           snapshotDurable = result.durable && result.snapshotDurable && result.bootStateDurable;
                           Ring::exit = true;
                         });
                     if (!snapshotAdmitted) Ring::exit = true;
                   }, [](std::exception_ptr) { Ring::exit = true; }),
                   "async_persistence_queues_artifact_publish_receipt_fixture");
      ring.armDeadline(asyncPersistenceHangGuardMs);
      Ring::start();
      suite.expect(!ring.timedOut && artifactPublished && snapshotAdmitted && snapshotDurable && writer.drainForExec(),
                   "async_persistence_artifact_publish_completion_admits_durable_snapshot_receipt");
      io->stop();
      ring.drainStoppedIO();
    }
  }

  return suite.failed == 0 ? 0 : 1;
}
