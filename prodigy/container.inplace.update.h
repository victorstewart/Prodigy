#pragma once

// Same-container binary update for stateful.allowUpdateInPlace.
//
// The member keeps its container: UUID, fragment and container-network
// address, cgroup, storage volume and data.  Only the app process and its
// Discombobulator-built artifact change:
//
//   1. Neuron verifies and materializes the new artifact beside the live one
//      while the old binary still serves.
//   2. Neuron stops the app gracefully; it persists its state on its normal
//      shutdown path.
//   3. Neuron atomically exchanges the artifact subvolume and adopts the new
//      plan for the same container.
//   4. Neuron starts the new binary in the same container.  It picks up the
//      persisted state from the unchanged storage volume and catches up with
//      its siblings before reporting runtime readiness.
//
// A failure before step 2 leaves the old binary serving (refused).  A failure
// after it restores the previous artifact and plan and restarts the old binary
// in the same container (rolledBack).  Only when that also fails does the
// container stop with its storage retained (failed).  No outcome recreates the
// container.
//
// Wire: Brain -> Neuron NeuronTopic::updateContainerInPlace
//         containerUUID(16) bootstrap{4} (NeuronContainerBootstrap, same uuid)
//       Neuron -> Brain NeuronTopic::updateContainerInPlace
//         containerUUID(16) deploymentID(8) result(1) report{4}
// `stopping` is a notice, not an outcome: the old process is about to stop,
// so its services leave the mesh now and not earlier.  Every other result is
// the update's single outcome.  The receipt for the new process precedes any
// health or readiness report from it on the same control stream.
//
// The command is idempotent per (container, requested deployment).  A Brain
// that lost the outcome (failover, reconnect) sends it again and the Neuron
// answers from its own record: an update still running reports when it ends,
// a finished one repeats its outcome, and a container that already runs the
// requested deployment reports `applied`.  While an update runs the Neuron's
// inventory keeps reporting the previous plan, so an inventory naming the
// requested deployment always means the update was applied.

#include <charconv>
#include <string_view>
#include <cstdint>
#include <cstdio>
#include <prodigy/types.h>
#include <prodigy/host.async.task.h>

enum class ContainerInPlaceUpdateResult : uint8_t {
  applied = 0,
  refused = 1,
  rolledBack = 2,
  failed = 3,
  stopping = 4
};

constexpr inline uint32_t prodigyContainerInPlaceUpdateReportMaximumBytes = 4096;

static inline bool prodigyContainerInPlaceUpdateResultValid(uint8_t result)
{
  return result <= uint8_t(ContainerInPlaceUpdateResult::stopping);
}

static inline bool prodigyContainerInPlaceUpdateResultIsOutcome(ContainerInPlaceUpdateResult result)
{
  return result != ContainerInPlaceUpdateResult::stopping;
}

static inline const char *prodigyContainerInPlaceUpdateResultName(ContainerInPlaceUpdateResult result)
{
  switch (result)
  {
    case ContainerInPlaceUpdateResult::applied: return "applied";
    case ContainerInPlaceUpdateResult::refused: return "refused";
    case ContainerInPlaceUpdateResult::rolledBack: return "rolledBack";
    case ContainerInPlaceUpdateResult::failed: return "failed";
    case ContainerInPlaceUpdateResult::stopping: return "stopping";
  }
  return "unknown";
}

// The Neuron's answer to an update command for (container, requested
// deployment), from its own record of that container.
enum class ContainerInPlaceUpdateCommandDisposition : uint8_t {
  start,            // never attempted: begin the update
  awaitRunning,     // the same update is running: its outcome follows
  repeatOutcome,    // already finished: repeat the recorded outcome
  alreadyApplied,   // the container runs the requested deployment
  refuseBusy        // a different update is running
};

static inline ContainerInPlaceUpdateCommandDisposition prodigyContainerInPlaceUpdateCommandDisposition(
    uint64_t runningDeploymentID, bool updateInProgress, uint64_t recordedTargetDeploymentID, bool outcomeRecorded,
    uint64_t requestedDeploymentID)
{
  if (updateInProgress)
  {
    return recordedTargetDeploymentID == requestedDeploymentID ? ContainerInPlaceUpdateCommandDisposition::awaitRunning
                                                               : ContainerInPlaceUpdateCommandDisposition::refuseBusy;
  }
  if (outcomeRecorded && recordedTargetDeploymentID == requestedDeploymentID)
    return ContainerInPlaceUpdateCommandDisposition::repeatOutcome;
  if (runningDeploymentID == requestedDeploymentID) return ContainerInPlaceUpdateCommandDisposition::alreadyApplied;
  return ContainerInPlaceUpdateCommandDisposition::start;
}

// What names one artifact root across a rename, from its root inode and the
// Btrfs subvolume ID it reports (0 when it is not on Btrfs).  A received
// container root is a Btrfs subvolume, and every subvolume's root inode is
// 256, so a subvolume root is named by its subvolume ID, which it keeps across
// rename and reboot; any other directory by its inode.
static constexpr uint64_t prodigyBtrfsSubvolumeRootInode = 256; // BTRFS_FIRST_FREE_OBJECTID

static inline uint64_t prodigyContainerArtifactRootIdentity(uint64_t inode, uint64_t subvolumeID)
{
  if (inode == prodigyBtrfsSubvolumeRootInode && subvolumeID != 0) return subvolumeID;
  return inode;
}

// Crash-safe record of the two artifact roots of one update, written beside
// them (`/containers/{uuid}.inplace.journal`) once the staged artifact exists
// and before anything is exchanged.  Each root is named by an identity it
// keeps across rename (prodigyContainerArtifactRootIdentity), so after a
// crash the live root's identity says which artifact it holds whether or not
// the exchange happened.
class ContainerInPlaceArtifactJournal {
public:
  uint64_t liveDeploymentID = 0;   // the artifact at /containers/{uuid} when staged
  uint64_t stagedDeploymentID = 0; // the artifact at /containers/{uuid}.inplace when staged
  uint64_t liveRoot = 0;   // identity of the root at /containers/{uuid} when staged
  uint64_t stagedRoot = 0; // identity of the root at /containers/{uuid}.inplace when staged

  bool valid(void) const
  {
    return liveDeploymentID != 0 && stagedDeploymentID != 0 && liveDeploymentID != stagedDeploymentID &&
        liveRoot != 0 && stagedRoot != 0 && liveRoot != stagedRoot;
  }

  // The Neuron refuses an update whose journal cannot tell its roots apart.
  bool complete(String& failure) const
  {
    if (valid()) return true;
    failure.assign("in-place artifact journal is incomplete"_ctv);
    return false;
  }

  void encode(String& out) const
  {
    out.snprintf<"inplace-journal-v1 {itoa} {itoa} {itoa} {itoa}\n"_ctv>(
        liveDeploymentID, stagedDeploymentID, liveRoot, stagedRoot);
  }

  bool operator==(const ContainerInPlaceArtifactJournal&) const = default;

  bool decode(const String& text)
  {
    if (!text.size()) return false;
    std::string_view record(reinterpret_cast<const char *>(text.data()), text.size());
    constexpr std::string_view prefix = "inplace-journal-v1 ";
    if (!record.starts_with(prefix)) return false;
    record.remove_prefix(prefix.size());
    ContainerInPlaceArtifactJournal parsed = {};
    for (auto *value : {&parsed.liveDeploymentID, &parsed.stagedDeploymentID, &parsed.liveRoot, &parsed.stagedRoot})
    {
      if (record.empty() || record.front() == '0') return false;
      const char *end = record.data() + record.size();
      auto field = std::from_chars(record.data(), end, *value);
      if (field.ec != std::errc{} || field.ptr == end ||
          *field.ptr != (value == &parsed.stagedRoot ? '\n' : ' ')) return false;
      record.remove_prefix(field.ptr + 1 - record.data());
    }
    if (!record.empty() || !parsed.valid()) return false;
    *this = parsed;
    return true;
  }
};

enum class ContainerInPlaceStagingResolution : uint8_t {
  retireStaging,
  exchangeThenRetireStaging,
  unresolved
};

// A zero staged ID is a verified absent name. Only the retirement worker
// can prove that its recorded subvolume has actually been released.
static inline ContainerInPlaceStagingResolution prodigyResolveContainerInPlaceStaging(
    const ContainerInPlaceArtifactJournal *journal, uint64_t liveRootNow, uint64_t stagedRootNow,
    uint64_t expectedDeploymentID, bool processRunning)
{
  using Resolution = ContainerInPlaceStagingResolution;
  if (!journal || !journal->valid()) return Resolution::unresolved;
  const bool exchanged = liveRootNow == journal->stagedRoot;
  if ((!exchanged && liveRootNow != journal->liveRoot) ||
      (stagedRootNow && stagedRootNow != (exchanged ? journal->liveRoot : journal->stagedRoot)))
    return Resolution::unresolved;
  if (expectedDeploymentID == (exchanged ? journal->stagedDeploymentID : journal->liveDeploymentID))
    return Resolution::retireStaging;
  if (!processRunning && stagedRootNow &&
      expectedDeploymentID == (exchanged ? journal->liveDeploymentID : journal->stagedDeploymentID))
    return Resolution::exchangeThenRetireStaging;
  return Resolution::unresolved;
}

static inline bool prodigyGPUAssignmentsEqual(const Vector<AssignedGPUDevice>& lhs, const Vector<AssignedGPUDevice>& rhs)
{
  if (lhs.size() != rhs.size()) return false;
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (!lhs[index].vendor.equals(rhs[index].vendor) || !lhs[index].model.equals(rhs[index].model) ||
        !lhs[index].busAddress.equals(rhs[index].busAddress) || lhs[index].memoryMB != rhs[index].memoryMB)
      return false;
  }
  return true;
}

// The requested plan may change the binary and the application's own
// configuration.  It may not change the container's identity, ownership,
// isolation mode or devices: those belong to the container that survives.
static inline bool prodigyContainerInPlaceUpdateAdmissible(const ContainerPlan& running, const ContainerPlan& requested,
                                                           String *failure = nullptr)
{
  auto refuse = [&](const char *reason) -> bool {
    if (failure) failure->assign(reason);
    return false;
  };
  if (requested.uuid == 0 || requested.uuid != running.uuid) return refuse("in-place update names a different container");
  if (requested.fragment == 0 || requested.fragment != running.fragment)
    return refuse("in-place update would change the container's network identity");
  if (requested.config.applicationID != running.config.applicationID)
    return refuse("in-place update names a different application");
  if (requested.config.deploymentID() == running.config.deploymentID())
    return refuse("in-place update names the running deployment");
  if (requested.config.type != ApplicationType::stateful || running.config.type != ApplicationType::stateful ||
      requested.isStateful == false || running.isStateful == false)
    return refuse("in-place update is only defined for stateful members");
  if (requested.shardGroup != running.shardGroup) return refuse("in-place update would move the member to another shard group");
  if (requested.config.runAsID != running.config.runAsID)
    return refuse("in-place update would change the execution identity that owns the member's storage");
  if (requested.useHostNetworkNamespace != running.useHostNetworkNamespace)
    return refuse("in-place update would change the container's network namespace");
  if (requested.usesIsolatedCPUs() != running.usesIsolatedCPUs())
    return refuse("in-place update would change the container's CPU isolation mode");
  if (requested.config.nLogicalCores != running.config.nLogicalCores ||
      applicationRequestedCPUMillis(requested.config) != applicationRequestedCPUMillis(running.config))
    return refuse("in-place update would change the container's CPU reservation");
  if (requested.config.isolatedChildMemoryMB != running.config.isolatedChildMemoryMB ||
      requested.config.isolatedChildCgroups != running.config.isolatedChildCgroups)
    return refuse("in-place update would change the container's isolated child cgroups");
  // The background child's share may change in place (its limit is rewritten
  // with the container's memory), but the cgroup itself exists from launch:
  // adding or removing it needs a fresh container.
  if ((requested.config.backgroundChildMemoryPercent == 0) != (running.config.backgroundChildMemoryPercent == 0))
    return refuse("in-place update would add or remove the container's background child cgroup");
  if ((requested.config.storageMB == 0) != (running.config.storageMB == 0) ||
      requested.config.storageMB < running.config.storageMB)
    return refuse("in-place update would remove or shrink the member's storage");
  if (requested.whiteholes.empty() == false || running.whiteholes.empty() == false)
    return refuse("in-place update does not transfer Whitehole bindings");
  bool sameGPUSlots = requested.assignedGPUMemoryMBs.size() == running.assignedGPUMemoryMBs.size();
  for (uint32_t index = 0; sameGPUSlots && index < requested.assignedGPUMemoryMBs.size(); ++index)
    sameGPUSlots = requested.assignedGPUMemoryMBs[index] == running.assignedGPUMemoryMBs[index];
  if (sameGPUSlots == false ||
      prodigyGPUAssignmentsEqual(requested.assignedGPUDevices, running.assignedGPUDevices) == false)
    return refuse("in-place update would change the container's GPU devices");
  if (requested.config.containerBlobSHA256.size() == 0 || requested.config.containerBlobBytes == 0)
    return refuse("in-place update has no verified artifact identity");
  return true;
}

// The ports a same-container update keeps: every service the predecessor
// advertised stays on its port, so its peers' pairings, policies and
// rollback all see one port across the update.  A port the successor
// declares explicitly for some other service goes to that service; the
// predecessor's service then draws a fresh port.
static inline bytell_hash_map<uint64_t, uint16_t> prodigyInPlaceInheritedAdvertisementPorts(
    const bytell_hash_map<uint64_t, Advertisement>& predecessor, const Vector<Advertisement>& declared)
{
  bytell_hash_map<uint64_t, uint16_t> inherited;
  for (const auto& [service, advertisement] : predecessor)
  {
    if (advertisement.port == 0) continue;
    bool claimedElsewhere = false;
    for (const Advertisement& successor : declared)
    {
      if (successor.port == advertisement.port && successor.service != service)
      {
        claimedElsewhere = true;
        break;
      }
    }
    if (claimedElsewhere == false) inherited.insert_or_assign(service, advertisement.port);
  }
  return inherited;
}

// The plan a process started by an in-place update (the new binary, or the
// old one restarted by a rollback) runs under.  It has signalled no runtime
// readiness, and the only pairings it may start with are the ones its Brain
// keyed when the old process stopped; the old process's pairings were
// revoked with it.  Without keyed pairings it starts with none and receives
// them once it is runtime-ready.
static inline void prodigyPrepareInPlaceStartPlan(ContainerPlan& plan, bool keyedPairingsReceived,
                                                  const bytell_hash_subvector<uint64_t, SubscriptionPairing>& subscriptions,
                                                  const bytell_hash_subvector<uint64_t, AdvertisementPairing>& advertisements)
{
  plan.runtimeReady = false;
  if (keyedPairingsReceived)
  {
    plan.subscriptionPairings = subscriptions;
    plan.advertisementPairings = advertisements;
  }
  else
  {
    plan.subscriptionPairings = {};
    plan.advertisementPairings = {};
  }
}

// The quiescent part of an in-place update, after the old process has exited.
// Steps must provide:
//   bool exchangeArtifact(String& report)   atomic exchange of the staged and live artifacts
//   bool adoptPlan(String& report)          adopt the requested plan and resource targets
//   ProdigyHostTask<bool> startProcess(String& report)
//                                           start the app in the same container
//   bool abandoned()                        true once the member was destroyed or retired
//                                           while a start was suspended
//   bool restorePlan(String& report)        restore the previous plan and resource targets
//   void retireArtifact()                   delete the artifact that is no longer live
//   void reportReceipt(ContainerInPlaceUpdateResult, const String&)
// A start suspends on the event loop (startup handshake, udev), but the
// container's control socket is read only once the start has succeeded, and
// the receipt follows without another suspension, so it still precedes every
// health report from the started process. An abandoned update stops with
// `stopping` and reports nothing: the member's own lifecycle owns the outcome.
template <typename Steps>
static ProdigyHostTask<ContainerInPlaceUpdateResult> prodigyRestartPreviousInPlace(Steps& steps, const String& report,
                                                                                   bool artifactExchanged, bool planAdopted)
{
  String rollbackReport = {};
  bool restored = true;
  if (planAdopted) restored = steps.restorePlan(rollbackReport);
  if (restored && artifactExchanged) restored = steps.exchangeArtifact(rollbackReport);
  bool started = false;
  if (restored)
  {
    started = co_await steps.startProcess(rollbackReport);
    if (steps.abandoned()) co_return ContainerInPlaceUpdateResult::stopping;
  }
  if (started)
  {
    // The staged (now non-live) artifact is the requested one.
    steps.retireArtifact();
    steps.reportReceipt(ContainerInPlaceUpdateResult::rolledBack, report);
    co_return ContainerInPlaceUpdateResult::rolledBack;
  }
  String combined = report;
  if (rollbackReport.size() > 0)
  {
    combined.append("; rollback: "_ctv);
    combined.append(rollbackReport);
  }
  steps.reportReceipt(ContainerInPlaceUpdateResult::failed, combined);
  co_return ContainerInPlaceUpdateResult::failed;
}

template <typename Steps>
static ProdigyHostTask<ContainerInPlaceUpdateResult> prodigyCompleteContainerInPlaceUpdate(Steps& steps)
{
  String report = {};
  if (steps.exchangeArtifact(report) == false) co_return co_await prodigyRestartPreviousInPlace(steps, report, false, false);
  if (steps.adoptPlan(report) == false) co_return co_await prodigyRestartPreviousInPlace(steps, report, true, false);
  const bool started = co_await steps.startProcess(report);
  if (steps.abandoned()) co_return ContainerInPlaceUpdateResult::stopping;
  if (started == false) co_return co_await prodigyRestartPreviousInPlace(steps, report, true, true);
  steps.retireArtifact();
  steps.reportReceipt(ContainerInPlaceUpdateResult::applied, report);
  co_return ContainerInPlaceUpdateResult::applied;
}
