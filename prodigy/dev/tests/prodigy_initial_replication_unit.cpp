#include <prodigy/prodigy.h>
#include <prodigy/brain/brain.h>

#include <cstdio>

class ScopedRing final {
public:
  ScopedRing() { Ring::createRing(8, 8, 64, 32, -1, -1, 0); }
  ~ScopedRing() { Ring::shutdownForExec(); }
};

class LocalNeuron final : public NeuronBase {
public:
  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String *) override { return false; }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
};

class RecoveryBrain final : public Brain {
public:
  uint32_t failures = 0;
  ~RecoveryBrain() { delete mesh; }
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override { ++failures; }
  bool persistLocalRuntimeState() override { return true; }
  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    topology = {};
    for (uint128_t uuid : {1, 2, 3})
    {
      ClusterMachine member = {};
      member.uuid = uuid;
      member.isBrain = true;
      topology.machines.push_back(std::move(member));
    }
    return true;
  }
};

int main()
{
  ScopedRing ring;
  LocalNeuron self = {};
  self.uuid = 1;
  thisNeuron = &self;
  RecoveryBrain brain;
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.ignited = true;
  brain.nBrains = 3;

  int failed = 0;
  auto expect = [&](bool ok, const char *name) {
    std::fprintf(ok ? stdout : stderr, "%s: %s\n", ok ? "PASS" : "FAIL", name);
    failed += !ok;
  };

  // No machines: rebuilding the target is the recovery step immediately
  // before placement would need a healthy host.
  enum class Case { finalReceipt, lateInventory, staleSuspension, queuedPredecessor,
                    exhausted, served, unknownHistory };
  auto recover = [&](uint16_t app, Case scenario) {
    ApplicationDeployment head;
    ApplicationDeployment successor;
    head.plan.config.applicationID = app;
    head.plan.config.versionID = 1;
    head.plan.config.type = ApplicationType::stateless;
    head.plan.stateless.nBase = 1;
    const uint64_t id = head.plan.config.deploymentID();
    brain.deployments.insert_or_assign(id, &head);
    if (scenario == Case::queuedPredecessor)
    {
      successor.plan = head.plan;
      successor.plan.config.versionID = 2;
      successor.previous = &head;
      head.next = &successor;
      brain.deployments.insert_or_assign(successor.plan.config.deploymentID(), &successor);
      brain.deploymentsByApp.insert_or_assign(app, &successor);
    }
    else brain.deploymentsByApp.insert_or_assign(app, &head);
    brain.servedDeploymentHistoryKnown = scenario != Case::unknownHistory;
    if (scenario == Case::served) brain.servedDeploymentIDs.insert(id);
    if (scenario == Case::staleSuspension) head.nSuspended = 1;
    head.brainBlobEchoPeerKeys.insert(2);
    head.recoverAfterReboot();
    const auto start = head.brainReplicationWaitStartedMs;
    if (scenario == Case::served || scenario == Case::unknownHistory)
    {
      expect(!start && head.nTargetBase == 1, scenario == Case::served ? "served_head_recovers" : "unknown_history_recovers");
    }
    else
    {
      expect(start > 0 && !head.recoveredCountersRebuilt && !head.nTargetBase,
             "first_head_waits_before_placement");
      const auto attempt = brain.deploymentReplicationAttemptTimeoutMs(&head);
      brain.driveDeploymentReplicationDeadlines(start + attempt);
      expect(head.brainReplicationAttempts.size() == 1 && head.brainReplicationAttempts.contains(3),
             "only_missing_peer_retried");
      if (scenario == Case::lateInventory)
      {
        ContainerView member = {};
        head.containers.insert(&member);
        brain.driveDeploymentReplicationDeadlines(start + 2 * attempt);
        expect(!head.brainReplicationWaitStartedMs && head.brainReplicationAttempts.empty() &&
                   head.state == DeploymentState::none, "late_inventory_ends_wait");
        head.containers.erase(&member);
      }
      else if (scenario == Case::exhausted)
      {
        const uint32_t failures = brain.failures;
        for (uint32_t n = 2; n <= brain.deploymentReplicationMaxAttempts; ++n)
          brain.driveDeploymentReplicationDeadlines(start + int64_t(n) * attempt);
        expect(head.state == DeploymentState::failed && brain.failedDeployments.contains(id) &&
                   brain.failures == failures + 1 && !head.nTargetBase && !head.brainReplicationWaitStartedMs,
               "missing_receipt_exhausts_to_terminal_failure");
        head.brainBlobEchoPeerKeys.insert(3);
        head.recoverAfterReboot();
        expect(head.state == DeploymentState::failed && !head.nTargetBase && brain.failures == failures + 1,
               "late_receipt_does_not_revive_failed_head");
      }
      else
      {
        head.brainBlobEchoPeerKeys.insert(3);
        head.recoverAfterReboot();
        expect(!head.brainReplicationWaitStartedMs && head.brainReplicationAttempts.empty() &&
                   head.nTargetBase == 1 && head.recoveredCountersRebuilt, "last_receipt_releases_first_head");
        head.recoverAfterReboot();
        expect(head.nTargetBase == 1 && head.state == DeploymentState::none,
               "repeated_recovery_keeps_one_target");
        if (scenario == Case::staleSuspension)
          expect(head.nSuspended == 0, "stale_suspension_cleared_after_receipt");
        if (scenario == Case::queuedPredecessor)
          expect(brain.deploymentsByApp[app] == &successor && successor.previous == &head,
                 "queued_successor_keeps_first_plan_indexed");
      }
    }
    brain.failedDeployments.erase(id);
    brain.servedDeploymentIDs.erase(id);
    brain.deploymentsByApp.erase(app);
    brain.deployments.erase(id);
    if (scenario == Case::queuedPredecessor)
      brain.deployments.erase(successor.plan.config.deploymentID());
  };
  recover(101, Case::finalReceipt);
  recover(102, Case::lateInventory);
  recover(103, Case::staleSuspension);
  recover(104, Case::queuedPredecessor);
  recover(105, Case::exhausted);
  recover(106, Case::served);
  recover(107, Case::unknownHistory);
  thisBrain = nullptr;
  thisNeuron = nullptr;
  return failed ? 1 : 0;
}
