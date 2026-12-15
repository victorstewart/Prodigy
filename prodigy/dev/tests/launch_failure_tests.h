// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// TestBrain, TestNeuron and TestSuite fixtures.
//
// A Neuron container launch that fails must reach Brain with a named reason,
// and Brain must never keep believing a container launches or runs when its
// Neuron never confirmed the start. Every fixture stays in private temporary
// directories: nothing here touches host /var/lib/prodigy or a real cgroup.
// The test Neuron does not own the machine root cgroup, so every spin below
// stops at that refusal before any system state is changed.

class ScopedTaskAttemptJournalRoot final {
public:

  std::string saved = {};
  bool hadSaved = false;

  explicit ScopedTaskAttemptJournalRoot(const std::string& root)
  {
    if (const char *value = ::getenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT"))
    {
      saved = value;
      hadSaved = true;
    }
    ::setenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT", root.c_str(), 1);
  }

  ~ScopedTaskAttemptJournalRoot()
  {
    if (hadSaved)
    {
      ::setenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT", saved.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT");
    }
  }
};

class ScopedLaunchTestNeuron final {
public:

  NeuronBase *saved = nullptr;

  explicit ScopedLaunchTestNeuron(NeuronBase *neuron)
  {
    if (ContainerStoreTestRoot::requireIsolated("launch failure fixture") == false) std::abort();
    saved = thisNeuron;
    thisNeuron = neuron;
  }

  ~ScopedLaunchTestNeuron()
  {
    thisNeuron = saved;
  }
};

static bool launchFailureTextContains(const String& text, const char *needle)
{
  const std::string haystack(reinterpret_cast<const char *>(text.data()), text.size());
  return haystack.find(needle) != std::string::npos;
}

static ContainerPlan launchFailurePlan(ApplicationType type, uint16_t applicationID, uint128_t uuid)
{
  ContainerPlan plan = {};
  plan.uuid = uuid;
  plan.config.applicationID = applicationID;
  plan.config.versionID = 1;
  plan.config.type = type;
  plan.state = ContainerState::scheduled;
  plan.fragment = 1;
  plan.isStateful = (type == ApplicationType::stateful);
  if (type == ApplicationType::task)
  {
    plan.taskAttemptNumber = 1;
  }
  return plan;
}

struct ObservedLaunchFrames {
  uint32_t containerFailed = 0;
  uint32_t taskTerminal = 0;
  uint32_t launched = 0;
  uint128_t failedUUID = 0;
  bool failedRestarted = true;
  String failedReport = {};
  uint64_t terminalDeploymentID = 0;
  uint32_t terminalAttempt = 0;
  uint128_t terminalUUID = 0;
  TaskTermination termination = {};
  uint128_t launchedUUID = 0;
};

static ObservedLaunchFrames observeLaunchFrames(String& buffer)
{
  ObservedLaunchFrames observed = {};
  forEachMessageInBuffer(buffer, [&](Message *message) {
    uint8_t *args = message->args;
    switch (NeuronTopic(message->topic))
    {
      case NeuronTopic::containerFailed:
        {
          observed.containerFailed += 1;
          int64_t failureTimeMs = 0;
          int signal = 0;
          String report = {};
          bool restarted = true;
          Message::extractArg<ArgumentNature::fixed>(args, observed.failedUUID);
          Message::extractArg<ArgumentNature::fixed>(args, failureTimeMs);
          Message::extractArg<ArgumentNature::fixed>(args, signal);
          Message::extractToStringView(args, report);
          Message::extractArg<ArgumentNature::fixed>(args, restarted);
          observed.failedReport.assign(report);
          observed.failedRestarted = restarted;
          break;
        }
      case NeuronTopic::taskAttemptTerminal:
        {
          observed.taskTerminal += 1;
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalDeploymentID);
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalAttempt);
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalUUID);
          String serialized = {};
          Message::extractToStringView(args, serialized);
          String owned = {};
          owned.assign(serialized);
          (void)BitseryEngine::deserializeSafe(owned, observed.termination);
          break;
        }
      case NeuronTopic::containerLaunched:
        {
          observed.launched += 1;
          Message::extractArg<ArgumentNature::fixed>(args, observed.launchedUUID);
          break;
        }
      default:
        break;
    }
  });
  return observed;
}

static void testTaskAttemptJournalCreatesMissingDirectoryTree(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "task_journal_missing_dir_temp_root_created")) return;
  // A fresh machine: not even the /var/lib/prodigy level exists yet.
  const std::string root = (temp.path / "fresh-machine/var/lib/prodigy/task-attempts").string();
  ScopedTaskAttemptJournalRoot scopedRoot(root);
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  ContainerPlan plan = launchFailurePlan(ApplicationType::task, 62'301, uint128_t(0x62301));
  bool skipLaunch = true;
  String failure = {};
  const bool admitted = static_cast<NeuronBase&>(neuron).prepareTaskAttemptLaunch(plan, skipLaunch, &failure);
  suite.expect(admitted && skipLaunch == false && failure.size() == 0,
               "task_journal_missing_directory_tree_is_created_and_launch_admitted");
  const std::string journal = root + "/" + std::to_string(plan.config.deploymentID()) + "-1.bin";
  suite.expect(std::filesystem::is_directory(root) && std::filesystem::is_regular_file(journal),
               "task_journal_record_is_written_inside_the_created_directory");

  // The ordinary spin passes the journal gate on the same fresh tree: the
  // only refusal left is this fixture's root cgroup, never the journal.
  ContainerPlan next = launchFailurePlan(ApplicationType::task, 62'302, uint128_t(0x62302));
  neuron.brainOutboundForTest().clear();
  ContainerManager::spinContainer(next, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.taskTerminal == 1 &&
                   launchFailureTextContains(observed.termination.summary, "root cgroup") &&
                   launchFailureTextContains(observed.termination.summary, "journal") == false,
               "task_launch_on_fresh_machine_passes_the_journal_gate");
}

static void testTaskAttemptJournalUncreatableIsNamedLaunchFailure(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "task_journal_uncreatable_temp_root_created")) return;
  // A regular file where a parent directory must be: creation is impossible
  // even for root (permission bits alone do not stop root).
  const std::filesystem::path blocker = temp.path / "blocker";
  {
    std::ofstream file(blocker);
    file << "not a directory";
  }
  const std::string root = (blocker / "task-attempts").string();
  ScopedTaskAttemptJournalRoot scopedRoot(root);
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  ContainerPlan plan = launchFailurePlan(ApplicationType::task, 62'303, uint128_t(0x62303));
  ContainerManager::spinContainer(plan, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.taskTerminal == 1 && observed.containerFailed == 0 &&
                   observed.terminalUUID == plan.uuid && observed.terminalAttempt == 1 &&
                   observed.terminalDeploymentID == plan.config.deploymentID(),
               "task_journal_uncreatable_launch_failure_reaches_brain");
  suite.expect(observed.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(observed.termination.summary, "task attempt journal directory unavailable") &&
                   launchFailureTextContains(observed.termination.summary, "exists and is not a directory"),
               "task_journal_uncreatable_launch_failure_is_named");

  // Without root, a read-only parent is the same named refusal.
  if (::geteuid() != 0)
  {
    const std::filesystem::path readOnly = temp.path / "read-only";
    std::filesystem::create_directories(readOnly);
    ::chmod(readOnly.c_str(), 0555);
    ScopedTaskAttemptJournalRoot readOnlyRoot((readOnly / "var/lib/prodigy/task-attempts").string());
    neuron.brainOutboundForTest().clear();
    ContainerPlan second = launchFailurePlan(ApplicationType::task, 62'304, uint128_t(0x62304));
    ContainerManager::spinContainer(second, 0, NeuronContainerMetricPolicy {});
    ObservedLaunchFrames readOnlyObserved = observeLaunchFrames(neuron.brainOutboundForTest());
    suite.expect(readOnlyObserved.taskTerminal == 1 &&
                     launchFailureTextContains(readOnlyObserved.termination.summary, "task attempt journal directory unavailable"),
                 "task_journal_read_only_parent_is_named_launch_failure");
    ::chmod(readOnly.c_str(), 0755);
  }
}

static void testEveryContainerKindLaunchFailureReachesBrain(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "launch_failure_kinds_temp_root_created")) return;
  ScopedTaskAttemptJournalRoot scopedRoot((temp.path / "task-attempts").string());
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  struct Case {
    const char *name;
    ApplicationType type;
    uint16_t applicationID;
    uint128_t uuid;
    uint128_t replaceUUID;
  };
  const Case cases[] = {
      {"stateless", ApplicationType::stateless, 62'311, uint128_t(0x62311), 0},
      {"stateful", ApplicationType::stateful, 62'312, uint128_t(0x62312), 0},
      {"replacement", ApplicationType::stateless, 62'313, uint128_t(0x62313), uint128_t(0x62399)},
  };
  for (const Case& kind : cases)
  {
    neuron.brainOutboundForTest().clear();
    ContainerManager::spinContainer(launchFailurePlan(kind.type, kind.applicationID, kind.uuid), kind.replaceUUID,
                                    NeuronContainerMetricPolicy {});
    ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
    suite.expect(observed.containerFailed == 1 && observed.failedUUID == kind.uuid &&
                     observed.failedRestarted == false &&
                     launchFailureTextContains(observed.failedReport, "root cgroup initialization requires"),
                 testName("launch_failure_reaches_brain_named", kind.name));
    suite.expect(neuron.isPendingContainerLaunch(kind.uuid) == false,
                 testName("launch_failure_releases_pending_claim", kind.name));
  }

  neuron.brainOutboundForTest().clear();
  ContainerPlan task = launchFailurePlan(ApplicationType::task, 62'314, uint128_t(0x62314));
  ContainerManager::spinContainer(task, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames taskObserved = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(taskObserved.taskTerminal == 1 && taskObserved.containerFailed == 0 &&
                   taskObserved.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(taskObserved.termination.summary, "root cgroup initialization requires"),
               "launch_failure_reaches_brain_named_task");

  // In-place restart: Brain heard restarted=true when the process died. A
  // restart that cannot start the process again must name that failure.
  neuron.brainOutboundForTest().clear();
  neuron.failRestartProcessForTest = true;
  neuron.restartProcessFailureForTest.assign("warm restart failed: injected start refusal"_ctv);
  Container restarted = {};
  restarted.plan = launchFailurePlan(ApplicationType::stateful, 62'315, uint128_t(0x62315));
  suite.expect(neuron.restartFailedContainerOrReportForTest(&restarted) == false,
               "restart_failure_returns_not_restarted");
  ObservedLaunchFrames restartObserved = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(restartObserved.containerFailed == 1 && restartObserved.failedUUID == restarted.plan.uuid &&
                   restartObserved.failedRestarted == false &&
                   launchFailureTextContains(restartObserved.failedReport, "injected start refusal"),
               "launch_failure_reaches_brain_named_in_place_restart");

  // A fenced restart (no attempt was made) stays silent: its owner reports.
  neuron.brainOutboundForTest().clear();
  neuron.restartProcessFailureForTest.clear();
  (void)neuron.restartFailedContainerOrReportForTest(&restarted);
  suite.expect(observeLaunchFrames(neuron.brainOutboundForTest()).containerFailed == 0,
               "restart_without_attempt_does_not_report_failure");
  neuron.failRestartProcessForTest = false;
}

static void testNeuronAnswersLaunchConfirmationRequests(TestSuite& suite)
{
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);
  auto request = [&](uint128_t uuid) {
    String frame = {};
    Message::construct(frame, NeuronTopic::containerLaunched, uuid);
    neuron.dispatchBrainMessageForTest(reinterpret_cast<Message *>(frame.data()));
  };

  Container live = {};
  live.plan = launchFailurePlan(ApplicationType::stateless, 62'321, uint128_t(0x62321));
  neuron.containers.insert_or_assign(live.plan.uuid, &live);
  request(live.plan.uuid);
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.launched == 1 && observed.launchedUUID == live.plan.uuid,
               "neuron_confirms_launch_of_running_container_immediately");
  neuron.containers.erase(live.plan.uuid);

  neuron.brainOutboundForTest().clear();
  ContainerPlan pending = launchFailurePlan(ApplicationType::stateless, 62'322, uint128_t(0x62322));
  const uint64_t admission = neuron.beginPendingContainerLaunch(pending);
  request(pending.uuid);
  suite.expect(admission != 0 && observeLaunchFrames(neuron.brainOutboundForTest()).launched == 0,
               "neuron_defers_launch_confirmation_until_pending_launch_starts");
  neuron.noteContainerLaunched(pending.uuid);
  observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.launched == 1 && observed.launchedUUID == pending.uuid,
               "neuron_confirms_pending_launch_when_process_starts");
  neuron.finishPendingContainerLaunch(pending.uuid, admission);

  neuron.brainOutboundForTest().clear();
  request(uint128_t(0x62323));
  neuron.noteContainerLaunched(uint128_t(0x62323));
  suite.expect(observeLaunchFrames(neuron.brainOutboundForTest()).launched == 0,
               "neuron_never_confirms_a_launch_it_does_not_own");
}

static ApplicationDeployment *makeLaunchFailureTaskDeployment(TestBrain& brain, uint16_t applicationID)
{
  ApplicationDeployment *deployment = new ApplicationDeployment();
  deployment->plan.config.applicationID = applicationID;
  deployment->plan.config.versionID = 1;
  deployment->plan.config.type = ApplicationType::task;
  deployment->plan.config.taskExecutionPolicy = TaskExecutionPolicy::runOnce;
  const uint64_t executionID = deployment->plan.config.deploymentID();
  TaskExecutionRecord record = {};
  record.executionID = executionID;
  record.applicationID = applicationID;
  record.versionID = 1;
  record.policy = TaskExecutionPolicy::runOnce;
  record.state = TaskExecutionState::running;
  record.currentAttemptNumber = 1;
  record.attemptsStarted = 1;
  brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);
  brain.deployments.insert_or_assign(executionID, deployment);
  return deployment;
}

static void testRunOnceTaskLaunchFailureReportsFailed(TestSuite& suite)
{
  TestBrain brain;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  Machine machine = {};
  machine.uuid = uint128_t(0x62331);
  machine.neuron.machine = &machine;
  machine.neuron.ioGeneration = 17;
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  ApplicationDeployment *deployment = makeLaunchFailureTaskDeployment(brain, 62'331);
  const uint64_t executionID = deployment->plan.config.deploymentID();
  ContainerView *container = new ContainerView();
  container->uuid = uint128_t(0x62332);
  container->machine = &machine;
  container->deploymentID = executionID;
  container->taskAttemptNumber = 1;
  container->state = ContainerState::scheduled;
  brain.containers.insert_or_assign(container->uuid, container);

  // The generic failure path (here the exact error a fake machine produced)
  // is a failed attempt of a runOnce task, never a "running" one.
  String frame = {};
  brain.neuronHandler(&machine.neuron,
      buildNeuronMessage(frame, NeuronTopic::containerFailed, container->uuid, int64_t(1'700'000'000'000), int(0),
          "failed to create temporary blob path for /var/lib/prodigy/task-attempts/1-1.bin errno=2(No such file or directory)"_ctv,
          false));
  const TaskExecutionRecord& record = brain.masterAuthorityRuntimeState.taskExecutions.at(executionID);
  suite.expect(record.state == TaskExecutionState::failed && record.attemptsFailed == 1 &&
                   record.hasFinalAttempt && record.finalAttempt.termination.kind == TaskTerminationKind::startupFailed,
               "run_once_task_launch_failure_reports_failed");
  const String outcome = prodigyTaskExecutionReportOutcome(record);
  suite.expect(launchFailureTextContains(outcome, " termination=startupFailed reason=\"failed to create temporary blob path") &&
                   launchFailureTextContains(outcome, "errno=2(No such file or directory)"),
               "run_once_task_launch_failure_reason_is_in_task_report");

  // Keep the stack fixtures alive: a reused stream suppresses the follow-up.
  machine.neuron.ioGeneration += 1;
  brain.finishRuntimePersistence(true);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::failed,
               "run_once_task_launch_failure_commits_failed");
  brain.containers.erase(container->uuid);
  brain.deployments.erase(executionID);
  brain.machinesByUUID.erase(machine.uuid);
  delete container;
  delete deployment;
  thisBrain = previousBrain;
}

static void testBrainBoundsUnconfirmedContainerLaunch(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  TestBrain brain;
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;

  Rack rack = {};
  rack.uuid = 62'341;
  Machine machine = {};
  machine.uuid = uint128_t(0x62341);
  machine.state = MachineState::healthy;
  machine.rack = &rack;
  machine.neuron.machine = &machine;
  machine.neuron.connected = true;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 23;
  machine.neuron.ioGeneration = 9;
  machine.neuron.reportedBinaryVersion = ProdigyBinaryVersion;
  machine.neuron.reportedBinaryVersionIOGeneration = 9;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  auto framesOf = [&](NeuronTopic topic, uint128_t uuid) {
    uint32_t count = 0;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != topic) return;
      uint8_t *args = message->args;
      uint128_t frameUUID = 0;
      Message::extractArg<ArgumentNature::fixed>(args, frameUUID);
      if (frameUUID == uuid) count += 1;
    });
    return count;
  };

  ApplicationDeployment *taskDeployment = makeLaunchFailureTaskDeployment(brain, 62'342);
  const uint64_t executionID = taskDeployment->plan.config.deploymentID();
  ContainerView *task = new ContainerView();
  task->uuid = uint128_t(0x62342);
  task->machine = &machine;
  task->deploymentID = executionID;
  task->taskAttemptNumber = 1;
  task->state = ContainerState::scheduled;
  brain.containers.insert_or_assign(task->uuid, task);

  // An ordinary launch needs the UUID confirmation protocol introduced in version 70.
  machine.neuron.reportedBinaryVersion = ProdigyContainerLaunchConfirmationMinimumVersion - 1;
  brain.requestContainerLaunchConfirmation(task);
  suite.expect(task->launchConfirmationDeadlineMs == 0 && framesOf(NeuronTopic::containerLaunched, task->uuid) == 0,
               "launch_deadline_skips_neuron_without_confirmation_protocol");
  machine.neuron.reportedBinaryVersion = ProdigyContainerLaunchConfirmationMinimumVersion;

  // The earliest compatible Neuron can still confirm ordinary starts.
  brain.requestContainerLaunchConfirmation(task);
  suite.expect(task->launchConfirmationDeadlineMs > 0 && task->launchConfirmationIOGeneration == 9 &&
                   framesOf(NeuronTopic::containerLaunched, task->uuid) == 1,
               "launch_deadline_asks_first_compatible_neuron_to_confirm");
  String frame = {};
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::containerLaunched, task->uuid));
  suite.expect(task->launchConfirmationDeadlineMs == 0, "launch_deadline_cleared_by_neuron_confirmation");
  brain.expireUnconfirmedContainerLaunches(Time::now<TimeResolution::ms>() + int64_t(prodigyBrainContainerLaunchConfirmationTimeoutMs) + 1);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::running &&
                   framesOf(NeuronTopic::killContainer, task->uuid) == 0,
               "confirmed_launch_is_never_expired");

  // Unconfirmed: nothing before the deadline, a named failure at it.
  brain.requestContainerLaunchConfirmation(task);
  const int64_t deadline = task->launchConfirmationDeadlineMs;
  brain.expireUnconfirmedContainerLaunches(deadline - 1);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::running,
               "unconfirmed_launch_waits_for_its_deadline");
  brain.expireUnconfirmedContainerLaunches(deadline);
  const TaskExecutionRecord& record = brain.masterAuthorityRuntimeState.taskExecutions.at(executionID);
  suite.expect(record.state == TaskExecutionState::failed && record.hasFinalAttempt &&
                   record.finalAttempt.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(record.finalAttempt.termination.summary, "not confirmed by its neuron"),
               "unconfirmed_task_launch_becomes_named_failed_attempt");
  suite.expect(framesOf(NeuronTopic::killContainer, task->uuid) == 1 && task->launchConfirmationExpired,
               "unconfirmed_launch_is_killed_on_its_neuron");
  // The kill echo must not tear down the view while the terminal commit runs.
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::killContainer, task->uuid));
  suite.expect(brain.containers.contains(task->uuid), "unconfirmed_launch_kill_echo_keeps_task_view_for_commit");

  // A request that belonged to a replaced stream is asked again, not failed.
  ContainerView *reconnected = new ContainerView();
  reconnected->uuid = uint128_t(0x62343);
  reconnected->machine = &machine;
  reconnected->deploymentID = executionID;
  brain.containers.insert_or_assign(reconnected->uuid, reconnected);
  brain.requestContainerLaunchConfirmation(reconnected);
  machine.neuron.ioGeneration = 10;
  machine.neuron.reportedBinaryVersionIOGeneration = 10;
  brain.expireUnconfirmedContainerLaunches(reconnected->launchConfirmationDeadlineMs);
  suite.expect(reconnected->launchConfirmationIOGeneration == 10 && reconnected->launchConfirmationDeadlineMs > 0 &&
                   framesOf(NeuronTopic::containerLaunched, reconnected->uuid) == 2 &&
                   framesOf(NeuronTopic::killContainer, reconnected->uuid) == 0,
               "launch_request_from_replaced_stream_is_asked_again");
  brain.containers.erase(reconnected->uuid);
  delete reconnected;

  // Any other container kind fails through the deployment's failure owner.
  ApplicationDeployment stateless = {};
  stateless.plan = makeDeploymentPlan(62'344, 1);
  stateless.plan.canaryCount = 0;
  stateless.plan.stateless.nBase = 1;
  stateless.state = DeploymentState::deploying;
  stateless.nTargetBase = 1;
  stateless.nDeployedBase = 1;
  brain.deployments.insert_or_assign(stateless.plan.config.deploymentID(), &stateless);
  brain.deploymentsByApp.insert_or_assign(stateless.plan.config.applicationID, &stateless);
  ContainerView *replica = new ContainerView();
  replica->uuid = uint128_t(0x62344);
  replica->deploymentID = stateless.plan.config.deploymentID();
  replica->applicationID = stateless.plan.config.applicationID;
  replica->machine = &machine;
  replica->lifetime = ApplicationLifetime::base;
  replica->state = ContainerState::scheduled;
  stateless.containers.insert(replica);
  stateless.countPerMachine[&machine] = 1;
  stateless.countPerRack[&rack] = 1;
  stateless.waitingOnContainers.insert_or_assign(replica, ContainerState::healthy);
  brain.containers.insert_or_assign(replica->uuid, replica);
  machine.upsertContainerIndexEntry(replica->deploymentID, replica);
  brain.requestContainerLaunchConfirmation(replica);
  brain.expireUnconfirmedContainerLaunches(replica->launchConfirmationDeadlineMs);
  suite.expect(stateless.state == DeploymentState::failed && stateless.failureReports.size() == 1 &&
                   launchFailureTextContains(stateless.failureReports[0].report, "not confirmed by its neuron") &&
                   brain.containers.contains(uint128_t(0x62344)) == false,
               "unconfirmed_stateless_launch_fails_deployment_with_named_reason");

  machine.neuron.ioGeneration += 1;
  brain.finishRuntimePersistence(true);
  brain.containers.erase(task->uuid);
  brain.deployments.erase(executionID);
  brain.deployments.erase(stateless.plan.config.deploymentID());
  brain.deploymentsByApp.erase(stateless.plan.config.applicationID);
  brain.machines.erase(&machine);
  brain.machinesByUUID.erase(machine.uuid);
  delete task;
  delete taskDeployment;
  thisBrain = previousBrain;
}

// ---------------------------------------------------------------------------
// Pre-exec failures name their step and errno all the way into Brain.

// Starts a real child that fails one pre-exec step and reports it over the
// startup failure channel exactly as startContainer's child does, then exits
// 125. Returns the reaped siginfo; *channel is the Neuron's read end.
template <typename Fail>
static bool runFailingStartupChild(Fail&& fail, siginfo_t& info, int& readEnd)
{
  int channel[2] = {-1, -1};
  readEnd = -1;
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, channel) != 0) return false;
  const pid_t child = fork();
  if (child < 0)
  {
    close(channel[0]);
    close(channel[1]);
    return false;
  }
  if (child == 0)
  {
    close(channel[0]);
    fail(channel[1]);
    _exit(containerStartupFailureExitCode);
  }
  close(channel[1]);
  info = {};
  if (waitid(P_PID, id_t(child), &info, WEXITED) != 0)
  {
    close(channel[0]);
    return false;
  }
  readEnd = channel[0];
  return true;
}

static void sendStartupFailure(int fd, ContainerStartupStep step, int error, const char *detail)
{
  containerStartupFailureSend(fd, step, error, detail, detail ? std::strlen(detail) : 0);
}

// The Neuron's waitid owner turns the child's exit into its Brain frames.
static ObservedLaunchFrames observeStartupFailureExit(TestNeuron& neuron, const ContainerPlan& plan,
                                                      const siginfo_t& info, int readEnd)
{
  Container *container = new Container();
  container->plan = plan;
  container->name.assign("unit-startup-failure"_ctv);
  container->pid = info.si_pid;
  container->infop = info;
  container->waitidPending = true;
  // Destruction (and failed-artifact retention) has its own tests and must
  // not touch this host: mark it begun and already retained.
  container->pendingDestroy = true;
  container->failedArtifactsPreserved = true;
  container->startupFailureFD = readEnd;
  neuron.registerContainerForTest(container);
  neuron.brainOutboundForTest().clear();
  neuron.waitContainerForTest(container);
  const bool channelClosed = container->startupFailureFD == -1;
  neuron.unregisterContainerForTest(plan.uuid);
  delete container;
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  if (channelClosed == false) observed.containerFailed += 100; // fails every exact-count check
  return observed;
}

// Brain's record of the reason: the task attempt's termination for a task,
// the deployment's failure report for any other container.
static String brainRecordedStartupFailure(TestSuite& suite, ApplicationType type, uint16_t applicationID,
                                          uint128_t containerUUID, String& neuronFrames)
{
  ScopedRing scopedRing = {};
  TestBrain brain;
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  Rack rack = {};
  rack.uuid = applicationID;
  Machine machine = {};
  machine.uuid = uint128_t(applicationID) << 8;
  machine.state = MachineState::healthy;
  machine.rack = &rack;
  machine.neuron.machine = &machine;
  machine.neuron.ioGeneration = 5;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  String recorded = {};
  ContainerView *view = new ContainerView();
  view->uuid = containerUUID;
  view->machine = &machine;
  view->state = ContainerState::scheduled;
  ApplicationDeployment *taskDeployment = nullptr;
  ApplicationDeployment stateless = {};
  if (type == ApplicationType::task)
  {
    taskDeployment = makeLaunchFailureTaskDeployment(brain, applicationID);
    view->deploymentID = taskDeployment->plan.config.deploymentID();
    view->taskAttemptNumber = 1;
    brain.containers.insert_or_assign(view->uuid, view);
  }
  else
  {
    stateless.plan = makeDeploymentPlan(applicationID, 1);
    stateless.plan.canaryCount = 0;
    stateless.plan.stateless.nBase = 1;
    stateless.state = DeploymentState::deploying;
    stateless.nTargetBase = 1;
    stateless.nDeployedBase = 1;
    brain.deployments.insert_or_assign(stateless.plan.config.deploymentID(), &stateless);
    brain.deploymentsByApp.insert_or_assign(stateless.plan.config.applicationID, &stateless);
    view->deploymentID = stateless.plan.config.deploymentID();
    view->applicationID = applicationID;
    view->lifetime = ApplicationLifetime::base;
    stateless.containers.insert(view);
    stateless.countPerMachine[&machine] = 1;
    stateless.countPerRack[&rack] = 1;
    stateless.waitingOnContainers.insert_or_assign(view, ContainerState::healthy);
    brain.containers.insert_or_assign(view->uuid, view);
    machine.upsertContainerIndexEntry(view->deploymentID, view);
  }

  forEachMessageInBuffer(neuronFrames, [&](Message *message) {
    const NeuronTopic topic = NeuronTopic(message->topic);
    if (topic == NeuronTopic::containerFailed || topic == NeuronTopic::taskAttemptTerminal)
    {
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
                   "startup_failure_frame_passes_brain_ingress_validation");
      brain.neuronHandler(&machine.neuron, message);
    }
  });

  if (type == ApplicationType::task)
  {
    const TaskExecutionRecord& record = brain.masterAuthorityRuntimeState.taskExecutions.at(view->deploymentID);
    if (record.state == TaskExecutionState::failed && record.hasFinalAttempt &&
        record.finalAttempt.termination.kind == TaskTerminationKind::startupFailed)
    {
      recorded.assign(record.finalAttempt.termination.summary);
      const String outcome = prodigyTaskExecutionReportOutcome(record);
      String expected = {};
      expected.snprintf<" termination=startupFailed reason=\"{}\""_ctv>(recorded);
      suite.expect(launchFailureTextContains(outcome, expected.c_str()), "startup_failure_reason_is_in_task_report");
    }
    machine.neuron.ioGeneration += 1;
    brain.finishRuntimePersistence(true);
    brain.containers.erase(view->uuid);
    brain.deployments.erase(view->deploymentID);
    delete view;
    delete taskDeployment;
  }
  else
  {
    if (stateless.failureReports.size() == 1)
    {
      recorded.assign(stateless.failureReports[0].report);
    }
    machine.neuron.ioGeneration += 1;
    brain.finishRuntimePersistence(true);
    if (brain.containers.contains(containerUUID))
    {
      brain.containers.erase(containerUUID);
      delete view;
    }
    brain.deployments.erase(stateless.plan.config.deploymentID());
    brain.deploymentsByApp.erase(stateless.plan.config.applicationID);
  }
  brain.machines.erase(&machine);
  brain.machinesByUUID.erase(machine.uuid);
  thisBrain = previousBrain;
  return recorded;
}

static void testPreExecFailureStepReachesBrain(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "startup_failure_temp_root_created")) return;
  ScopedTaskAttemptJournalRoot scopedRoot((temp.path / "task-attempts").string());
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  // A regular file where the rootfs's oldroot directory would go.
  const std::filesystem::path blocker = temp.path / "rootfs-file";
  {
    std::ofstream file(blocker);
    file << "not a directory";
  }
  const std::string blockedOldroot = (blocker / "oldroot").string();
  const std::string missingProc = (temp.path / "missing-rootfs/proc").string();
  const std::string missingExecutable = (temp.path / "missing-rootfs/root/application.probe").string();
  const std::string longRootfsDetail =
      "validate launch targets: launch metadata execute_path does not resolve beneath container rootfs "
      "errno=13(Permission denied) path=/root/application.probe root=/containers/340282366920938463463374607431768211455/rootfs";

  struct Step {
    const char *name;
    std::function<void(int)> fail;
    std::string expected;
  };
  const std::vector<Step> steps = {
      {"mkdir",
       [&](int fd) {
         const int result = ::mkdir(blockedOldroot.c_str(), S_IRWXU);
         const int error = (result == 0) ? 0 : errno;
         sendStartupFailure(fd, ContainerStartupStep::mkdir, error, "oldroot root=/containers/1/rootfs");
       },
       "startup failed before exec: mkdir oldroot root=/containers/1/rootfs (errno 20 ENOTDIR)"},
      {"mount",
       [&](int fd) {
         // A mount onto a missing target fails before it changes anything.
         const int result = ::mount(nullptr, missingProc.c_str(), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
         const int error = (result == 0) ? 0 : errno;
         sendStartupFailure(fd, ContainerStartupStep::mount, error, "proc: -> /containers/1/rootfs/proc root=/containers/1/rootfs");
       },
       "startup failed before exec: mount proc: -> /containers/1/rootfs/proc root=/containers/1/rootfs (errno 2 ENOENT)"},
      {"cgroup",
       [&](int fd) {
         const int result = ::open((temp.path / "missing-cgroup/cgroup.events").c_str(), O_RDONLY | O_CLOEXEC);
         const int error = (result >= 0) ? 0 : errno;
         sendStartupFailure(fd, ContainerStartupStep::cgroup, error, "move into container cgroup");
       },
       "startup failed before exec: cgroup move into container cgroup (errno 2 ENOENT)"},
      {"exec",
       [&](int fd) {
         char *argv[] = {const_cast<char *>(missingExecutable.c_str()), nullptr};
         ::execve(missingExecutable.c_str(), argv, environ);
         const int error = errno;
         sendStartupFailure(fd, ContainerStartupStep::exec, error, "/root/application.probe");
       },
       "startup failed before exec: exec /root/application.probe (errno 2 ENOENT)"},
      // The live failure: its detail outruns the packet's text bound, which
      // cuts the trailing root path and keeps the step, cause and errno.
      {"rootfs",
       [&](int fd) {
         sendStartupFailure(fd, ContainerStartupStep::rootfs, EACCES, longRootfsDetail.c_str());
       },
       "startup failed before exec: rootfs " + longRootfsDetail.substr(0, prodigyContainerStartupFailureTextMaxBytes) +
           " (errno 13 EACCES)"},
  };

  uint16_t applicationID = 62'360;
  for (const Step& step : steps)
  {
    for (ApplicationType type : {ApplicationType::task, ApplicationType::stateless})
    {
      applicationID += 1;
      const bool task = (type == ApplicationType::task);
      const uint128_t uuid = uint128_t(applicationID);
      const std::string label = std::string(step.name) + (task ? "_task" : "_container");
      siginfo_t info = {};
      int readEnd = -1;
      if (!suite.require(runFailingStartupChild(step.fail, info, readEnd), testName("startup_failure_child_ran", label.c_str())))
      {
        continue;
      }
      suite.expect(info.si_code == CLD_EXITED && info.si_status == containerStartupFailureExitCode,
                   testName("startup_failure_child_exits_125", label.c_str()));
      const ContainerPlan plan = launchFailurePlan(type, applicationID, uuid);
      ObservedLaunchFrames observed = observeStartupFailureExit(neuron, plan, info, readEnd);
      const String neuronReason = task ? observed.termination.summary : observed.failedReport;
      suite.expect(task ? (observed.taskTerminal == 1 && observed.containerFailed == 0 &&
                           observed.termination.kind == TaskTerminationKind::startupFailed)
                        : (observed.containerFailed == 1 && observed.taskTerminal == 0 && observed.failedRestarted == false),
                   testName("startup_failure_neuron_reports_once_and_closes_channel", label.c_str()));
      suite.expect(neuronReason.equal(String(step.expected.c_str())),
                   testName("startup_failure_neuron_reason_names_step_and_errno", label.c_str()));
      suite.expect(neuronReason.size() <= prodigyContainerStartupFailureReasonMaxBytes,
                   testName("startup_failure_reason_keeps_report_bound", label.c_str()));
      String frames = {};
      frames.assign(neuron.brainOutboundForTest());
      const String recorded = brainRecordedStartupFailure(suite, type, applicationID, uuid, frames);
      suite.expect(recorded.equal(String(step.expected.c_str())),
                   testName("startup_failure_brain_records_step_and_errno", label.c_str()));
      if (recorded.equal(String(step.expected.c_str())) == false)
      {
        std::fprintf(stderr, "startup failure %s neuron=[%s] brain=[%s] expected=[%s]\n", label.c_str(),
                     String(neuronReason).c_str(), String(recorded).c_str(), step.expected.c_str());
      }
    }
  }

  // A child that exits 125 without a valid packet is still named, never
  // trusted: a malformed packet is refused whole.
  {
    siginfo_t info = {};
    int readEnd = -1;
    auto malformed = [](int fd) {
      uint8_t frame[64] = {};
      const uint64_t bytes = containerStartupFailureEncode(frame, ContainerStartupStep::mount, ENOENT, "proc", 4);
      frame[4] = uint8_t(ContainerStartupStep::count); // unknown step
      (void)send(fd, frame, bytes, MSG_DONTWAIT);
    };
    if (suite.require(runFailingStartupChild(malformed, info, readEnd), "startup_failure_malformed_child_ran"))
    {
      ObservedLaunchFrames observed = observeStartupFailureExit(
          neuron, launchFailurePlan(ApplicationType::task, 62'399, uint128_t(0x62399)), info, readEnd);
      suite.expect(observed.termination.summary.equal(
                       "startup failed before exec: startup sync child sent an invalid startup failure report (errno 71 EPROTO)"_ctv),
                   "startup_failure_malformed_packet_is_refused_and_named");
    }
  }

  // Neuron-side steps name themselves the same way: the fixture Neuron does
  // not own the machine root cgroup, a real cgroup refusal.
  for (ApplicationType type : {ApplicationType::task, ApplicationType::stateless})
  {
    const bool task = (type == ApplicationType::task);
    const uint16_t cgroupApplicationID = task ? 62'391 : 62'392;
    neuron.brainOutboundForTest().clear();
    ContainerManager::spinContainer(launchFailurePlan(type, cgroupApplicationID, uint128_t(cgroupApplicationID)), 0,
                                    NeuronContainerMetricPolicy {});
    String frames = {};
    frames.assign(neuron.brainOutboundForTest());
    const String recorded = brainRecordedStartupFailure(suite, type, cgroupApplicationID, uint128_t(cgroupApplicationID), frames);
    suite.expect(recorded.equal(
                     "startup failed before exec: cgroup root cgroup initialization requires the Prodigy daemon's Neuron (errno 1 EPERM)"_ctv),
                 task ? "neuron_cgroup_step_brain_records_step_and_errno_task"
                      : "neuron_cgroup_step_brain_records_step_and_errno_container");
  }
}

// The Neuron builds the rootfs's idmapped tree for the child's namespace.
// Through it, namespace root reads a root-owned 0700 /root and still cannot
// resolve a path out of the rootfs. Only the Neuron can build that tree (the
// child's own idmapped-mount attempt fails with EPERM), and there is no
// fallback: without the tree the child refuses to mount its rootfs, and a
// tree the Neuron cannot build fails the launch, both under step idmap.
static void testIdmappedRootfsTreeReadsRootOwnedHome(TestSuite& suite)
{
#if defined(__linux__)
  if (::geteuid() != 0)
  {
    std::printf("SKIP idmapped_rootfs_tree: requires root\n");
    return;
  }
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "idmapped_rootfs_temp_root_created")) return;
  const std::filesystem::path artifact = temp.path / "artifact";
  const std::filesystem::path rootfs = artifact / "rootfs";
  std::error_code error;
  std::filesystem::create_directories(rootfs / "root", error);
  {
    std::ofstream probe(rootfs / "root/application.probe");
    probe << "#!/bin/sh\nexit 0\n";
  }
  std::filesystem::create_symlink("/etc/hostname", rootfs / "root/escape", error);
  std::filesystem::create_symlink("../../../..", rootfs / "root/up", error);
  // Like /containers (0711), the path to the rootfs is searchable but not
  // listable by the container's unmapped namespace root.
  bool fixture = ::chmod(temp.path.c_str(), 0711) == 0 && ::chmod(artifact.c_str(), 0711) == 0 &&
                 ::chmod((rootfs / "root/application.probe").c_str(), 0755) == 0 &&
                 ::chown((rootfs / "root/application.probe").c_str(), 0, 0) == 0 &&
                 ::chown((rootfs / "root").c_str(), 0, 0) == 0 &&
                 ::chmod((rootfs / "root").c_str(), 0700) == 0;
  if (!suite.require(fixture, "idmapped_rootfs_fixture_root_owned_0700_home")) return;

  auto runChild = [&](bool neuronTree, uint32_t& outcome) -> bool {
    Container container = {};
    container.plan = launchFailurePlan(ApplicationType::stateless, 62'371, uint128_t(0x62371));
    container.plan.fragment = 7;
    uint32_t userID = 0;
    uint32_t executionHostID = 0;
    if (prodigyDeriveContainerHostIDs(container.plan, userID, executionHostID) == false) return false;
    container.userID = userID;
    container.executionHostID = executionHostID;
    container.artifactRootPath.assign(artifact.c_str());
    container.rootfsPath.assign(rootfs.c_str());
    container.executeCwd.assign("/root"_ctv);
    // The rootfs directory as createContainer leaves it.
    if (::chown(rootfs.c_str(), uid_t(userID), gid_t(userID)) != 0) return false;

    int sync[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sync) != 0) return false;
    const pid_t child = fork();
    if (child < 0) return false;
    if (child == 0)
    {
      close(sync[0]);
      // The child's own namespaces: nothing below changes the host's mounts.
      uint8_t ready = (::unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0) ? 1 : 0;
      (void)write(sync[1], &ready, 1);
      if (ready == 0) _exit(90);
      uint8_t data = 0;
      alignas(struct cmsghdr) uint8_t control[CMSG_SPACE(sizeof(int))] = {};
      iovec io = {&data, 1};
      msghdr message = {};
      message.msg_iov = &io;
      message.msg_iovlen = 1;
      message.msg_control = control;
      message.msg_controllen = sizeof(control);
      if (recvmsg(sync[1], &message, MSG_CMSG_CLOEXEC) != 1) _exit(91);
      int tree = -1;
      if (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header != nullptr && header->cmsg_type == SCM_RIGHTS)
      {
        memcpy(&tree, CMSG_DATA(header), sizeof(int));
      }
      if (syscall(SYS_setresgid, 0, 0, 0) != 0 || syscall(SYS_setresuid, 0, 0, 0) != 0) _exit(92);
      if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) _exit(93);
      ContainerStartupStep step = ContainerStartupStep::none;
      int stepErrno = 0;
      String mountFailure = {};
      String path = {};
      path.assign(rootfs.c_str());
      uint32_t result = 0;
      if (ContainerManager::mountContainerRootfsInCurrentNamespace(path, tree, step, stepErrno, mountFailure))
      {
        result |= 1;
      }
      else if (tree >= 0)
      {
        std::fprintf(stderr, "idmapped rootfs child attach failed: %s errno=%d(%s)\n", mountFailure.c_str(), stepErrno,
                     strerror(stepErrno));
      }
      else if (step == ContainerStartupStep::idmap && stepErrno == EBADF)
      {
        // Refused before any mount: report the named reason and stop.
        String reason = {};
        ContainerManager::formatContainerStartupFailure(reason, step, stepErrno, mountFailure);
        std::fprintf(stderr, "idmapped rootfs child refusal: %s\n", reason.c_str());
        _exit(int(result | 32 | (launchFailureTextContains(reason, "startup failed before exec: idmap no idmapped rootfs tree") &&
                                         launchFailureTextContains(reason, "(errno 9 EBADF)") ? 64 : 0)));
      }
      String failure = {};
      container.executePath.assign("/root/application.probe"_ctv);
      if (ContainerManager::debugValidateContainerLaunchTargets(&container, &failure)) result |= 2;
      else if (errno == EACCES) result |= 4;
      container.executePath.assign("/root/escape"_ctv);
      if (ContainerManager::debugValidateContainerLaunchTargets(&container, &failure) == false) result |= 8;
      container.executePath.assign("/root/up/etc/hostname"_ctv);
      if (ContainerManager::debugValidateContainerLaunchTargets(&container, &failure) == false) result |= 16;
      _exit(int(result));
    }
    close(sync[1]);
    uint8_t ready = 0;
    bool ok = read(sync[0], &ready, 1) == 1 && ready == 1;
    container.pid = child;
    String failure = {};
    int tree = -1;
    ok = ok && ContainerManager::mapIDs(&container, &failure);
    if (ok && neuronTree)
    {
      ok = ContainerManager::prepareIdmappedContainerRootfsForChild(&container, tree, &failure);
    }
    uint8_t go = 1;
    iovec io = {&go, 1};
    msghdr message = {};
    message.msg_iov = &io;
    message.msg_iovlen = 1;
    alignas(struct cmsghdr) uint8_t control[CMSG_SPACE(sizeof(int))] = {};
    if (tree >= 0)
    {
      message.msg_control = control;
      message.msg_controllen = sizeof(control);
      struct cmsghdr *header = CMSG_FIRSTHDR(&message);
      header->cmsg_level = SOL_SOCKET;
      header->cmsg_type = SCM_RIGHTS;
      header->cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(header), &tree, sizeof(int));
    }
    (void)sendmsg(sync[0], &message, MSG_NOSIGNAL);
    if (tree >= 0) close(tree);
    close(sync[0]);
    int status = 0;
    (void)waitpid(child, &status, 0);
    outcome = WIFEXITED(status) ? uint32_t(WEXITSTATUS(status)) : 0xFFu;
    return ok;
  };

  uint32_t outcome = 0;
  suite.expect(runChild(true, outcome), "idmapped_rootfs_neuron_builds_tree_for_child");
  suite.expect((outcome & 1) != 0, "idmapped_rootfs_child_attaches_neuron_tree");
  suite.expect((outcome & 2) != 0, "idmapped_rootfs_namespace_root_reads_root_owned_0700_home");
  suite.expect((outcome & 8) != 0 && (outcome & 16) != 0, "idmapped_rootfs_still_refuses_escapes_beneath_rootfs");
  if ((outcome & 2) == 0) std::fprintf(stderr, "idmapped rootfs outcome=0x%x\n", outcome);

  // Without the Neuron's tree the child mounts nothing and fails closed with
  // the named idmap step; no plain bind ever exposes the rootfs.
  uint32_t refused = 0;
  suite.expect(runChild(false, refused), "idmapped_rootfs_treeless_child_ran");
  suite.expect((refused & 1) == 0 && (refused & 32) != 0, "idmapped_rootfs_child_without_tree_fails_closed");
  suite.expect((refused & 64) != 0, "idmapped_rootfs_child_without_tree_names_idmap_step_and_errno");
  if ((refused & 32) == 0) std::fprintf(stderr, "idmapped rootfs treeless outcome=0x%x\n", refused);

  // A tree the Neuron cannot build (here: no such user namespace) fails the
  // launch closed under step idmap with the syscall's errno.
  {
    Container container = {};
    container.plan = launchFailurePlan(ApplicationType::stateless, 62'372, uint128_t(0x62372));
    container.rootfsPath.assign(rootfs.c_str());
    container.pid = 0x3fffffff;
    int tree = -1;
    String failure = {};
    ContainerStartupStep step = ContainerStartupStep::none;
    errno = 0;
    const bool prepared = ContainerManager::prepareIdmappedContainerRootfsForChild(&container, tree, &failure, &step);
    const int prepareErrno = errno;
    ContainerManager::nameContainerStartupFailure(&failure, step, prepareErrno);
    std::fprintf(stderr, "idmapped rootfs neuron failure: %s\n", failure.c_str());
    suite.expect(prepared == false && tree < 0 && step == ContainerStartupStep::idmap && prepareErrno == ENOENT,
                 "idmapped_rootfs_neuron_tree_failure_fails_closed");
    String expected = {};
    expected.snprintf<"startup failed before exec: idmap idmapped rootfs tree {} (errno 2 ENOENT)"_ctv>(container.rootfsPath);
    suite.expect(failure.equal(expected), "idmapped_rootfs_neuron_tree_failure_names_idmap_step_and_errno");
  }
#else
  (void)suite;
#endif
}

// A pre-exec step fails by setting errno and returning; the start's
// cleanups run after that, before startContainer reads errno. A cleanup's own
// failure must not replace the step's cause: an in-place restart whose child
// died before the supplementary group handshake (errno EPROTO) was reported
// as errno 17 EEXIST, the runtime root's mkdir inside the listener cleanup.
static void testStartupCleanupsKeepTheFailedStepErrno(TestSuite& suite)
{
  // An fd number that is not open: closing it fails with EBADF.
  int unopened = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (!suite.require(unopened >= 0, "startup_cleanup_errno_fixture_fd")) return;
  ::close(unopened);

  {
    int logFDs[2] = {unopened, -1};
    errno = 0;
    {
      ContainerManager::StartupOutputLogCleanup cleanup {logFDs};
      errno = EPROTO;
    }
    suite.expect(errno == EPROTO, "startup_output_log_cleanup_keeps_failed_step_errno");
  }

  {
    int listenerFD = unopened;
    errno = 0;
    {
      ContainerManager::StartupNeuronListenerCleanup cleanup;
      cleanup.listenerFD = &listenerFD;
      errno = EPROTO;
    }
    suite.expect(errno == EPROTO && listenerFD == -1, "startup_listener_cleanup_keeps_failed_step_errno");
  }
}

static void runLaunchFailureTests(TestSuite& suite)
{
  testStartupCleanupsKeepTheFailedStepErrno(suite);
  testPreExecFailureStepReachesBrain(suite);
  testIdmappedRootfsTreeReadsRootOwnedHome(suite);
  testTaskAttemptJournalCreatesMissingDirectoryTree(suite);
  testTaskAttemptJournalUncreatableIsNamedLaunchFailure(suite);
  testEveryContainerKindLaunchFailureReachesBrain(suite);
  testNeuronAnswersLaunchConfirmationRequests(suite);
  testRunOnceTaskLaunchFailureReportsFailed(suite);
  testBrainBoundsUnconfirmedContainerLaunch(suite);
}
