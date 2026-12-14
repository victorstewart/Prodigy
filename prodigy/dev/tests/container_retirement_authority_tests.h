#pragma once

// Include after the credential unit's TestBrain and TestSuite fixtures.

static ProdigyContainerRetirementIntent containerRetirementAuthorityIntent(
    uint128_t containerUUID, uint128_t machineUUID, bool acknowledged = false)
{
  ProdigyContainerRetirementIntent intent = {};
  intent.containerUUID = containerUUID;
  intent.applicationID = 73;
  intent.deploymentID = (uint64_t(intent.applicationID) << 48) | 19;
  intent.machineUUID = machineUUID;
  intent.topologyOperationID = 211;
  intent.sourceEpoch = 3;
  intent.targetEpoch = 4;
  intent.intentGeneration = 100;
  intent.killAcked = acknowledged;
  if (!acknowledged)
  {
    NeuronContainerBootstrap bootstrap = {};
    bootstrap.plan.uuid = containerUUID;
    bootstrap.plan.config.applicationID = intent.applicationID;
    bootstrap.plan.config.versionID = 19;
    bootstrap.plan.config.type = ApplicationType::stateful;
    bootstrap.plan.isStateful = true;
    bootstrap.plan.restartOnFailure = false;
    BitseryEngine::serialize(intent.bootstrap, bootstrap);
  }
  return intent;
}

static bool containerRetirementInstallJournal(
    TestBrain& brain, const ProdigyContainerRetirementJournal& journal)
{
  return prodigyStoreContainerRetirementJournalCarrier(
      brain.masterAuthorityRuntimeState.taskExecutions, journal, 1);
}

static void testContainerRetirementAuthority(TestSuite& suite)
{
  constexpr uint128_t machineUUID = uint128_t(0x730001);
  constexpr uint128_t sourceUUID = uint128_t(0x730011);
  constexpr uint128_t extraUUID = uint128_t(0x730012);

  TestBrain brain = {};
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;

  ProdigyContainerRetirementJournal current = {};
  current.intents.push_back(containerRetirementAuthorityIntent(sourceUUID, machineUUID));
  suite.expect(containerRetirementInstallJournal(brain, current),
               "container_retirement_authority_setup_journal");

  // The replicated-authority preparation path must reject a sender that
  // removes, rewinds, or rebinds a durable retirement source before persistence.
  auto rejectsIncoming = [&brain](ProdigyMasterAuthorityRuntimeState incoming) {
    Brain::PreparedMasterAuthorityRuntimeState prepared = {};
    return brain.prepareReplicatedMasterAuthorityRuntimeState(incoming, prepared) == false;
  };

  ProdigyMasterAuthorityRuntimeState removed = brain.masterAuthorityRuntimeState;
  removed.taskExecutions.erase(prodigyContainerRetirementJournalExecutionID);
  removed.generation += 1;
  suite.expect(rejectsIncoming(removed), "container_retirement_authority_rejects_journal_removal");

  ProdigyContainerRetirementJournal acked = current;
  acked.intents[0].killAcked = true;
  acked.intents[0].bootstrap.clear();
  ProdigyMasterAuthorityRuntimeState acknowledged = brain.masterAuthorityRuntimeState;
  suite.expect(prodigyStoreContainerRetirementJournalCarrier(
                   acknowledged.taskExecutions, acked, 2),
               "container_retirement_authority_ack_setup");
  acknowledged.generation += 1;
  Brain::PreparedMasterAuthorityRuntimeState prepared = {};
  const bool acceptedAck = brain.prepareReplicatedMasterAuthorityRuntimeState(acknowledged, prepared);
  suite.expect(acceptedAck, "container_retirement_authority_accepts_monotonic_ack");

  ProdigyMasterAuthorityRuntimeState futureGeneration = acknowledged;
  futureGeneration.generation += 2;
  ProdigyContainerRetirementJournal futureJournal = acked;
  auto futureIntent = containerRetirementAuthorityIntent(extraUUID, machineUUID);
  futureIntent.intentGeneration = futureGeneration.generation + 1;
  futureJournal.intents.push_back(std::move(futureIntent));
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   futureGeneration.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), futureJournal, 3),
               "container_retirement_authority_future_intent_setup");
  suite.expect(rejectsIncoming(futureGeneration),
               "container_retirement_authority_rejects_future_intent_generation");

  // Preparation has no side effects. Make the acknowledged carrier the local
  // baseline before proving that later authority input cannot roll it back.
  brain.masterAuthorityRuntimeState = acknowledged;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = acknowledged.generation;

  ProdigyMasterAuthorityRuntimeState ackReversed = acknowledged;
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   ackReversed.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), current, 3),
               "container_retirement_authority_ack_reverse_bytes_setup");
  ackReversed.generation += 1;
  suite.expect(rejectsIncoming(ackReversed), "container_retirement_authority_rejects_ack_reversal");

  ProdigyContainerRetirementJournal conflicted = acked;
  conflicted.intents[0].machineUUID += 1;
  ProdigyMasterAuthorityRuntimeState identityConflict = acknowledged;
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   identityConflict.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), conflicted, 4),
               "container_retirement_authority_identity_conflict_bytes_setup");
  identityConflict.generation += 1;
  suite.expect(rejectsIncoming(identityConflict), "container_retirement_authority_rejects_identity_conflict");

  // The remaining bootstrap/package cases use the original pending source.
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeState.taskExecutions.clear();
  suite.expect(containerRetirementInstallJournal(brain, current),
               "container_retirement_bootstrap_restores_pending_fixture");

  Machine machine = {};
  machine.uuid = machineUUID;
  Vector<String> bootstraps = {};
  NeuronContainerBootstrap restartable = {};
  restartable.plan.uuid = sourceUUID;
  restartable.plan.config.applicationID = 73;
  restartable.plan.config.versionID = 19;
  restartable.plan.config.type = ApplicationType::stateful;
  restartable.plan.isStateful = true;
  restartable.plan.restartOnFailure = true;
  String restartableBytes = {};
  BitseryEngine::serialize(restartableBytes, restartable);
  bootstraps.push_back(std::move(restartableBytes));
  const bool replaced = brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.size() == 1;
  suite.expect(replaced, "container_retirement_bootstrap_replaces_restartable_source");
  NeuronContainerBootstrap adoption = {};
  suite.expect(replaced && BitseryEngine::deserializeSafe(bootstraps[0], adoption) &&
                   adoption.plan.uuid == sourceUUID && adoption.plan.restartOnFailure == false,
               "container_retirement_bootstrap_uses_adoption_only_source");

  ProdigyContainerRetirementJournal withExtra = current;
  withExtra.intents.push_back(containerRetirementAuthorityIntent(extraUUID, machineUUID));
  suite.expect(containerRetirementInstallJournal(brain, withExtra),
               "container_retirement_bootstrap_pending_setup");
  bootstraps.clear();
  suite.expect(brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.size() == 2,
               "container_retirement_bootstrap_appends_missing_pending_source");

  ProdigyContainerRetirementJournal terminal = withExtra;
  for (auto& intent : terminal.intents)
  {
    intent.killAcked = true;
    intent.bootstrap.clear();
  }
  suite.expect(containerRetirementInstallJournal(brain, terminal),
               "container_retirement_bootstrap_terminal_setup");
  bootstraps.clear();
  suite.expect(brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.empty(),
               "container_retirement_bootstrap_excludes_terminal_source");

  BrainReplicatedContainerRuntimeState pending = {};
  pending.machineUUID = machineUUID;
  pending.plan.uuid = sourceUUID;
  pending.plan.config.applicationID = 73;
  pending.plan.config.versionID = 19;
  brain.pendingReplicatedContainerRuntimeStates[pending.plan.config.deploymentID()].push_back(pending);
  ProdigyPersistentMasterAuthorityPackage package = {};
  brain.capturePersistentMasterAuthorityPackage(package);
  suite.expect(package.containerRuntimeStates.empty(),
               "container_retirement_package_filters_pending_runtime_source");
}

static void testContainerRetirementAuthorityQuarantinesDelayedRuntime(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  constexpr uint16_t applicationID = 73;
  constexpr uint128_t machineUUID = uint128_t(0x730101);
  constexpr uint128_t sourceUUID = uint128_t(0x730111);
  constexpr uint128_t controlUUID = uint128_t(0x730112);

  TestBrain brain = {};
  Mesh mesh = {};
  brain.mesh = &mesh;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  brain.weAreMaster = false;
  brain.noMasterYet = false;
  brain.brainConfig.datacenterFragment = 1;
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;

  Machine machine = {};
  machine.uuid = machineUUID;
  machine.private4 = 0x0a730101;
  machine.fragment = 1;
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;
  machine.neuron.machine = &machine;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, applicationID);
  deployment.plan.config.versionID = 19;
  deployment.nShardGroups = 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.deploymentsByApp.insert_or_assign(applicationID, &deployment);

  auto runtimeState = [&](uint128_t containerUUID, uint16_t port) {
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = machine.uuid;
    state.machinePrivate4 = machine.private4;
    state.plan.uuid = containerUUID;
    state.plan.config = deployment.plan.config;
    state.plan.isStateful = true;
    state.plan.state = ContainerState::healthy;
    state.plan.runtimeReady = true;
    state.plan.fragment = uint8_t(containerUUID & 0xff);
    state.plan.createdAtMs = 731;
    const uint64_t service = (uint64_t(applicationID) << 48) | uint64_t(port);
    state.plan.advertisements.insert_or_assign(
        service, Advertisement(service, ContainerState::healthy, ContainerState::destroying, port));
    Subscription subscription = {};
    subscription.service = service + 0x1000000;
    subscription.nature = SubscriptionNature::all;
    subscription.startAt = ContainerState::healthy;
    subscription.stopAt = ContainerState::destroying;
    state.plan.subscriptions.insert_or_assign(subscription.service, subscription);
    return state;
  };

  const BrainReplicatedContainerRuntimeState oldHealthySource = runtimeState(sourceUUID, 19'181);
  const BrainReplicatedContainerRuntimeState unrelatedHealthyControl = runtimeState(controlUUID, 19'182);
  brain.applyReplicatedContainerRuntimeState(oldHealthySource);
  brain.applyReplicatedContainerRuntimeState(unrelatedHealthyControl);
  auto sourceIt = brain.containers.find(sourceUUID);
  auto controlIt = brain.containers.find(controlUUID);
  ContainerView *source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  ContainerView *control = controlIt != brain.containers.end() ? controlIt->second : nullptr;
  suite.expect(source != nullptr && control != nullptr &&
                   deployment.containers.contains(source) && deployment.containers.contains(control) &&
                   !source->advertisements.empty() && !control->advertisements.empty() &&
                   !source->subscriptions.empty() && source->advertisingOnPorts.contains(19'181),
               "container_retirement_runtime_ordinary_live_upserts_apply_before_authority_fence");

  ProdigyContainerRetirementJournal pendingJournal = {};
  pendingJournal.intents.push_back(containerRetirementAuthorityIntent(sourceUUID, machineUUID));
  ProdigyMasterAuthorityRuntimeState pendingAuthority = brain.masterAuthorityRuntimeState;
  pendingAuthority.generation = 101;
  suite.require(prodigyStoreContainerRetirementJournalCarrier(
                    pendingAuthority.taskExecutions, pendingJournal, 101),
                "container_retirement_runtime_pending_authority_setup");
  suite.require(brain.applyReplicatedMasterAuthorityRuntimeState(pendingAuthority, false),
                "container_retirement_runtime_pending_authority_applies");

  sourceIt = brain.containers.find(sourceUUID);
  source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  auto machineIndex = machine.containersByDeploymentID.find(deployment.plan.config.deploymentID());
  bool sourceIndexed = false;
  bool controlIndexed = false;
  if (machineIndex != machine.containersByDeploymentID.end())
  {
    for (ContainerView *indexed : machineIndex->second)
    {
      sourceIndexed = sourceIndexed || indexed == source;
      controlIndexed = controlIndexed || indexed == control;
    }
  }
  suite.expect(source != nullptr && source->state == ContainerState::destroying &&
                   source->runtimeReady == false && source->advertisements.empty() &&
                   source->subscriptions.empty() && source->advertisingOnPorts.empty() &&
                   deployment.containers.contains(source) == false &&
                   deployment.waitingOnContainers.contains(source) && sourceIndexed == false &&
                   controlIndexed && deployment.containers.contains(control) &&
                   !control->advertisements.empty() && control->advertisingOnPorts.contains(19'182),
               "container_retirement_runtime_pending_authority_quarantines_only_source_and_preserves_lifetime");

  ProdigyContainerRetirementJournal terminalJournal = pendingJournal;
  terminalJournal.intents[0].killAcked = true;
  terminalJournal.intents[0].bootstrap.clear();
  ProdigyMasterAuthorityRuntimeState terminalAuthority = brain.masterAuthorityRuntimeState;
  terminalAuthority.generation = 102;
  suite.require(prodigyStoreContainerRetirementJournalCarrier(
                    terminalAuthority.taskExecutions, terminalJournal, 102),
                "container_retirement_runtime_terminal_authority_setup");
  suite.require(brain.applyReplicatedMasterAuthorityRuntimeState(terminalAuthority, false),
                "container_retirement_runtime_terminal_authority_applies");

  brain.applyReplicatedContainerRuntimeState(oldHealthySource);
  sourceIt = brain.containers.find(sourceUUID);
  source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  suite.expect(source != nullptr && source->state == ContainerState::destroying &&
                   deployment.containers.contains(source) == false &&
                   source->advertisements.empty() && control != nullptr &&
                   deployment.containers.contains(control),
               "container_retirement_runtime_delayed_healthy_source_cannot_resurrect_after_terminal_authority");

  ProdigyPersistentMasterAuthorityPackage package = {};
  brain.capturePersistentMasterAuthorityPackage(package);
  bool capturedSource = false;
  for (const BrainReplicatedContainerRuntimeState& state : package.containerRuntimeStates)
  {
    capturedSource = capturedSource || state.plan.uuid == sourceUUID;
  }
  TestBrain restored = {};
  thisBrain = &restored;
  suite.expect(capturedSource == false && restored.applyPersistentMasterAuthorityPackage(package),
               "container_retirement_runtime_terminal_package_excludes_source_before_cold_restore");
  Machine restoredMachine = {};
  restoredMachine.uuid = machine.uuid;
  restoredMachine.private4 = machine.private4;
  restoredMachine.fragment = machine.fragment;
  restoredMachine.state = MachineState::healthy;
  restoredMachine.runtimeReady = true;
  restoredMachine.neuron.machine = &restoredMachine;
  ApplicationDeployment restoredDeployment = {};
  restoredDeployment.plan = deployment.plan;
  restoredDeployment.nShardGroups = 1;
  restored.machines.insert(&restoredMachine);
  restored.machinesByUUID.insert_or_assign(restoredMachine.uuid, &restoredMachine);
  restored.deployments.insert_or_assign(restoredDeployment.plan.config.deploymentID(), &restoredDeployment);
  restored.deploymentsByApp.insert_or_assign(applicationID, &restoredDeployment);
  restored.applyReplicatedContainerRuntimeState(oldHealthySource);
  suite.expect(restored.containers.contains(sourceUUID) == false,
               "container_retirement_runtime_cold_restored_terminal_journal_rejects_delayed_source");

  restored.deploymentsByApp.erase(applicationID);
  restored.deployments.erase(restoredDeployment.plan.config.deploymentID());
  restored.machinesByUUID.erase(restoredMachine.uuid);
  restored.machines.erase(&restoredMachine);
  thisBrain = &brain;
  if (source != nullptr)
  {
    deployment.waitingOnContainers.erase(source);
    brain.containers.erase(sourceUUID);
    delete source;
  }
  if (control != nullptr)
  {
    mesh.stopAllSubscriptions(control);
    mesh.stopAllAdvertisments(control);
    deployment.containers.erase(control);
    machine.removeContainerIndexEntry(control->deploymentID, control);
    brain.containers.erase(controlUUID);
    delete control;
  }
  brain.deploymentsByApp.erase(applicationID);
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  brain.mesh = nullptr;
  thisBrain = previousBrain;
}

static void testContainerRetirementDurability(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  ScopedSocketPair sockets = {};
  if (!suite.require(sockets.create(suite, "retirement_terminal_socket"), "retirement_terminal_socket_ready")) return;
  TestNeuron local = {};
  local.uuid = 0x730001;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine member = {};
  member.uuid = local.uuid;
  member.isBrain = true;
  brain.authoritativeTopology.machines.push_back(member);
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;
  Machine machine = {};
  machine.uuid = local.uuid;
  machine.neuron.machine = &machine;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = sockets.adoptLeftIntoFixedFileSlot();
  machine.neuron.connected = true;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  brain.neurons.insert(&machine.neuron);
  ProdigyContainerRetirementJournal journal = {};
  journal.intents.push_back(containerRetirementAuthorityIntent(0x730011, machine.uuid));
  suite.expect(containerRetirementInstallJournal(brain, journal), "retirement_terminal_pending_intent");
  suite.expect(brain.containerRetirementAuthorityAcknowledged(), "retirement_terminal_single_commissioned_owner");
  NeuronView impostor = {};
  impostor.machine = &machine;
  suite.expect(!brain.noteContainerRetirementTerminal(0x730011, &impostor), "retirement_terminal_rejects_noncurrent_stream");
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, 73);
  deployment.plan.config.versionID = 19;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  ContainerView *waiting = new ContainerView();
  waiting->uuid = 0x730011;
  waiting->deploymentID = deployment.plan.config.deploymentID();
  waiting->applicationID = 73;
  waiting->machine = &machine;
  waiting->state = ContainerState::destroying;
  waiting->destructionWaiterDeploymentID = waiting->deploymentID;
  deployment.waitingOnContainers.insert_or_assign(waiting, ContainerState::destroyed);
  suite.expect(brain.noteContainerRetirementTerminal(0x730011, &machine.neuron) &&
                   brain.pendingRuntimePersistence.size() == 1 && !brain.masterAuthorityRuntimeStateDurable,
               "retirement_terminal_waits_for_authority_receipt");
  suite.expect(!brain.reconcileContainerRetirements(), "retirement_terminal_held_receipt_cannot_complete");
  suite.expect(deployment.waitingOnContainers.size() == 1, "retirement_terminal_retains_waiter_before_receipt");
  brain.finishRuntimePersistence(false);
  suite.expect(!brain.reconcileContainerRetirements(), "retirement_terminal_failed_receipt_cannot_complete");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1, "retirement_terminal_existing_owner_retries_persistence");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.reconcileContainerRetirements() &&
                   brain.statefulTopologyRetirementSettled(journal.intents[0].deploymentID, 211),
               "retirement_terminal_durable_receipt_allows_completion");
  suite.expect(deployment.waitingOnContainers.empty(), "retirement_terminal_completes_waiter_without_global_index");
  if (!deployment.waitingOnContainers.empty()) { deployment.waitingOnContainers.clear(); delete waiting; }
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.neurons.erase(&machine.neuron);
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  thisNeuron = previousNeuron;
  thisBrain = previousBrain;
}

static void testContainerRetirementPreKill(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x730101;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine member = {};
  member.uuid = local.uuid;
  member.isBrain = true;
  brain.authoritativeTopology.machines.push_back(member);
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;
  Machine machine = {};
  machine.uuid = local.uuid;
  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, 73);
  deployment.plan.config.versionID = 19;
  deployment.nShardGroups = 1;
  deployment.statefulWorkerTopologyUpgradePending = true;
  deployment.statefulWorkerTopologyUpgradePhase = StatefulWorkerTopologyUpgradePhase::blueDraining;
  deployment.statefulWorkerTopologyUpgradeOperationID = 211;
  deployment.statefulWorkerTopologyUpgradeSourceEpoch = 3;
  deployment.statefulWorkerTopologyUpgradeTargetEpoch = 4;
  deployment.statefulWorkerTopologyUpgradeSourceWorkerCount = 1;
  deployment.statefulWorkerTopologyUpgradeTargetWorkerCount = 2;
  deployment.statefulWorkerTopologyLockedShardGroups.insert(0);
  ContainerView source = {};
  configureStatefulTopologySourceContainer(source, deployment,
      StatefulMeshRoles::forShardGroup(deployment.plan.stateful, 73, 0), 0, uint128_t(0x730111));
  source.machine = &machine;
  source.fragment = 1;
  deployment.containers.insert(&source);
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.containers.insert_or_assign(source.uuid, &source);
  brain.holdRuntimePersistence = true;
  suite.expect(!brain.prepareStatefulTopologyRetirement(&deployment) &&
                   brain.pendingRuntimePersistence.size() == 1 && source.state == ContainerState::healthy &&
                   machine.neuron.wBuffer.empty(),
               "retirement_pre_kill_persists_intent_without_mutating_source");
  brain.finishRuntimePersistence(false);
  suite.expect(!brain.prepareStatefulTopologyRetirement(&deployment) && machine.neuron.wBuffer.empty(),
               "retirement_pre_kill_failed_persistence_blocks_destruction");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  brain.finishRuntimePersistence(true);
  suite.expect(brain.prepareStatefulTopologyRetirement(&deployment),
               "retirement_pre_kill_durable_authority_admits_exact_sources");
  ProdigyContainerRetirementJournal journal = {};
  const bool decoded = brain.decodeContainerRetirementJournal(brain.masterAuthorityRuntimeState, journal);
  suite.expect(decoded && journal.intents.size() == 1 && journal.intents[0].containerUUID == source.uuid &&
                   journal.intents[0].machineUUID == machine.uuid && !journal.intents[0].killAcked,
               "retirement_pre_kill_captures_exact_source_and_machine");
  deployment.statefulWorkerTopologyUpgradePhaseChangedAtMs = 1000;
  suite.expect(brain.statefulTopologyRetirementStarted(deployment.plan.config.deploymentID(), 211) &&
                   !deployment.statefulWorkerTopologyUpgradeRollbackEligibleAt(1001),
               "retirement_pre_kill_intent_permanently_fences_clock_rollback");
  deployment.containers.erase(&source);
  brain.containers.erase(source.uuid);
  brain.deployments.erase(deployment.plan.config.deploymentID());
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}

// A stateless replacement keeps its predecessor's TCP portal until the
// successor's exact listener is routed. Minimal single-portal stateless plan.
static DeploymentPlan replacementTCPRetirementPlan(uint16_t applicationID, uint16_t versionID = 1)
{
  DeploymentPlan plan = {};
  seedDeployRequestPlan(plan, applicationID);
  plan.config.type = ApplicationType::stateless;
  plan.config.versionID = versionID;
  plan.isStateful = false;
  plan.useHostNetworkNamespace = false;
  plan.moveConstructively = false;
  plan.requiresDatacenterUniqueTag = false;
  plan.canaryCount = 0;
  plan.stateless.nBase = 1;
  plan.advertisements.clear();
  plan.subscriptions.clear();
  plan.whiteholes.clear();
  plan.wormholes.clear();
  Wormhole endpoint = {};
  endpoint.name.assign("replacement"_ctv);
  endpoint.source = ExternalAddressSource::registeredRoutablePrefix;
  endpoint.routablePrefixUUID = uint128_t(0x7a110001);
  endpoint.layer4 = IPPROTO_TCP;
  endpoint.externalPort = 443;
  endpoint.containerPort = 8443;
  plan.wormholes.push_back(std::move(endpoint));
  return plan;
}

static void testReplacementTCPRetirementDesiredContract(TestSuite& suite)
{
  DeploymentPlan plan = replacementTCPRetirementPlan(6);
  plan.wormholes[0].externalAddress = IPAddress("2001:db8::71", true);
  plan.wormholes[0].deliveryAddress = plan.wormholes[0].externalAddress;
  SwitchboardWormholeDesiredState desired = {};
  desired.wormholes = plan.wormholes;
  desired.retirement = SwitchboardWormholeRetirement::drain;
  desired.replacementSourceUUID = uint128_t(0x7101);
  desired.replacementSuccessorDeploymentID = (uint64_t(62'710) << 48) | 6;
  desired.replacementWaiterDeploymentID = (uint64_t(62'711) << 48) | 7;
  String encoded = {};
  SwitchboardWormholeDesiredState decoded = {};
  suite.expect(prodigyWormholeDesiredStateValid(desired) &&
                   prodigyEncodeWormholeDesiredState(desired, encoded) &&
                   prodigyDecodeWormholeDesiredState(encoded, decoded) &&
                   decoded.retirement == SwitchboardWormholeRetirement::drain &&
                   decoded.replacementSourceUUID == desired.replacementSourceUUID &&
                   decoded.replacementSuccessorDeploymentID == desired.replacementSuccessorDeploymentID &&
                   decoded.replacementWaiterDeploymentID == desired.replacementWaiterDeploymentID,
               "replacement_drain_marker_roundtrip_binds_exact_source_successor_and_waiter");
  decoded.replacementSuccessorDeploymentID = 0;
  suite.expect(!prodigyWormholeDesiredStateValid(decoded),
               "replacement_drain_marker_rejects_missing_successor_before_router_ack");
  decoded = desired;
  decoded.wormholes.clear();
  suite.expect(!prodigyWormholeDesiredStateValid(decoded),
               "replacement_drain_marker_rejects_empty_coverage_before_source_stop");
}

// Every application drains the same way: the decision reads only the
// container's shape. 62'714 is an arbitrary non-Nametag application.
static constexpr uint16_t replacementTCPDrainApplicationID = 62'714;

static void testReplacementTCPDrainAppliesToEveryApplication(TestSuite& suite)
{
  ApplicationDeployment owner = {}, successor = {};
  owner.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  successor.previous = &owner;
  ContainerView source = {};
  source.applicationID = replacementTCPDrainApplicationID;
  source.wormholes = owner.plan.wormholes;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_applies_to_a_non_nametag_stateless_replacement");
  for (uint16_t applicationID : {uint16_t(6), uint16_t(7), uint16_t(41'001)})
  {
    source.applicationID = applicationID;
    owner.plan.config.applicationID = applicationID;
    suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
                 "tcp_drain_decision_is_independent_of_application_id");
  }
  // One retirement marker for every protocol: a UDP-only source drains too.
  source.wormholes[0].layer4 = IPPROTO_UDP;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "drain_applies_to_a_udp_only_stateless_replacement");
  source.wormholes[0].layer4 = IPPROTO_ICMPV6;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "drain_skips_a_container_without_a_tcp_or_udp_wormhole");
  source.wormholes.clear();
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_skips_a_container_without_wormholes");
  source.wormholes = owner.plan.wormholes;
  suite.expect(ApplicationDeployment::plannedStopSuccessorDeploymentID(owner) == successor.plan.config.deploymentID(),
               "rolling_update_drains_behind_the_next_version");
  owner.next = nullptr;
  owner.state = DeploymentState::running;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source) &&
                   ApplicationDeployment::plannedStopSuccessorDeploymentID(owner) == owner.plan.config.deploymentID(),
               "planned_stop_without_a_new_version_drains_behind_its_own_deployment");
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  owner.plan.config.type = ApplicationType::stateful;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_never_applies_to_stateful_members");
  owner.next = successor.previous = nullptr;
}

static void testReplacementTCPRetirementSuccessor(TestSuite& suite)
{
  ScopedAsyncMothershipRing ring = {};
  StreamingTestBrain brain = {};
  ApplicationDeployment owner = {}, successor = {};
  owner.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  successor.previous = &owner;
  Machine machine = {};
  machine.neuron.machine = &machine;
  machine.neuron.connected = true;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 2;
  ContainerView source = {}, member = {};
  source.machine = member.machine = &machine;
  source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
  source.deploymentID = owner.plan.config.deploymentID();
  member.deploymentID = successor.plan.config.deploymentID();
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
  owner.plan.wormholes[0].externalAddress = IPAddress("198.18.0.2", false);
  source.wormholes = member.wormholes = owner.plan.wormholes;
  owner.containers.insert(&source);
  successor.containers.insert(&member);
  brain.deployments.emplace(source.deploymentID, &owner);
  brain.deployments.emplace(member.deploymentID, &successor);
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_before_successor_ready");
  member.state = ContainerState::healthy;
  member.runtimeReady = true;
  // Its routes are applied: a published revision with nothing pending.
  member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
  suite.expect(brain.replacementTCPHasSuccessor(&source), "tcp_retirement_accepts_healthy_matching_listener");
  member.wormholeRuntimePendingMachines.insert(1);
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_waits_for_successor_routing_ack");
  member.wormholeRuntimePendingMachines.clear();
  ++member.wormholes[0].externalPort;
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_rejects_successor_missing_exact_portal");
  --member.wormholes[0].externalPort;
  machine.neuron.connected = false;
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_when_successor_disconnected");
  machine.neuron.connected = true;
  source.wormholes.clear();
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_after_listener_loss");
  brain.deployments.clear();
  owner.containers.clear();
  successor.containers.clear();
  owner.next = successor.previous = nullptr;
  machine.neuron.fslot = -1;
}

static bool replacementTCPStopQueuedForTest(Machine& machine, uint128_t sourceUUID)
{
  bool found = false;
  forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
    if (NeuronTopic(queued->topic) != NeuronTopic::stopDrainedReplacement) return;
    uint8_t *args = queued->args;
    uint128_t uuid = 0;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    found = found || uuid == sourceUUID;
  });
  return found;
}

// A router that never confirms a drain's withdrawal must not hold the rollout
// forever, and no live router may still admit new flows to the source when it
// is stopped.
static bool drainReportHas(const String& report, std::string_view needle)
{
  return std::string_view(reinterpret_cast<const char *>(report.data()), report.size()).find(needle) != std::string_view::npos;
}

static bool drainReportHasText(const String& report, const String& needle)
{
  return drainReportHas(report, std::string_view(reinterpret_cast<const char *>(needle.data()), needle.size()));
}

// A draining source, its covering successor, and one other router.
struct ReplacementDrainFixture
{
  TransportCredentialCohortTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  NeuronBase *previousNeuron = nullptr;
  BrainBase *previousBrain = nullptr;
  ScopedFreshRing ring = {};
  Machine owner = {}, router = {};
  ApplicationDeployment retiring = {}, successor = {};
  // A completed destruction deletes the source's view, as in production.
  ContainerView *sourceView = new ContainerView();
  ContainerView& source = *sourceView;
  ContainerView member = {};
  uint128_t sourceUUID = uint128_t(0x5B21);

  explicit ReplacementDrainFixture(uint8_t layer4)
  {
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.ignited = true;
    brain.nBrains = 1;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.brainConfig.datacenterFragment = 1;
    brain.captureNeuronControlRenewals = true;
    self.uuid = uint128_t(0x5B10);
    previousNeuron = thisNeuron;
    thisNeuron = &self;
    ClusterMachine selfMember = {};
    selfMember.uuid = self.uuid;
    selfMember.isBrain = true;
    brain.authoritativeTopology.machines.push_back(selfMember);
    previousBrain = thisBrain;
    thisBrain = &brain;
    owner.uuid = uint128_t(0x5B11);
    owner.fragment = 0x5B1u;
    router.uuid = uint128_t(0x5B12);
    router.fragment = 0x5B2u;
    uint16_t slot = 44;
    for (Machine *machine : {&owner, &router})
    {
      machine->state = MachineState::healthy;
      machine->runtimeReady = true;
      machine->neuron.machine = machine;
      machine->neuron.connected = true;
      machine->neuron.isFixedFile = true;
      machine->neuron.fslot = slot++;
      machine->neuron.pendingSend = true;
      brain.machines.insert(machine);
      brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    }
    owner.neuron.ioGeneration = 31;
    router.neuron.ioGeneration = 41;
    retiring.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
    successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
    retiring.plan.wormholes[0].externalAddress = IPAddress("198.18.0.3", false);
    retiring.plan.wormholes[0].layer4 = layer4;
    successor.plan.wormholes = retiring.plan.wormholes;
    retiring.state = DeploymentState::decommissioning;
    retiring.next = &successor;
    successor.previous = &retiring;
    source.uuid = uint128_t(0x5B21);
    member.uuid = uint128_t(0x5B22);
    source.machine = member.machine = &owner;
    source.fragment = 9;
    member.fragment = 10;
    source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
    source.deploymentID = retiring.plan.config.deploymentID();
    member.deploymentID = successor.plan.config.deploymentID();
    source.state = member.state = ContainerState::healthy;
    member.runtimeReady = true;
    source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
    source.wormholes = member.wormholes = retiring.plan.wormholes;
    member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
    retiring.containers.insert(&source);
    successor.containers.insert(&member);
    brain.deployments.emplace(source.deploymentID, &retiring);
    brain.deployments.emplace(member.deploymentID, &successor);
    brain.containers.insert_or_assign(source.uuid, &source);
    brain.containers.insert_or_assign(member.uuid, &member);
  }

  ~ReplacementDrainFixture()
  {
    if (!sourceDestroyed()) delete sourceView;
    brain.deployments.clear();
    brain.containers.clear();
    brain.machines.clear();
    brain.machinesByUUID.clear();
    brain.pendingReplacementTCPRetirements.clear();
    brain.replacementSuccessorWaits.clear();
    retiring.containers.clear();
    successor.containers.clear();
    retiring.next = successor.previous = nullptr;
    owner.neuron.fslot = router.neuron.fslot = -1;
    owner.neuron.connected = router.neuron.connected = false;
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
  }

  bool sourceDestroyed() const
  {
    return !brain.containers.contains(sourceUUID);
  }

  void clearQueues()
  {
    owner.neuron.wBuffer.clear();
    router.neuron.wBuffer.clear();
  }

  void receipt(Machine& machine, SwitchboardWormholeOperationStatus status)
  {
    source.wormholeRuntimePendingMachines.insert(machine.fragment);
    source.wormholeRuntimeFailedMachines.erase(machine.fragment);
    source.wormholeRuntimePendingIOGenerations.insert_or_assign(machine.fragment, machine.neuron.ioGeneration);
    String inbound = {};
    brain.neuronHandler(&machine.neuron, buildNeuronSwitchboardWormholeAcknowledgement(
        inbound, source.generateContainerID(), source.wormholeRuntimeRevision, status, machine.neuron.ioGeneration));
  }

  void confirmEveryRouter()
  {
    receipt(owner, SwitchboardWormholeOperationStatus::applied);
    receipt(router, SwitchboardWormholeOperationStatus::applied);
  }

  // The retirement action of the last route publication queued to a machine
  // for the source; none when it published an ordinary state or nothing.
  bool lastPublication(Machine& machine, SwitchboardWormholeRetirement& action)
  {
    bool found = false;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
      if (NeuronTopic(queued->topic) != NeuronTopic::openSwitchboardWormholes) return;
      String serialized = {};
      uint8_t *args = queued->args;
      Message::extractToStringView(args, serialized);
      SwitchboardWormholeOperation operation = {};
      SwitchboardWormholeDesiredState desired = {};
      if (!BitseryEngine::deserializeSafe(serialized, operation) ||
          operation.containerID != source.generateContainerID() ||
          !prodigyDecodeWormholeDesiredState(operation.desired, desired)) return;
      found = true;
      action = desired.retirement;
    });
    return found;
  }

  bool queued(NeuronTopic topic)
  {
    bool found = false;
    forEachMessageInBuffer(owner.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != topic) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      found = found || uuid == sourceUUID;
    });
    return found;
  }

  void deliverStopReceipt()
  {
    String inbound = {};
    const uint64_t deploymentID = source.deploymentID;
    const uint32_t containerID = source.generateContainerID();
    brain.neuronHandler(&owner.neuron, buildNeuronMessage(inbound, NeuronTopic::stopDrainedReplacement, sourceUUID,
        deploymentID, containerID, member.deploymentID, uint8_t(1)));
  }

  // Drain published and confirmed by every router, stop not yet sent.
  void drainConfirmed()
  {
    brain.sendNeuronOpenSwitchboardWormholes(&source, source.wormholes);
    confirmEveryRouter();
    clearQueues();
  }
};

// One retirement marker for every protocol: a UDP-only source drains behind
// its successor and is stopped only after every router withdrew it.
static void testReplacementDrainCoversUDPOnlySource(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  suite.require(fixture.brain.replacementTCPHasSuccessor(&fixture.source),
                "udp_drain_fixture_has_a_covering_successor");
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&fixture.source, fixture.source.wormholes);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::drain,
               "udp_only_source_publishes_the_drain_marker_to_every_router");
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.clearQueues();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(!fixture.queued(NeuronTopic::stopDrainedReplacement),
               "udp_only_source_is_held_until_every_router_withdrew_it");
  fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "udp_only_source_is_stopped_through_the_drain_not_killed");
  fixture.deliverStopReceipt();
  suite.expect(fixture.sourceDestroyed() &&
                   !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID),
               "udp_only_drain_receipt_completes_the_stop_and_leaves_no_drain_set");
}

// Successor lost mid-drain: the source is restored, nothing is killed, and
// it drains again once a successor covers it.
static void testReplacementDrainRestoresOnSuccessorLoss(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.source.replacementRestoring &&
                   fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::restore &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "successor_lost_mid_drain_publishes_the_restore_marker");
  fixture.clearQueues();
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain != 0 && fixture.source.replacementRestoring,
               "restore_waits_for_every_router");
  fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain == 0 && !fixture.source.replacementRestoring &&
                   fixture.source.replacementAwaitingSuccessor == fixture.member.deploymentID &&
                   fixture.brain.replacementSuccessorWaits.contains(fixture.source.uuid) &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "successor_lost_mid_drain_restores_the_source_and_nothing_is_killed");
  fixture.brain.driveRestoredReplacement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain == 0 && fixture.source.replacementAwaitingSuccessor != 0,
               "restored_source_keeps_serving_without_a_successor");
  fixture.member.state = ContainerState::healthy;
  fixture.brain.driveRestoredReplacement(&fixture.source);
  action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.source.replacementTCPDrain == fixture.member.deploymentID &&
                   fixture.source.replacementAwaitingSuccessor == 0 &&
                   !fixture.brain.replacementSuccessorWaits.contains(fixture.source.uuid) &&
                   fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::drain,
               "restored_source_drains_again_once_a_successor_covers_it");
}

// A restore racing the stop: once the stop was sent the source leaves on the
// stop path. Nothing is restored, so no target can return for it.
static void testReplacementDrainRestoreRacingStop(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.require(fixture.source.replacementTCPStopSent, "restore_race_fixture_sent_the_stop");
  fixture.clearQueues();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(!fixture.source.replacementRestoring && !fixture.lastPublication(fixture.router, action) &&
                   !fixture.lastPublication(fixture.owner, action),
               "successor_lost_after_the_stop_publishes_no_restore");
  fixture.deliverStopReceipt();
  suite.expect(fixture.sourceDestroyed() &&
                   !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID) &&
                   !fixture.brain.replacementSuccessorWaits.contains(fixture.sourceUUID),
               "restore_racing_the_stop_completes_on_the_stop_path_with_nothing_draining");
}

// A restore that a router never confirms ends at the bound on the immediate
// stop path, and names that router.
static void testReplacementDrainUnconfirmedRestoreEndsAtBound(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.clearQueues();
  fixture.source.replacementTCPDrainStartedAtMs = Time::msSinceBoot() - Brain::replacementDrainHardEndMs - 1;
  fixture.brain.spinApplicationProgressMessages.clear();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  String routerName = {};
  routerName.snprintf<" {itoa}"_ctv>(uint64_t(fixture.router.fragment));
  suite.expect(fixture.queued(NeuronTopic::killContainer) && fixture.source.replacementTCPDrain == 0 &&
                   !fixture.source.replacementRestoring &&
                   fixture.brain.spinApplicationProgressMessages.size() == 1 &&
                   drainReportHas(fixture.brain.spinApplicationProgressMessages[0], std::string_view("restore unconfirmed")) &&
                   drainReportHasText(fixture.brain.spinApplicationProgressMessages[0], routerName),
               "unconfirmed_restore_stops_immediately_at_the_bound_and_names_the_router");
}

// A Brain takeover mid-drain: the new master rebuilds the drain, or the
// restore, from the replicated marker and finishes it within the bound.
static void testReplacementDrainSurvivesTakeover(TestSuite& suite)
{
  for (bool restoring : {false, true})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    fixture.drainConfirmed();
    if (restoring)
    {
      fixture.member.state = ContainerState::crashedRestarting;
      fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    }
    BrainReplicatedContainerRuntimeState state = {};
    state.plan.uuid = fixture.source.uuid;
    state.plan.config = fixture.retiring.plan.config;
    state.plan.fragment = fixture.source.fragment;
    state.plan.wormholes = fixture.source.wormholes;
    state.machineUUID = fixture.owner.uuid;
    state.wormholeRuntimeDesired = fixture.source.wormholeRuntimeDesired;
    state.wormholeRuntimeRevision = fixture.source.wormholeRuntimeRevision;
    // The promoted master holds only replicated state.
    fixture.source.replacementTCPDrain = 0;
    fixture.source.replacementRestoring = false;
    fixture.source.destructionWaiterDeploymentID = 0;
    fixture.source.replacementTCPRouterAcks.clear();
    fixture.brain.pendingReplacementTCPRetirements.clear();
    fixture.clearQueues();
    const auto applied = fixture.brain.applyReplicatedContainerRuntimeStateNow(state);
    suite.expect(applied == Brain::ReplicatedContainerRuntimeStateApplyResult::applied &&
                     fixture.source.replacementTCPDrain == fixture.member.deploymentID &&
                     fixture.source.replacementRestoring == restoring &&
                     fixture.source.destructionWaiterDeploymentID == fixture.member.deploymentID &&
                     fixture.brain.pendingReplacementTCPRetirements.contains(fixture.source.uuid),
                 restoring ? "takeover_rebuilds_a_restore_from_the_replicated_marker"
                           : "takeover_rebuilds_a_drain_from_the_replicated_marker");
    // The new master republishes the replicated marker on every router's
    // current stream; the routers confirm and their frames are delivered.
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    fixture.confirmEveryRouter();
    fixture.clearQueues();
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    if (restoring)
      suite.expect(fixture.source.replacementTCPDrain == 0 && !fixture.source.replacementRestoring &&
                       fixture.source.replacementAwaitingSuccessor == fixture.member.deploymentID &&
                       !fixture.queued(NeuronTopic::killContainer),
                   "takeover_mid_restore_finishes_the_restore_and_clears_the_drain");
    else
    {
      suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement),
                   "takeover_mid_drain_finishes_the_drain");
      fixture.deliverStopReceipt();
      suite.expect(fixture.sourceDestroyed() &&
                       !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID),
                   "takeover_mid_drain_completes_the_stop_and_leaves_no_drain_set");
    }
  }
}

// (d) Every planned stop drains behind a member of the same endpoints: for
// scale-in, compaction relocation, a planned machine drain or a canary
// rollback that member belongs to the source's own deployment. A planned
// stop never drains the last such member.
static void testPlannedStopDrainsBehindOwnDeployment(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.retiring.next = nullptr;
  fixture.successor.previous = nullptr;
  fixture.retiring.state = DeploymentState::running;
  fixture.successor.containers.erase(&fixture.member);
  fixture.member.deploymentID = fixture.source.deploymentID;
  fixture.retiring.containers.insert(&fixture.member);
  fixture.source.destructionWaiterDeploymentID = fixture.source.deploymentID;
  fixture.source.replacementTCPDrain = 0;
  suite.expect(ApplicationDeployment::choosePlannedStopDrain(&fixture.retiring, &fixture.source) &&
                   fixture.source.replacementTCPDrain == fixture.source.deploymentID &&
                   fixture.brain.plannedStopDrains == 1 && fixture.brain.plannedStopsWithoutDrain == 0,
               "scale_in_drains_behind_a_healthy_member_of_its_own_deployment");
  fixture.member.state = ContainerState::aboutToDestroy;
  suite.expect(!ApplicationDeployment::choosePlannedStopDrain(&fixture.retiring, &fixture.source) &&
                   fixture.source.replacementTCPDrain == 0 &&
                   fixture.brain.plannedStopDrains == 1 && fixture.brain.plannedStopsWithoutDrain == 1,
               "planned_stop_never_drains_the_last_member_of_its_endpoints_and_counts_the_immediate_stop");
  fixture.member.state = ContainerState::healthy;
  fixture.source.replacementTCPDrain = fixture.source.deploymentID;
  fixture.member.replacementTCPDrain = fixture.source.deploymentID;
  suite.expect(!fixture.brain.replacementTCPHasSuccessor(&fixture.source),
               "a_draining_member_is_never_a_successor");
  fixture.member.replacementTCPDrain = 0;
  fixture.retiring.containers.erase(&fixture.member);
  suite.expect(!fixture.brain.replacementTCPHasSuccessor(&fixture.source),
               "a_source_never_succeeds_itself");
  fixture.retiring.containers.insert(&fixture.member);
  fixture.retiring.state = DeploymentState::decommissioning;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(fixture.retiring, fixture.source),
               "removing_the_whole_deployment_never_drains");
  fixture.retiring.state = DeploymentState::running;
  fixture.drainConfirmed();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "scale_in_stops_the_source_through_the_drain");
  fixture.retiring.containers.erase(&fixture.member);
  fixture.successor.containers.insert(&fixture.member);
}

// A scale-in drain whose deployment is then removed stops the source at
// once instead of restoring it: nothing will succeed it.
static void testPlannedStopDrainEndsWhenDeploymentIsRemoved(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.retiring.next = nullptr;
  fixture.successor.previous = nullptr;
  fixture.retiring.state = DeploymentState::running;
  fixture.successor.containers.erase(&fixture.member);
  fixture.member.deploymentID = fixture.source.deploymentID;
  fixture.retiring.containers.insert(&fixture.member);
  fixture.source.replacementTCPDrain = fixture.source.destructionWaiterDeploymentID = fixture.source.deploymentID;
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&fixture.source, fixture.source.wormholes);
  fixture.clearQueues();
  fixture.retiring.state = DeploymentState::decommissioning;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.queued(NeuronTopic::killContainer) && !fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                   !(fixture.lastPublication(fixture.owner, action) && action == SwitchboardWormholeRetirement::restore),
               "deployment_removed_mid_drain_stops_the_source_without_a_restore");
  fixture.retiring.containers.erase(&fixture.member);
  fixture.successor.containers.insert(&fixture.member);
}

static void testReplacementTCPDrainBoundsRouterWithdrawal(TestSuite& suite)
{
  TransportCredentialCohortTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.ignited = true;
  brain.nBrains = 1;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.brainConfig.datacenterFragment = 1;
  brain.captureNeuronControlRenewals = true;
  TestNeuron self = {};
  self.uuid = uint128_t(0x5A10);
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  ClusterMachine selfMember = {};
  selfMember.uuid = self.uuid;
  selfMember.isBrain = true;
  brain.authoritativeTopology.machines.push_back(selfMember);
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  suite.require(brain.isActiveMaster() && brain.containerRetirementAuthorityAcknowledged(),
                "drain_router_bound_fixture_has_current_authority");

  ScopedFreshRing ring = {};
  Machine owner = {}, router = {};
  owner.uuid = uint128_t(0x5A11);
  owner.fragment = 0x5A1u;
  router.uuid = uint128_t(0x5A12);
  router.fragment = 0x5A2u;
  uint16_t slot = 40;
  for (Machine *machine : {&owner, &router})
  {
    machine->state = MachineState::healthy;
    machine->runtimeReady = true;
    machine->neuron.machine = machine;
    machine->neuron.connected = true;
    machine->neuron.isFixedFile = true;
    machine->neuron.fslot = slot++;
    // Keep frames in wBuffer; the fake fixed-file slots never see I/O.
    machine->neuron.pendingSend = true;
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
  }
  owner.neuron.ioGeneration = 11;
  router.neuron.ioGeneration = 21;

  ApplicationDeployment retiring = {}, successor = {};
  retiring.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  retiring.plan.wormholes[0].externalAddress = IPAddress("198.18.0.2", false);
  successor.plan.wormholes = retiring.plan.wormholes;
  retiring.state = DeploymentState::decommissioning;
  retiring.next = &successor;
  successor.previous = &retiring;
  ContainerView source = {}, member = {};
  source.uuid = uint128_t(0x5A21);
  member.uuid = uint128_t(0x5A22);
  source.machine = member.machine = &owner;
  source.fragment = 7;
  member.fragment = 8;
  source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
  source.deploymentID = retiring.plan.config.deploymentID();
  member.deploymentID = successor.plan.config.deploymentID();
  source.state = member.state = ContainerState::healthy;
  member.runtimeReady = true;
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
  source.wormholes = member.wormholes = retiring.plan.wormholes;
  source.wormholeRuntimeRevision.assign("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"_ctv);
  member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
  retiring.containers.insert(&source);
  successor.containers.insert(&member);
  brain.deployments.emplace(source.deploymentID, &retiring);
  brain.deployments.emplace(member.deploymentID, &successor);
  brain.containers.insert_or_assign(source.uuid, &source);
  brain.containers.insert_or_assign(member.uuid, &member);
  suite.require(brain.replacementTCPHasSuccessor(&source), "drain_router_bound_fixture_has_a_covering_successor");

  const auto deliverReceipt = [&](SwitchboardWormholeOperationStatus status) {
    source.wormholeRuntimePendingMachines.insert(router.fragment);
    source.wormholeRuntimeFailedMachines.erase(router.fragment);
    source.wormholeRuntimePendingIOGenerations.insert_or_assign(router.fragment, router.neuron.ioGeneration);
    String inbound = {};
    brain.neuronHandler(&router.neuron, buildNeuronSwitchboardWormholeAcknowledgement(
        inbound, source.generateContainerID(), source.wormholeRuntimeRevision, status, router.neuron.ioGeneration));
  };
  const auto resetStop = [&] {
    owner.neuron.wBuffer.clear();
    source.replacementTCPStopSent = false;
  };

  // The owner withdrew; the live router rejected the withdrawal on its
  // current stream, which leaves its earlier, admitting state in place.
  source.replacementTCPRouterAcks.insert_or_assign(owner.fragment, owner.neuron.ioGeneration);
  source.replacementTCPDrainStartedAtMs = Time::msSinceBoot() - 1'000;
  deliverReceipt(SwitchboardWormholeOperationStatus::rejected);
  suite.expect(!source.replacementTCPRouterAcks.contains(router.fragment) &&
                   source.wormholeRuntimeFailedMachines.contains(router.fragment),
               "drain_does_not_count_a_rejection_on_an_unrenewed_stream_as_withdrawn");
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid) && brain.renewedNeuronControlFragments.empty(),
               "drain_holds_source_while_a_live_router_has_not_withdrawn");

  // At the bound Brain renews that router's control stream, once per stream.
  source.replacementTCPDrainStartedAtMs = Time::msSinceBoot() - Brain::replacementTCPRouterWithdrawalTimeoutMs - 1;
  brain.driveReplacementTCPRetirement(&source);
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(brain.renewedNeuronControlFragments.size() == 1 &&
                   brain.renewedNeuronControlFragments[0] == router.fragment,
               "drain_renews_a_live_router_still_unconfirmed_at_the_bound_once");
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_does_not_stop_source_when_it_renews_a_router");

  // The router's fresh stream began with a reset that closed the source's
  // routes; its rejected replay therefore leaves nothing admitting.
  router.neuron.ioGeneration = 22;
  deliverReceipt(SwitchboardWormholeOperationStatus::rejected);
  suite.expect(source.replacementTCPRouterAcks.contains(router.fragment) &&
                   source.replacementTCPRouterAcks[router.fragment] == 22,
               "drain_counts_a_rejection_on_a_renewed_stream_as_withdrawn");
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_stops_source_once_every_live_router_has_withdrawn");

  // Dead or partitioned: before the hard end, wait for Brain's liveness
  // logic to declare an unreachable router gone.
  resetStop();
  source.replacementTCPRouterAcks.erase(router.fragment);
  router.neuron.connected = false;
  source.replacementTCPDrainStartedAtMs =
      Time::msSinceBoot() - (Brain::replacementTCPRouterWithdrawalTimeoutMs + Brain::replacementDrainHardEndMs) / 2;
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid) && brain.renewedNeuronControlFragments.size() == 1,
               "drain_waits_for_the_liveness_verdict_on_an_unreachable_router_before_the_hard_end");
  router.state = MachineState::hardwareFailure;
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_proceeds_once_an_unreachable_router_is_evicted");

  // At the hard end the drain stops the source anyway and names the router.
  resetStop();
  router.state = MachineState::healthy;
  brain.spinApplicationProgressMessages.clear();
  source.replacementTCPDrainStartedAtMs = Time::msSinceBoot() - Brain::replacementDrainHardEndMs - 1;
  brain.driveReplacementTCPRetirement(&source);
  String routerName = {};
  routerName.snprintf<" {itoa}"_ctv>(uint64_t(router.fragment));
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid) &&
                   brain.spinApplicationProgressMessages.size() == 1 &&
                   drainReportHas(brain.spinApplicationProgressMessages[0], std::string_view("never confirmed")) &&
                   drainReportHasText(brain.spinApplicationProgressMessages[0], routerName),
               "drain_hard_end_stops_past_an_unreachable_router_and_reports_it");

  brain.deployments.clear();
  brain.containers.clear();
  brain.machines.clear();
  brain.machinesByUUID.clear();
  retiring.containers.clear();
  successor.containers.clear();
  retiring.next = successor.previous = nullptr;
  owner.neuron.fslot = router.neuron.fslot = -1;
  owner.neuron.connected = router.neuron.connected = false;
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}
