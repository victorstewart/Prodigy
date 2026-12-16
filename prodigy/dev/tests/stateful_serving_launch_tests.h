#pragma once

// Included after the concrete Brain fixtures and serving-authority helpers.
static void testStatefulServingSnapshotFiltersOnlyUnsentReservations(TestSuite& suite);

static void testGreenClientListenerCutover(TestSuite& suite)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  ApplicationDeployment deployment = {};
  auto& plan = deployment.plan;
  const ProdigySourceBaselineApplications apps = {};
  if (!suite.require(apps.cold && apps.radar, "green_launch_has_store_and_subscriber")) return;
  plan = makeDeploymentPlan(*apps.cold, 9);
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.moveConstructively = true;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  prodigyDeriveStatefulServicePrefixes(plan.stateful, plan.config.applicationID);
  deployment.nShardGroups = 1;
  deployment.statefulWorkerTopologyUpgradePending = true;
  deployment.statefulWorkerTopologyUpgradePhase = Phase::greenBootstrap;
  deployment.statefulWorkerTopologyUpgradeOperationID = 77;
  deployment.statefulWorkerTopologyUpgradeSourceEpoch = 11;
  deployment.statefulWorkerTopologyUpgradeTargetEpoch = 22;
  deployment.statefulWorkerTopologyUpgradeTargetWorkerCount = 4;
  deployment.statefulWorkerTopologyLockedShardGroups.insert(0);

  struct Listener : ContainerView
  {
    uint32_t activations = 0, withdrawals = 0;
    void advertisementPairing(uint128_t, uint128_t, uint64_t, uint16_t, bool active) override
    {
      if (active) ++activations;
      else ++withdrawals;
    }
  } target = {};
  target.uuid = 0x77113000;
  target.isStateful = true;
  target.state = ContainerState::scheduled;
  target.applicationID = plan.config.applicationID;
  target.deploymentID = plan.config.deploymentID();
  auto& topology = target.explicitStatefulTopology;
  topology.operationID = 77;
  topology.sourceEpoch = 11;
  topology.topologyEpoch = topology.targetEpoch = 22;
  topology.workerCount = 4;
  topology.servingMode = StatefulTopologyServingMode::catchupOnly;
  topology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
  deployment.declareContainerServices(&target, true, DataStrategy::none, false, {});
  Vector<BrainReplicatedContainerRuntimeState> states;
  auto& candidate = states.emplace_back().plan;
  candidate = target.generatePlan(plan, 1);
  const auto client = candidate.statefulMeshRoles.client;
  if (!suite.require(client && candidate.advertisements.contains(client), "green_launch_reserves_client_role")) return;
  const auto port = candidate.advertisements.at(client).port;
  auto listener = [&](ContainerState start) {
    auto it = candidate.advertisements.find(client);
    return it != candidate.advertisements.end() && it->second.port == port && port >= 1024 &&
        it->second.startAt == start && it->second.stopAt == ContainerState::destroying &&
        serviceBlueprintActiveAtContainerState(it->second, ContainerState::healthy) == (start == ContainerState::healthy);
  };
  suite.expect(listener(ContainerState::none) && !candidate.advertisementPairings.map.contains(client),
               "green_launch_client_is_dormant_and_unpaired");
  candidate.state = ContainerState::healthy;
  suite.expect(deployment.projectStatefulServingPlans(Phase::greenBootstrap, states) &&
                   listener(ContainerState::none) && !candidate.advertisementPairings.map.contains(client),
               "healthy_green_catchup_keeps_reserved_client_inactive");
  auto missing = states;
  missing.front().plan.advertisements.erase(client);
  suite.expect(!deployment.projectStatefulServingPlans(Phase::blueDraining, missing),
               "green_cutover_cannot_invent_a_listener");
  suite.expect(deployment.projectStatefulServingPlans(Phase::blueDraining, states) &&
                   listener(ContainerState::healthy), "green_cutover_activates_original_launch_port");

  // The healthy successor gets no second startup notification. Exercise
  // live publication with a subscriber that was present before promotion.
  Mesh mesh = {};
  auto *savedMesh = thisBrain->mesh;
  thisBrain->mesh = &mesh;
  Machine machine = {};
  machine.uuid = 0x77113001;
  target.machine = &machine;
  target.state = ContainerState::healthy;
  target.runtimeReady = true;
  target.remainingSubscriberCapacity = 64;
  target.meshAddress = uint128_t(0x77113002);
  deployment.containers.insert(&target);
  PairingTrackingContainerView subscriber = {};
  subscriber.uuid = 0x77113003;
  subscriber.applicationID = *apps.radar;
  subscriber.state = ContainerState::healthy;
  subscriber.runtimeReady = true;
  subscriber.meshAddress = uint128_t(0x77113004);
  subscriber.subscriptions.emplace(client, Subscription(client, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  mesh.subscribe(client, &subscriber, SubscriptionNature::all, false);
  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = target.deploymentID;
  authority.applicationID = target.applicationID;
  authority.operationID = 77;
  authority.allMasters = true;
  authority.phase = deployment.statefulWorkerTopologyUpgradePhase = Phase::blueDraining;
  auto& member = authority.members.emplace_back();
  member.containerUUID = target.uuid;
  member.machineUUID = machine.uuid;
  member.advertiseClient = true;
  suite.expect(deployment.applyStatefulServingPlans(authority, states) &&
                   deployment.applyStatefulServingPlans(authority, states) &&
                   target.activations == 1 && subscriber.subscriptionActivateCalls == 1 &&
                   subscriber.lastSubscriptionPort == port, "green_cutover_pairs_both_endpoints_exactly_once");
  candidate.advertisementPairings.emplace(client, uint128_t(330), uint128_t(430), client);
  suite.expect(deployment.projectStatefulServingPlans(Phase::greenBootstrap, states) &&
                   listener(ContainerState::none) && !candidate.advertisementPairings.map.contains(client),
               "green_rollback_holds_original_port_without_advertising");
  authority.phase = deployment.statefulWorkerTopologyUpgradePhase = Phase::greenBootstrap;
  member.advertiseClient = false;
  suite.expect(deployment.applyStatefulServingPlans(authority, states) &&
                   target.withdrawals == 1 && subscriber.subscriptionDeactivateCalls == 1,
               "green_rollback_withdraws_both_endpoints");
  deployment.containers.erase(&target);
  thisBrain->mesh = savedMesh;
}

static void testStatefulServingLaunchAdmission(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x77110001;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  thisBrain = &brain;
  brain.weAreMaster = true;
  testGreenClientListenerCutover(suite);
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine self = {}; self.uuid = local.uuid; self.isBrain = true;
  brain.authoritativeTopology.machines.push_back(self);
  brain.masterAuthorityRuntimeState.generation = 40;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 40;
  brain.holdRuntimePersistence = true;
  ApplicationDeployment deployment = {};
  deployment.plan = makeDeploymentPlan(7, 9);
  deployment.plan.isStateful = true;
  deployment.plan.config.type = ApplicationType::stateful;
  deployment.nShardGroups = 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  Machine machine = {}; machine.uuid = local.uuid;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = deployment.plan.config.deploymentID();
  authority.applicationID = 7;
  authority.operationID = 7711;
  authority.revision = 40;
  authority.phase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
  authority.sourceEpoch = 22;
  authority.targetEpoch = 33;
  authority.targetConfig = deployment.plan.config;
  auto launchState = [&](uint128_t uuid, bool source, bool client) {
    auto state = servingAuthorityTestState(uuid, machine.uuid, client);
    state.plan.config = deployment.plan.config;
    state.plan.state = ContainerState::scheduled;
    state.plan.statefulTopology.operationID = authority.operationID;
    state.plan.statefulTopology.sourceEpoch = authority.sourceEpoch;
    state.plan.statefulTopology.targetEpoch = authority.targetEpoch;
    state.plan.statefulTopology.topologyEpoch = source ? authority.sourceEpoch : authority.targetEpoch;
    state.plan.statefulTopology.servingMode = source ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly;
    state.plan.statefulTopology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
    return state;
  };
  for (uint32_t i = 0; i < 3; ++i)
  {
    auto state = launchState(0x77111000 + i, true, i == 0);
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = state.plan.uuid;
    member.machineUUID = machine.uuid;
    member.isSource = true;
    member.advertiseClient = i == 0;
    prodigyStatefulServingRuntimeDigest(state, member.planSHA256);
    authority.members.push_back(member);
    brain.statefulServingRuntimeStates.push_back(state);
  }
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(authority);
  suite.require(brain.containerRetirementAuthorityAcknowledged(), "serving_launch_initial_authority_is_qualified");
  ContainerView target[4];
  ContainerPlan plans[4];
  for (uint32_t i = 0; i < 4; ++i)
  {
    plans[i] = launchState(0x77112000 + i, false, false).plan;
    target[i].uuid = plans[i].uuid;
    target[i].deploymentID = authority.deploymentID;
    target[i].applicationID = authority.applicationID;
    target[i].machine = &machine;
    target[i].isStateful = true;
    target[i].state = ContainerState::scheduled;
    brain.containers.insert_or_assign(target[i].uuid, &target[i]);
  }
  using Admission = BrainBase::StatefulServingLaunchAdmission;
  for (uint32_t i = 0; i < 3; ++i)
  {
    ContainerPlan unknown = plans[i];
    suite.expect(!brain.projectStatefulServingPlan(unknown, machine.uuid), "serving_launch_unknown_uuid_cannot_supply_its_own_authority");
    const auto before = brain.masterAuthorityRuntimeState.generation;
    suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[i], plans[i], machine.uuid) == Admission::pending &&
                     brain.pendingRuntimePersistence.size() == 1 && machine.neuron.wBuffer.empty(),
                 "serving_launch_exact_green_target_waits_for_persistence");
    if (i < 2)
      suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[i + 1], plans[i + 1], machine.uuid) == Admission::pending &&
                       brain.masterAuthorityRuntimeState.generation == before + 1 && brain.pendingRuntimePersistence.size() == 1,
                   "serving_launch_serializes_next_target_behind_current_receipt");
    if (i == 0)
    {
      brain.finishRuntimePersistence(false);
      suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[i], plans[i], machine.uuid) == Admission::pending,
                   "serving_launch_failed_receipt_keeps_exact_launch_blocked");
      brain.retryMasterAuthorityRuntimeStatePersistence();
    }
    brain.finishRuntimePersistence(true);
    suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[i], plans[i], machine.uuid) == Admission::ready,
                 "serving_launch_durable_exact_member_becomes_ready");
    auto changed = plans[i]; changed.config.memoryMB += 1;
    suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[i], changed, machine.uuid) == Admission::rejected,
                 "serving_launch_changed_plan_cannot_reuse_sealed_member");
  }
  const auto generation = brain.masterAuthorityRuntimeState.generation;
  suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[3], plans[3], machine.uuid) == Admission::rejected &&
                   brain.masterAuthorityRuntimeState.generation == generation,
               "serving_launch_fourth_target_rejected_without_mutation");
  auto steady = servingAuthorityTestTransition();
  brain.masterAuthorityRuntimeState = steady.runtimeState;
  brain.statefulServingRuntimeStates = steady.servingRuntimeStates;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = steady.runtimeState.generation;
  plans[3].statefulTopology = steady.servingRuntimeStates[0].plan.statefulTopology;
  plans[3].config = steady.servingRuntimeStates[0].plan.config;
  suite.expect(brain.prepareStatefulServingLaunch(&deployment, &target[3], plans[3], machine.uuid) == Admission::rejected &&
                   brain.masterAuthorityRuntimeState.generation == steady.runtimeState.generation &&
                   machine.neuron.wBuffer.empty(),
               "serving_launch_ordinary_replacement_needs_terminal_proof");
  for (const auto& container : target) brain.containers.erase(container.uuid);
  brain.deployments.erase(authority.deploymentID);
  brain.machines.erase(&machine);
  brain.machinesByUUID.erase(machine.uuid);
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;

  testStatefulServingSnapshotFiltersOnlyUnsentReservations(suite);
}

// When a stateful serving decision's client member leaves, the decision's
// next client member is the durable single holder while that member is
// eligible; otherwise a random eligible member (as the single-holder
// controller chooses), never the lowest UUID by rule.
static void testStatefulClientChangeFollowsTheSingleHolder(TestSuite& suite)
{
  constexpr uint128_t failedUUID = 0x77114001;
  constexpr uint128_t lowUUID = 0x77114002;
  constexpr uint128_t highUUID = 0x77114003;
  // Runs one client change of `failedUUID`'s group and returns the member the
  // committed decision advertises clients on (0 when none was chosen).
  auto change = [&](uint128_t holderUUID, uint128_t unhealthyUUID, bool holderUndurable, uint64_t seed,
                    uint128_t *durableHolder = nullptr) -> uint128_t {
    ScopedFreshRing ring = {};
    TestNeuron local = {};
    local.uuid = 0x77114101;
    NeuronBase *previousNeuron = thisNeuron;
    BrainBase *previousBrain = thisBrain;
    thisNeuron = &local;
    StreamingTestBrain brain = {};
    thisBrain = &brain;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    brain.hasAuthoritativeTopology = true;
    ClusterMachine self = {}; self.uuid = local.uuid; self.isBrain = true;
    brain.authoritativeTopology.machines.push_back(self);
    brain.masterAuthorityRuntimeState.generation = 40;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 40;
    brain.holdRuntimePersistence = true;
    brain.singleHolderRandomState = seed;

    ApplicationDeployment deployment = {};
    deployment.plan = makeDeploymentPlan(7, 9);
    deployment.plan.isStateful = true;
    deployment.plan.config.type = ApplicationType::stateful;
    deployment.plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    deployment.plan.stateful.clientPrefix = MeshServices::generateStatefulService(7, MeshStatefulRole::clients);
    deployment.nShardGroups = 1;
    brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
    const uint64_t client = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, 7, 0).client;
    Machine machine = {}; machine.uuid = local.uuid;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

    ProdigyStatefulServingAuthority authority = {};
    authority.deploymentID = deployment.plan.config.deploymentID();
    authority.applicationID = 7;
    authority.operationID = 77;
    authority.revision = 40;
    authority.phase = StatefulWorkerTopologyUpgradePhase::none;
    authority.sourceEpoch = 22;
    authority.targetEpoch = 22;
    authority.targetConfig = deployment.plan.config;
    const uint128_t uuids[3] = {failedUUID, lowUUID, highUUID};
    ContainerView members[3];
    for (uint32_t index = 0; index < 3; ++index)
    {
      BrainReplicatedContainerRuntimeState state = servingAuthorityTestState(uuids[index], machine.uuid, false);
      state.plan.config = deployment.plan.config;
      state.plan.statefulMeshRoles.client = client;
      if (uuids[index] == failedUUID)
        state.plan.advertisements.emplace(client, Advertisement(client, ContainerState::healthy, ContainerState::destroying, 4100));
      ProdigyStatefulServingAuthorityMember member = {};
      member.containerUUID = state.plan.uuid;
      member.machineUUID = machine.uuid;
      member.shardGroup = 0;
      member.advertiseClient = uuids[index] == failedUUID;
      prodigyStatefulServingRuntimeDigest(state, member.planSHA256);
      authority.members.push_back(member);
      brain.statefulServingRuntimeStates.push_back(state);

      ContainerView& view = members[index];
      view.uuid = uuids[index];
      view.deploymentID = authority.deploymentID;
      view.applicationID = 7;
      view.machine = &machine;
      view.isStateful = true;
      view.shardGroup = 0;
      view.lifetime = ApplicationLifetime::base;
      view.state = uuids[index] == unhealthyUUID ? ContainerState::crashedRestarting : ContainerState::healthy;
      view.runtimeReady = true;
      view.explicitStatefulTopology = state.plan.statefulTopology;
      const uint16_t port = uint16_t(4100 + index);
      view.advertisements.emplace(client, Advertisement(client, ContainerState::healthy, ContainerState::destroying, port));
      view.advertisingOnPorts.insert(port);
      brain.containers.insert_or_assign(view.uuid, &view);
      deployment.containers.insert(&view);
      deployment.containersByShardGroup.insert(0, &view);
    }
    brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(authority);
    if (holderUUID != 0)
    {
      ProdigySingleHolderRecord record = {};
      record.service = client;
      record.generation = 3;
      record.holderUUID = holderUUID;
      prodigyUpsertSingleHolderRecord(brain.singleHolderRuntimeState, record);
      if (holderUndurable) brain.singleHolderUndurable.insert(client);
    }
    if (durableHolder != nullptr)
    {
      ContainerView *holder = deployment.singleHolderForShardGroup(0);
      *durableHolder = holder == nullptr ? 0 : holder->uuid;
    }

    (void)brain.prepareStatefulClientChange(&deployment, 0, failedUUID);
    uint128_t selected = 0;
    uint32_t clients = 0;
    for (const auto& decided : brain.masterAuthorityRuntimeState.statefulServingAuthorities)
    {
      if (decided.deploymentID != authority.deploymentID || decided.revision != 41) continue;
      for (const auto& member : decided.members)
        if (member.advertiseClient)
        {
          selected = member.containerUUID;
          ++clients;
        }
    }
    if (clients != 1) selected = 0;

    for (ContainerView& view : members)
    {
      deployment.containers.erase(&view);
      while (deployment.containersByShardGroup.eraseEntry(0, &view)) {}
      brain.containers.erase(view.uuid);
    }
    brain.deployments.erase(authority.deploymentID);
    brain.machines.erase(&machine);
    brain.machinesByUUID.erase(machine.uuid);
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
    return selected;
  };

  // An eligible durable holder is kept, whatever the random state, even
  // though it is not the lowest UUID; it is exactly the member the
  // single-holder controller's durable record names.
  bool keptHolder = true;
  bool agrees = true;
  for (uint64_t seed = 1; seed <= 16; ++seed)
  {
    uint128_t durableHolder = 0;
    const uint128_t selected = change(highUUID, 0, false, seed, &durableHolder);
    keptHolder = keptHolder && selected == highUUID;
    agrees = agrees && durableHolder == highUUID && selected == durableHolder;
  }
  suite.expect(keptHolder, "stateful_client_change_keeps_the_eligible_durable_holder");
  suite.expect(agrees, "stateful_client_change_agrees_with_the_controllers_durable_holder");

  // An ineligible holder (not healthy) is replaced by the eligible member.
  bool replaced = true;
  for (uint64_t seed = 1; seed <= 16; ++seed)
    replaced = replaced && change(highUUID, highUUID, false, seed) == lowUUID;
  suite.expect(replaced, "stateful_client_change_replaces_an_ineligible_holder_with_an_eligible_member");

  // The leaving member was the holder, or the holder record is not durable:
  // the next client member is a random eligible one, never the leaving
  // member, and not always the lowest UUID.
  for (bool undurable : {false, true})
  {
    bool eligibleOnly = true;
    bool pickedLow = false;
    bool pickedHigh = false;
    for (uint64_t seed = 1; seed <= 32; ++seed)
    {
      const uint128_t selected = undurable ? change(highUUID, 0, true, seed) : change(failedUUID, 0, false, seed);
      eligibleOnly = eligibleOnly && (selected == lowUUID || selected == highUUID);
      pickedLow = pickedLow || selected == lowUUID;
      pickedHigh = pickedHigh || selected == highUUID;
    }
    suite.expect(eligibleOnly && pickedLow && pickedHigh,
                 undurable ? "stateful_client_change_ignores_an_undurable_holder_and_picks_at_random"
                           : "stateful_client_change_replaces_a_leaving_holder_at_random_among_eligible_members");
  }
}

// Snapshot filtering is deliberately driven by the same canonical runtime
// Snapshot filtering is deliberately driven by the same canonical runtime
// record used in production.  A planned covered-green reservation has not
// reached the Neuron and may be recomputed after a cold restart; a scheduled
// record without the deployment's deferred-authority proof must remain.
static void testStatefulServingSnapshotFiltersOnlyUnsentReservations(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x77113001;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine self = {}; self.uuid = local.uuid; self.isBrain = true;
  brain.authoritativeTopology.machines.push_back(self);
  brain.masterAuthorityRuntimeState.generation = 71;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 71;

  ApplicationDeployment deployment = {};
  deployment.plan = makeDeploymentPlan(71, 19);
  deployment.plan.isStateful = true;
  deployment.plan.config.type = ApplicationType::stateful;
  deployment.nShardGroups = 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  Machine machine = {}; machine.uuid = local.uuid; machine.private4 = 0x0a771301;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = deployment.plan.config.deploymentID();
  authority.applicationID = deployment.plan.config.applicationID;
  authority.operationID = 0x771130;
  authority.revision = brain.masterAuthorityRuntimeState.generation;
  authority.phase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
  authority.sourceEpoch = 17;
  authority.targetEpoch = 71;
  authority.targetConfig = deployment.plan.config;

  ContainerView admitted = {}, planned = {}, scheduled = {}, wrongOperation = {};
  auto makeTarget = [&](ContainerView& container, uint128_t uuid, ContainerState state, uint32_t operationID) {
    container.uuid = uuid;
    container.deploymentID = deployment.plan.config.deploymentID();
    container.applicationID = deployment.plan.config.applicationID;
    container.machine = &machine;
    container.isStateful = true;
    container.shardGroup = 0;
    container.lifetime = ApplicationLifetime::base;
    container.state = state;
    container.explicitStatefulMeshRoles =
        StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0);
    container.explicitStatefulTopology.operationID = operationID;
    container.explicitStatefulTopology.shardGroup = 0;
    container.explicitStatefulTopology.topologyEpoch = authority.targetEpoch;
    container.explicitStatefulTopology.workerCount = 2;
    container.explicitStatefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    container.explicitStatefulTopology.sourceEpoch = authority.sourceEpoch;
    container.explicitStatefulTopology.targetEpoch = authority.targetEpoch;
    container.explicitStatefulTopology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
    brain.containers.insert_or_assign(container.uuid, &container);
    deployment.containers.insert(&container);
    deployment.containersByShardGroup.insert(0, &container);
  };
  makeTarget(admitted, 0x77113101, ContainerState::planned, authority.operationID);
  makeTarget(planned, 0x77113102, ContainerState::planned, authority.operationID);
  makeTarget(scheduled, 0x77113103, ContainerState::scheduled, authority.operationID);
  makeTarget(wrongOperation, 0x77113104, ContainerState::planned, authority.operationID + 1);

  // Membership, rather than the local state enum, is the durable admission
  // proof.  Keep this UUID even while the launch's local persistence is held.
  ProdigyStatefulServingAuthorityMember admittedMember = {};
  admittedMember.containerUUID = admitted.uuid;
  admittedMember.machineUUID = machine.uuid;
  admittedMember.shardGroup = 0;
  admittedMember.isSource = false;
  BrainReplicatedContainerRuntimeState admittedState = {};
  suite.require(brain.captureReplicatedContainerRuntimeState(&admitted, admittedState) &&
                    prodigyStatefulServingRuntimeDigest(admittedState, admittedMember.planSHA256),
                "serving_launch_snapshot_has_exact_admitted_payload");
  authority.members.push_back(admittedMember);
  brain.statefulServingRuntimeStates.push_back(admittedState);
  for (uint32_t index = 0; index < 3; ++index)
  {
    auto source = servingAuthorityTestState(0x77113201 + index, machine.uuid, index == 0);
    source.plan.config = deployment.plan.config;
    source.plan.statefulTopology.operationID = authority.operationID;
    source.plan.statefulTopology.topologyEpoch = authority.sourceEpoch;
    source.plan.statefulTopology.sourceEpoch = authority.sourceEpoch;
    source.plan.statefulTopology.targetEpoch = authority.targetEpoch;
    source.plan.statefulTopology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = source.plan.uuid; member.machineUUID = source.machineUUID;
    member.isSource = true; member.advertiseClient = index == 0;
    prodigyStatefulServingRuntimeDigest(source, member.planSHA256);
    authority.members.push_back(member);
    brain.statefulServingRuntimeStates.push_back(source);
  }
  suite.require(prodigyValidateStatefulServingAuthority(authority, brain.statefulServingRuntimeStates, authority.revision),
                "serving_launch_snapshot_uses_valid_partial_green_authority");
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(authority);

  BrainReplicatedContainerRuntimeState plannedPending = {};
  BrainReplicatedContainerRuntimeState scheduledPending = {};
  BrainReplicatedContainerRuntimeState wrongPending = {};
  suite.require(brain.captureReplicatedContainerRuntimeState(&planned, plannedPending) &&
                    brain.captureReplicatedContainerRuntimeState(&scheduled, scheduledPending) &&
                    brain.captureReplicatedContainerRuntimeState(&wrongOperation, wrongPending),
                "serving_launch_snapshot_filter_builds_canonical_runtime_records");
  brain.pendingReplicatedContainerRuntimeStates[deployment.plan.config.deploymentID()].push_back(plannedPending);
  brain.pendingReplicatedContainerRuntimeStates[deployment.plan.config.deploymentID()].push_back(scheduledPending);
  brain.pendingReplicatedContainerRuntimeStates[deployment.plan.config.deploymentID()].push_back(wrongPending);

  ProdigyPersistentMasterAuthorityPackage package = {};
  brain.capturePersistentMasterAuthorityPackage(package);
  bytell_hash_set<uint128_t> captured;
  for (const auto& state : package.containerRuntimeStates) captured.insert(state.plan.uuid);
  suite.expect(captured.contains(admitted.uuid) && !captured.contains(planned.uuid) &&
                   captured.contains(scheduled.uuid) && captured.contains(wrongOperation.uuid),
               "serving_launch_snapshot_omits_only_unadmitted_exact_planned_green_reservation");
  String encoded;
  BitseryEngine::serialize(encoded, package);
  ProdigyPersistentMasterAuthorityPackage decoded = {};
  suite.require(BitseryEngine::deserializeSafe(encoded, decoded), "serving_launch_partial_snapshot_roundtrips");
  TestBrain cold = {};
  suite.require(cold.applyPersistentMasterAuthorityPackage(decoded), "serving_launch_partial_snapshot_cold_apply");
  bytell_hash_set<uint128_t> coldUUIDs;
  for (const auto& [deploymentID, states] : cold.pendingReplicatedContainerRuntimeStates)
    for (const auto& state : states) coldUUIDs.insert(state.plan.uuid);
  suite.expect(coldUUIDs.contains(admitted.uuid) && !coldUUIDs.contains(planned.uuid) &&
                   coldUUIDs.contains(scheduled.uuid) && coldUUIDs.contains(wrongOperation.uuid),
               "serving_launch_cold_restore_preserves_admitted_and_uncertain_records_only");

  suite.expect(!brain.isUnsentStatefulServingReservation(scheduledPending) &&
                   !brain.isUnsentStatefulServingReservation(wrongPending),
               "serving_launch_snapshot_requires_deferred_authority_proof_and_exact_operation");

  // The full recovery barrier is deliberately separate from authority
  // projection: no scheduling path may run while it remains false.
  brain.recoveringPersistedNeuronInventory = true;
  suite.expect(!brain.statefulServingRecoveryReady(),
               "serving_launch_snapshot_recovery_barrier_closes_before_target_refill");
  brain.recoveringPersistedNeuronInventory = false;
  suite.expect(!brain.statefulServingRecoveryReady(),
               "serving_launch_snapshot_pending_records_also_hold_recovery");
  brain.pendingReplicatedContainerRuntimeStates.clear();
  suite.expect(brain.statefulServingRecoveryReady(),
               "serving_launch_snapshot_recovery_barrier_reopens_after_inventory_settles");

  for (ContainerView *container : {&admitted, &planned, &scheduled, &wrongOperation})
  {
    deployment.containers.erase(container);
    while (deployment.containersByShardGroup.eraseEntry(0, container)) {}
    brain.containers.erase(container->uuid);
  }
  brain.pendingReplicatedContainerRuntimeStates.clear();
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.machines.erase(&machine);
  brain.machinesByUUID.erase(machine.uuid);
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}
