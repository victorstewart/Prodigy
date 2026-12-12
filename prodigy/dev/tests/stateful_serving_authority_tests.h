#pragma once

// Member seed bootstrap is the only (local) seed-bootstrap serving authority.
// The remote and initial all-masters seed bootstraps were retired with the
// cross-cluster seed path; their phases (4, 5) and any binding whose source
// cluster differs from the target must fail closed.
static void testAllMastersSeedBootstrapSchema(TestSuite& suite)
{
  auto plan = makeDeploymentPlan(3, 112);
  ProdigyStatefulServingAuthority repair = {};
  repair.deploymentID = plan.config.deploymentID(); repair.applicationID = 3;
  repair.revision = 1; repair.phase = StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap;
  repair.targetConfig = plan.config; repair.allMasters = true;
  auto& b = repair.allMastersSeedBootstrap;
  b.sourceClusterUUID = 4; b.targetClusterUUID = 4; b.targetDeploymentID = repair.deploymentID;
  b.qualificationRunUUID = 1; b.successorOperationUUID = 2; b.shardGroup = 0; b.expectedSeedGeneration = 5;
  repair.replacementContainerUUID = 0x91;
  Vector<BrainReplicatedContainerRuntimeState> states;
  suite.expect(prodigyValidateStatefulServingAuthority(repair, states, 1), "member_reseed_empty_scope_valid");
  suite.expect(prodigyStatefulServingAuthorityMatchesShard(repair, repair.deploymentID, 0) &&
      !prodigyStatefulServingAuthorityMatchesShard(repair, repair.deploymentID, 1), "member_reseed_matches_only_selected_shard");
  String reservation; auto original = repair; ProdigyStatefulServingAuthority restored;
  suite.expect(BitseryEngine::serialize(reservation, original) && BitseryEngine::deserializeSafe(reservation, restored) &&
      restored == repair && prodigyValidateStatefulServingAuthority(restored, states, 1), "member_reseed_reservation_roundtrip");
  suite.expect(prodigyStatefulServingAuthorityCoversLaunch(repair, repair.deploymentID, 0, 0x91) &&
      !prodigyStatefulServingAuthorityCoversLaunch(repair, repair.deploymentID, 0, 0x92) &&
      !prodigyStatefulServingAuthorityCoversLaunch(repair, repair.deploymentID, 1, 0x91), "member_reseed_seals_only_reserved_incarnation");
  auto sealedRepair = repair;
  sealedRepair.members.emplace_back().containerUUID = 0x91;
  suite.expect(!prodigyStatefulServingMemberReseedRetirementMatches(
                   repair, repair.deploymentID, 0, b.qualificationRunUUID, 0x91) &&
      prodigyStatefulServingMemberReseedRetirementMatches(
          sealedRepair, repair.deploymentID, 0, b.qualificationRunUUID, 0x91) &&
      !prodigyStatefulServingMemberReseedRetirementMatches(
          sealedRepair, repair.deploymentID, 0, 0x92, 0x91) &&
      !prodigyStatefulServingMemberReseedRetirementMatches(
          sealedRepair, repair.deploymentID, 0, b.qualificationRunUUID, 0x92),
      "member_reseed_retirement_is_bound_to_exact_predecessor_and_replacement");
  auto overlapping = repair;
  overlapping.allMastersSeedBootstrap.qualificationRunUUID = 0x71;
  overlapping.replacementContainerUUID = 0x93;
  suite.expect(prodigyValidateStatefulServingAuthority(overlapping, states, 1) &&
      !prodigyValidateStatefulServingAuthorities({repair, overlapping}, states, 1), "member_reseed_rejects_cohort_overlap");
  auto other = repair; other.allMastersSeedBootstrap.qualificationRunUUID = 0x72;
  other.allMastersSeedBootstrap.shardGroup = 1;
  suite.expect(!prodigyStatefulServingAuthoritySameScope(repair, other), "member_reseed_shards_are_distinct_scopes");
  auto stale = repair;
  stale.replacementContainerUUID = b.qualificationRunUUID;
  suite.expect(!prodigyValidateStatefulServingAuthority(stale, states, 1), "member_reseed_cannot_reuse_stale_identity");
  auto mismatched = repair;
  mismatched.allMastersSeedBootstrap.targetDeploymentID++;
  suite.expect(!prodigyValidateStatefulServingAuthority(mismatched, states, 1), "member_reseed_scope_mismatch_rejected");

  // A binding whose source cluster is not the target cluster was the retired
  // remote seed bootstrap. Validation and decoding both fail closed.
  auto remote = repair;
  remote.allMastersSeedBootstrap.sourceClusterUUID = 3;
  String remoteBytes; ProdigyStatefulServingAuthority remoteDecoded;
  suite.expect(!prodigyValidateStatefulServingAuthority(remote, states, 1) &&
      BitseryEngine::serialize(remoteBytes, remote) && !BitseryEngine::deserializeSafe(remoteBytes, remoteDecoded),
      "member_reseed_rejects_remote_source_cluster");
  for (const auto retired : {StatefulWorkerTopologyUpgradePhase::reserved3, StatefulWorkerTopologyUpgradePhase::reserved4,
                             StatefulWorkerTopologyUpgradePhase::reserved5}) {
    auto encoded = repair; encoded.phase = retired;
    String retiredBytes; ProdigyStatefulServingAuthority retiredDecoded;
    suite.expect(!prodigyValidateStatefulServingAuthority(encoded, states, 1) &&
        BitseryEngine::serialize(retiredBytes, encoded) && !BitseryEngine::deserializeSafe(retiredBytes, retiredDecoded),
        "serving_authority_rejects_retired_seed_phase");
  }

  StatefulTopology topology; topology.shardGroup = 0; topology.servingMode = StatefulTopologyServingMode::allMastersSeedBootstrap;
  topology.allMastersSeedBootstrap = b;
  suite.expect(prodigyStatefulTopologyIsLocalMemberSeedBootstrap(topology) &&
      prodigyStatefulTopologyIsAllMastersSeedBootstrap(topology) && prodigyStatefulTopologyServesClients(topology),
      "local_member_bootstrap_listener_remains_published");
  topology.allMastersSeedBootstrap.sourceClusterUUID = 3;
  String topologyBytes; StatefulTopology topologyDecoded;
  suite.expect(!prodigyStatefulTopologyIsAllMastersSeedBootstrap(topology) &&
      !prodigyStatefulTopologyIsLocalMemberSeedBootstrap(topology) &&
      BitseryEngine::serialize(topologyBytes, topology) && !BitseryEngine::deserializeSafe(topologyBytes, topologyDecoded),
      "topology_rejects_remote_seed_binding");
  topology.allMastersSeedBootstrap = b;
  topology.allMastersSeedBootstrap.expectedSeedGeneration = 0;
  suite.expect(!prodigyStatefulTopologyIsAllMastersSeedBootstrap(topology) && !prodigyStatefulTopologyServesClients(topology),
      "bootstrap_missing_generation_rejected");

  auto truth = repair;
  truth.targetConfig = makeDeploymentPlan(MeshRegistry::Truth::applicationID, 113).config;
  truth.deploymentID = truth.targetConfig.deploymentID();
  truth.applicationID = MeshRegistry::Truth::applicationID;
  truth.allMasters = false;
  auto& binding = truth.allMastersSeedBootstrap;
  binding.targetDeploymentID = truth.deploymentID;
  binding.sourceContainerUUID = 0x71;
  binding.sourceHolderGeneration = 9;
  String truthReservation;
  ProdigyStatefulServingAuthority decodedTruth;
  suite.expect(prodigyValidateStatefulServingAuthority(truth, states, 1) &&
      BitseryEngine::serialize(truthReservation, truth) && BitseryEngine::deserializeSafe(truthReservation, decodedTruth) &&
      decodedTruth == truth && prodigyValidateStatefulServingAuthority(decodedTruth, states, 1),
      "truth_reseed_reservation_roundtrips_exact_donor_generation");
  topology.servingMode = StatefulTopologyServingMode::singleHolderSeedBootstrap;
  topology.allMastersSeedBootstrap = binding;
  topologyBytes.clear();
  suite.expect(prodigyStatefulTopologyIsLocalMemberSeedBootstrap(topology) &&
      BitseryEngine::serialize(topologyBytes, topology) && BitseryEngine::deserializeSafe(topologyBytes, topologyDecoded) &&
      topologyDecoded.allMastersSeedBootstrap == binding,
      "truth_reseed_launch_preserves_exact_donor_generation");
  binding.sourceHolderGeneration = 0;
  suite.expect(!prodigyValidateStatefulServingAuthority(truth, states, 1), "truth_reseed_requires_holder_generation");
  binding.sourceHolderGeneration = 9;
  binding.sourceContainerUUID = truth.replacementContainerUUID;
  suite.expect(!prodigyValidateStatefulServingAuthority(truth, states, 1), "truth_reseed_replacement_cannot_be_its_donor");

}

static void testRestoredRuntimeRequiresFreshInventory(TestSuite& suite)
{
  ScopedRing ring = {};
  TestBrain brain = {};
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.ignited = true;
  brain.masterAuthorityEpoch = 31;
  brain.brainConfig.datacenterFragment = 1;
  brain.recoveringPersistedNeuronInventory = true;
  brain.persistedMachineInventoryEnumerated = true;
  // The recovered authority snapshot is durable; only the inventory replay
  // may hold the recovery barrier closed in this fixture.
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  Rack rack = {}; rack.uuid = 62050;
  Machine machine = {};
  machine.uuid = 0x62050;
  machine.private4 = 0x0a00002c;
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;
  machine.fragment = 0x1236;
  machine.rack = &rack;
  machine.neuron.machine = &machine;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 42;
  machine.neuron.connected = true;
  machine.neuron.pendingSend = true;
  machine.neuron.ioGeneration = 3;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  brain.neurons.insert(&machine.neuron);
  auto acceptInventory = [&](uint64_t epoch, uint64_t generation, bool present) {
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    brain.persistedMachineStateUploadPlansByMachine[machine.uuid].clear();
    auto& inventory = brain.containerRetirementInventoryByMachine[machine.uuid];
    inventory.authorityEpoch = epoch;
    inventory.ioGeneration = generation;
    inventory.present.clear();
    if (present) { inventory.present.insert(0x620501); inventory.present.insert(0x620502); }
    machine.runtimeReady = true;
  };
  acceptInventory(brain.masterAuthorityEpoch, machine.neuron.ioGeneration, false);
  ApplicationDeployment first = {}, second = {};
  first.plan = makeDeploymentPlan(62050, 1);
  second.plan = makeDeploymentPlan(62051, 1);
  for (auto *deployment : {&first, &second})
  {
    deployment->plan.stateless.nBase = 1;
    deployment->nTargetBase = 1;
    ContainerView seed = {};
    seed.uuid = deployment == &first ? 0x620501 : 0x620502;
    seed.deploymentID = deployment->plan.config.deploymentID();
    seed.applicationID = deployment->plan.config.applicationID;
    seed.machine = &machine;
    seed.lifetime = ApplicationLifetime::base;
    seed.state = ContainerState::scheduled;
    seed.fragment = deployment == &first ? 11 : 12;
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = machine.uuid;
    state.machinePrivate4 = machine.private4;
    state.plan = seed.generatePlan(deployment->plan);
    brain.applyReplicatedContainerRuntimeState(state);
  }
  auto materialize = [&](ApplicationDeployment& deployment) {
    brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
    brain.deploymentsByApp.insert_or_assign(deployment.plan.config.applicationID, &deployment);
    brain.applyPendingReplicatedContainerRuntimeStates(deployment.plan.config.deploymentID());
  };
  materialize(first);
  suite.expect(machine.neuron.wBuffer.empty() && !brain.finalizePersistedNeuronInventoryRecovery(),
               "restored_runtime_waits_for_complete_pending_batch");
  acceptInventory(brain.masterAuthorityEpoch - 1, machine.neuron.ioGeneration, false);
  materialize(second);
  suite.expect(machine.neuron.wBuffer.empty() && !brain.finalizePersistedNeuronInventoryRecovery(),
               "restored_runtime_rejects_previous_authority_inventory");
  acceptInventory(brain.masterAuthorityEpoch, machine.neuron.ioGeneration - 1, false);
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery() && machine.neuron.wBuffer.empty(),
               "restored_runtime_rejects_previous_connection_inventory");
  acceptInventory(brain.masterAuthorityEpoch, machine.neuron.ioGeneration, false);
  suite.expect(brain.recoveryAuthoritySnapshotDurable(), "restored_runtime_authority_snapshot_is_durable");
  String replayBlocker = {};
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&replayBlocker) &&
                   replayBlocker == "restored container inventory replay is incomplete"_ctv,
               "restored_runtime_replay_keeps_recovery_closed");
  uint32_t frames = 0;
  bytell_hash_set<uint128_t> replayed;
  forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) != NeuronTopic::stateUpload) return;
    ++frames;
    uint8_t *args = message->args;
    local_container_subnet6 fragment = {};
    Message::extractBytes<Alignment::one>(args, reinterpret_cast<uint8_t *>(&fragment), sizeof(fragment));
    for (uint32_t i = 0; i < 2; ++i)
    {
      String serialized;
      Message::extractToStringView(args, serialized);
      NeuronContainerBootstrap bootstrap = {};
      if (BitseryEngine::deserializeSafe(serialized, bootstrap)) replayed.insert(bootstrap.plan.uuid);
    }
  });
  suite.expect(frames == 1 && replayed.size() == 2 && replayed.contains(0x620501) && replayed.contains(0x620502),
               "restored_runtime_replays_complete_canonical_uuids_once");
  suite.expect(!machine.runtimeReady && !brain.persistedMachineInventoryUploaded.contains(machine.uuid) &&
                   first.nHealthyBase == 0 && second.nHealthyBase == 0,
               "restored_runtime_replay_invalidates_inventory_without_inventing_health");
  const auto queuedBytes = machine.neuron.wBuffer.size();
  (void)brain.finalizePersistedNeuronInventoryRecovery();
  suite.expect(machine.neuron.wBuffer.size() == queuedBytes, "restored_runtime_replay_does_not_flood_inflight_request");
  acceptInventory(brain.masterAuthorityEpoch, machine.neuron.ioGeneration, true);
  (void)brain.finalizePersistedNeuronInventoryRecovery();
  uint32_t settledReplayFrames = 0;
  forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) == NeuronTopic::stateUpload) ++settledReplayFrames;
  });
  suite.expect(brain.pendingRestoredContainerInventory.empty() && settledReplayFrames == 1,
               "restored_runtime_fresh_observation_settles_exact_replay");
  for (auto *deployment : {&first, &second})
  {
    Vector<ContainerView *> restored;
    for (ContainerView *container : deployment->containers) restored.push_back(container);
    for (ContainerView *container : restored)
    {
      deployment->containers.erase(container);
      machine.removeContainerIndexEntry(container->deploymentID, container);
      brain.containers.erase(container->uuid);
      delete container;
    }
    brain.deployments.erase(deployment->plan.config.deploymentID());
    brain.deploymentsByApp.erase(deployment->plan.config.applicationID);
  }
  brain.neurons.erase(&machine.neuron);
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  thisBrain = previousBrain;
}

// Included after TestBrain/TestSuite.  This keeps the authority fixture in the
// credential target, where async master-authority persistence is already real.
static BrainReplicatedContainerRuntimeState servingAuthorityTestState(
    uint128_t uuid, uint128_t machine, bool client)
{
  BrainReplicatedContainerRuntimeState state = {};
  state.machineUUID = machine;
  state.plan.uuid = uuid;
  state.plan.config.applicationID = 7;
  state.plan.config.versionID = 9;
  state.plan.config.type = ApplicationType::stateful;
  state.plan.isStateful = true;
  state.plan.shardGroup = 0;
  state.plan.statefulMeshRoles.client = 99;
  state.plan.statefulTopology.shardGroup = 0;
  state.plan.statefulTopology.topologyEpoch = 22;
  state.plan.statefulTopology.sourceEpoch = 22;
  state.plan.statefulTopology.targetEpoch = 22;
  state.plan.statefulTopology.servingMode = StatefulTopologyServingMode::serve;
  if (client) state.plan.advertisements.emplace(99, Advertisement(99, ContainerState::healthy, ContainerState::destroying, 1));
  return state;
}

static ProdigyMasterAuthorityStateTransition servingAuthorityTestTransition()
{
  ProdigyMasterAuthorityStateTransition transition = {};
  transition.version = 2;
  transition.runtimeState.generation = 10;
  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = (uint64_t(7) << 48) | 9;
  authority.applicationID = 7;
  authority.operationID = 77;
  authority.revision = 10;
  authority.phase = StatefulWorkerTopologyUpgradePhase::none;
  authority.sourceEpoch = 22;
  authority.targetEpoch = 22;
  for (uint32_t i = 0; i < 3; ++i)
  {
    auto state = servingAuthorityTestState(10 + i, 20 + i, i == 0);
    transition.servingRuntimeStates.push_back(state);
    if (i == 0) authority.targetConfig = state.plan.config;
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = state.plan.uuid; member.machineUUID = state.machineUUID;
    member.shardGroup = 0; member.advertiseClient = i == 0;
    (void)prodigyStatefulServingRuntimeDigest(state, member.planSHA256);
    authority.members.push_back(std::move(member));
  }
  transition.runtimeState.statefulServingAuthorities.push_back(std::move(authority));
  return transition;
}

static void testStatefulServingAuthorityTransitionFences(TestSuite& suite)
{
  TestBrain receiver = {};
  auto valid = servingAuthorityTestTransition();
  Brain::PreparedMasterAuthorityTransition prepared = {};
  suite.expect(receiver.prepareReplicatedMasterAuthorityTransition(valid, prepared),
               "serving_authority_transition_accepts_complete_v2_payload");

  auto missing = valid; missing.servingRuntimeStates.clear();
  suite.expect(!receiver.prepareReplicatedMasterAuthorityTransition(missing, prepared),
               "serving_authority_transition_rejects_missing_payload_before_persistence");
  auto changed = valid; changed.servingRuntimeStates[0].plan.uuid += 1;
  suite.expect(!receiver.prepareReplicatedMasterAuthorityTransition(changed, prepared),
               "serving_authority_transition_rejects_changed_payload_before_persistence");
  receiver.masterAuthorityRuntimeState = valid.runtimeState;
  receiver.statefulServingRuntimeStates = valid.servingRuntimeStates;
  receiver.masterAuthorityRuntimeStateDurable = true;
  receiver.durableMasterAuthorityRuntimeStateGeneration = valid.runtimeState.generation;
  auto stale = valid; stale.runtimeState.generation = 11; stale.runtimeState.statefulServingAuthorities[0].revision = 9;
  suite.expect(!receiver.prepareReplicatedMasterAuthorityTransition(stale, prepared),
               "serving_authority_transition_rejects_stale_revision");
  ContainerPlan stalePlan = valid.servingRuntimeStates[0].plan;
  stalePlan.advertisements.clear();
  stalePlan.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
  suite.expect(receiver.projectStatefulServingPlan(stalePlan, valid.servingRuntimeStates[0].machineUUID) &&
                   stalePlan.advertisements.contains(99) && stalePlan.statefulTopology.servingMode == StatefulTopologyServingMode::serve,
               "serving_authority_stale_inventory_cannot_remove_selected_client");
  suite.expect(!receiver.projectStatefulServingPlan(stalePlan, 999),
               "serving_authority_inventory_wrong_machine_is_rejected");
  auto wrongDeployment = valid.servingRuntimeStates[0].plan;
  ++wrongDeployment.config.versionID;
  suite.expect(!receiver.projectStatefulServingPlan(wrongDeployment, valid.servingRuntimeStates[0].machineUUID),
               "serving_authority_uuid_cannot_move_to_uncovered_deployment");
  auto next = valid;
  next.runtimeState.generation = 11;
  next.runtimeState.statefulServingAuthorities[0].revision = 11;
  receiver.persistSucceeds = false;
  suite.expect(!receiver.applyReplicatedMasterAuthorityTransition(next, true) &&
                   receiver.masterAuthorityRuntimeState.generation == 10 && receiver.statefulServingRuntimeStates.size() == 3,
               "serving_authority_failed_persistence_keeps_previous_revision_and_payload");
  String previousDigest, retainedDigest;
  prodigyStatefulServingRuntimeDigest(valid.servingRuntimeStates[0], previousDigest);
  prodigyStatefulServingRuntimeDigest(receiver.statefulServingRuntimeStates[0], retainedDigest);
  suite.expect(previousDigest.equals(retainedDigest), "serving_authority_failed_persistence_keeps_previous_exact_payload");
  auto legacy = valid; legacy.version = 1;
  suite.expect(!receiver.prepareReplicatedMasterAuthorityTransition(legacy, prepared),
               "serving_authority_transition_rejects_legacy_payload_version");
}

static void testStatefulServingAuthorityAsyncReceipt(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  TestNeuron self = {};
  self.uuid = 0x761005;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  TestBrain follower = {};
  follower.asyncMasterAuthorityPersistence = true;
  follower.holdRuntimePersistence = true;
  follower.boottimens = 761004;
  BrainView master = {};
  authorizeMasterPeerForTest(follower, master, 77, 0x761001, 761001);
  follower.brains.insert(&master);
  auto transition = servingAuthorityTestTransition();
  transition.brainConfig.clusterUUID = 0x761002;
  String serialized, messageBuffer;
  BitseryEngine::serialize(serialized, transition);
  auto ackCount = [&]() {
    uint32_t count = 0;
    forEachMessageInBuffer(master.wBuffer, [&](Message *message) {
      if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState) ++count;
    });
    return count;
  };
  auto submit = [&]() {
    follower.brainHandler(&master, buildBrainMessage(messageBuffer, BrainTopic::replicateMasterAuthorityState, serialized));
  };
  submit();
  suite.expect(follower.pendingRuntimePersistence.size() == 1 && ackCount() == 0 &&
                   follower.statefulServingRuntimeStates.empty(),
               "serving_authority_held_private_payload_has_no_early_apply_or_ack");
  follower.finishRuntimePersistence(false);
  suite.expect(follower.masterAuthorityRuntimeState.generation == 0 &&
                   follower.statefulServingRuntimeStates.empty() && ackCount() == 0,
               "serving_authority_async_failed_persistence_has_no_apply_or_ack");
  submit();
  follower.finishRuntimePersistence(true);
  suite.expect(follower.masterAuthorityRuntimeState.generation == 10 &&
                   follower.statefulServingRuntimeStates.size() == 3 && ackCount() == 1,
               "serving_authority_async_durable_private_payload_precedes_ack");
  follower.brains.erase(&master);
  thisNeuron = previousNeuron;
}

static void testStatefulServingAuthorityFanoutCapability(TestSuite& suite)
{
  ScopedRing ring = {};
  TestBrain master = {};
  master.weAreMaster = true;
  master.nBrains = 2;
  auto transition = servingAuthorityTestTransition();
  master.masterAuthorityRuntimeState = transition.runtimeState;
  master.statefulServingRuntimeStates = transition.servingRuntimeStates;
  master.masterAuthorityRuntimeStateDurable = true;
  master.durableMasterAuthorityRuntimeStateGeneration = transition.runtimeState.generation;
  BrainView peer = {};
  peer.uuid = 0x762001;
  peer.boottimens = 762001;
  peer.ioGeneration = 2;
  peer.connected = true;
  peer.isFixedFile = true;
  peer.fslot = 76;
  peer.registrationFresh = true;
  peer.pendingSend = true;
  master.brains.insert(&peer);
  auto count = [&]() {
    uint32_t frames = 0;
    forEachMessageInBuffer(peer.wBuffer, [&](Message *message) {
      if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState) ++frames;
    });
    return frames;
  };
  master.queueMasterAuthorityRuntimeStateReplication(false);
  suite.expect(count() == 0 && !master.masterAuthorityReplicationByPeer.contains(&peer),
               "serving_authority_normal_fanout_rejects_incapable_peer_without_sent_receipt");
  reserveTransportStream(peer);
  ProdigyTransportTLSStream client = {};
  reserveTransportStream(client);
  if (configureSingleNodeTransportRuntime(suite, "serving_fanout_tls", peer.uuid) &&
      suite.require(peer.beginTransportTLS(true) && client.beginTransportTLS(false) &&
                    completeTransportHandshake(client, peer), "serving_fanout_tls_handshake"))
  {
    peer.tlsPeerVerified = true;
    peer.tlsPeerUUID = peer.uuid;
    peer.clearQueuedSendBytes();
    peer.pendingSend = true;
    peer.pendingSendBytes = 0;
    peer.containerRetirementCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    master.queueMasterAuthorityRuntimeStateReplication(false);
    suite.expect(count() == 0 && !master.masterAuthorityReplicationByPeer.contains(&peer),
                 "serving_authority_normal_fanout_requires_serving_bit_in_addition_to_retirement");
    peer.statefulServingAuthorityCapabilityAcknowledged = true;
    master.queueMasterAuthorityRuntimeStateReplication(false);
    suite.expect(count() == 1 && master.masterAuthorityReplicationByPeer.contains(&peer),
                 "serving_authority_normal_fanout_sends_to_fresh_tls_capable_peer");
    auto& phase = master.masterAuthorityRuntimeState.statefulServingAuthorities.front().phase;
    const auto originalPhase = phase;
    phase = StatefulWorkerTopologyUpgradePhase::relocatingMember;
    peer.memberSeedBootstrapCapabilityAcknowledged = true;
    peer.singleHolderSeedBootstrapCapabilityAcknowledged = true;
    suite.expect(!master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_relocation_requires_separate_capability");
    peer.singleHolderSeedBootstrapCapabilityAcknowledged = false;
    peer.memberRelocationCapabilityAcknowledged = true;
    suite.expect(master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_relocation_accepts_current_capability");
    auto& modes = master.masterAuthorityRuntimeState.statefulServingAuthorities;
    modes.front().pendingRelocations.emplace_back();
    suite.expect(!master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_one_move_peer_cannot_read_reservation_queue");
    peer.sequentialRelocationCapabilityAcknowledged = true;
    suite.expect(master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_queued_moves_require_current_peer_support");
    peer.memberRelocationCapabilityAcknowledged = false;
    suite.expect(!master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_queue_bit_alone_cannot_admit_relocation");
    peer.memberRelocationCapabilityAcknowledged = true;
    peer.sequentialRelocationCapabilityAcknowledged = false;
    modes.front().pendingRelocations.clear();
    const bool originalMode = modes.front().allMasters;
    phase = StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap;
    modes.front().allMasters = false;
    suite.expect(!master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_relocation_receipt_cannot_authorize_single_holder_reseed");
    peer.singleHolderSeedBootstrapCapabilityAcknowledged = true;
    suite.expect(master.peerCanReceiveMasterAuthorityState(&peer),
                 "serving_authority_single_holder_accepts_current_reseed_receipt");
    modes.front().allMasters = originalMode;
    phase = originalPhase;
    peer.clearQueuedSendBytes(); peer.pendingSend = true; peer.pendingSendBytes = 0;
    master.masterAuthorityReplicationByPeer.erase(&peer);
    ++peer.ioGeneration;
    master.queueMasterAuthorityRuntimeStateReplication(false);
    suite.expect(count() == 0 && !master.masterAuthorityReplicationByPeer.contains(&peer),
                 "serving_authority_normal_fanout_rejects_stale_connection_capability");
  }
  master.brains.erase(&peer);
  ProdigyTransportTLSRuntime::clear();
}
