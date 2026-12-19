static void testAsyncLocalBundleRecoveryWitnessRepair(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  BrainBase *savedBrain = thisBrain;
  NeuronBase *savedNeuron = thisNeuron;
  thisBrain = &brain;
  thisNeuron = &self;
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.ignited = true;
  brain.nBrains = 3;
  brain.masterAuthorityEpoch = 17;
  brain.boottimens = 700'100'001;
  brain.masterAuthorityRuntimeState.generation = 51;
  brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 51;
  brain.hasAuthoritativeTopology = true;
  brain.brainConfig.clusterUUID = uint128_t(0x7300);
  const String installedBundle =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  self.uuid = uint128_t(0x7301);
  self.setInstalledBundleDigestForTest(installedBundle);

  Machine machines[3] = {};
  ScopedSocketPair neuronSockets[3] = {};
  const uint128_t machineUUIDs[3] = {
      self.uuid, uint128_t(0x7302), uint128_t(0x7303)};
  bool fixtureReady = true;
  for (uint32_t index = 0; index < 3; ++index)
  {
    fixtureReady = neuronSockets[index].create(
        suite, "local_bundle_witness_repair_neuron_control_socket") && fixtureReady;
    Machine& machine = machines[index];
    machine.uuid = machineUUIDs[index];
    machine.state = MachineState::healthy;
    machine.lifetime = MachineLifetime::owned;
    machine.isBrain = true;
    machine.isThisMachine = index == 0;
    machine.runtimeReady = true;
    machine.storageMB_available = 8192;
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = neuronSockets[index].adoptLeftIntoFixedFileSlot();
    machine.neuron.connected = machine.neuron.fslot >= 0;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(
        machine.uuid, Vector<String>{});
    ClusterMachine topologyMember = {};
    topologyMember.uuid = machine.uuid;
    topologyMember.isBrain = true;
    brain.authoritativeTopology.machines.push_back(topologyMember);

    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID = machine.uuid;
    witness.bundleRegistered = true;
    brain.updateSelfMachineRecoveryWitnesses.push_back(std::move(witness));
    fixtureReady = machine.neuron.connected && fixtureReady;
  }
  brain.updateSelfWorkerExpectedBundleSHA256.assign(installedBundle);
  brain.masterAuthorityRuntimeState.updateSelf = brain.capturePersistentUpdateSelfState();
  suite.require(fixtureReady, "local_bundle_witness_repair_arms_exact_machine_cohort");

  BrainView peers[2] = {};
  ProdigyTransportTLSStream peerTransports[2] = {};
  std::array<uint8_t, 32> peerPSK = {};
  peerPSK.fill(0x73);
  for (uint32_t index = 0; index < 2; ++index)
  {
    BrainView& peer = peers[index];
    peer.uuid = machineUUIDs[index + 1];
    peer.machine = &machines[index + 1];
    peer.boottimens = 730'000'010 + index;
    peer.ioGeneration = 1;
    peer.transportEpoch = 1;
    peer.version = ProdigyBinaryVersion;
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = 60 + index;
    peer.registrationFresh = true;
    peer.existingMasterUUID = self.uuid;
    reserveTransportStream(peer);
    reserveTransportStream(peerTransports[index]);
    fixtureReady = peer.beginTransportAEGIS(
                       false, peerPSK.data(), "local-bundle-witness-repair-peer"_ctv,
                       self.uuid, peer.uuid) &&
        peerTransports[index].beginTransportAEGIS(
            true, peerPSK.data(), "local-bundle-witness-repair-peer"_ctv,
            peer.uuid, self.uuid) &&
        completeTransportHandshake(peer, peerTransports[index]) && fixtureReady;
    peer.containerRetirementCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    brain.brains.insert(&peer);
  }
  suite.require(fixtureReady, "local_bundle_witness_repair_authenticates_exact_brain_cohort");

  String serializedAuthority = {}, authorityDigest = {};
  suite.require(brain.serializeCurrentMasterAuthorityTransition(
                    serializedAuthority, authorityDigest),
                "local_bundle_witness_repair_serializes_current_authority");
  for (BrainView& peer : peers)
  {
    brain.noteMasterAuthorityTransitionSentToPeer(
        &peer, brain.masterAuthorityRuntimeState, authorityDigest);
    ProdigyMasterAuthorityStateTransitionAck acknowledgement = {};
    acknowledgement.generation = brain.masterAuthorityRuntimeState.generation;
    acknowledgement.peerUUID = peer.uuid;
    acknowledgement.peerBootNs = peer.boottimens;
    acknowledgement.transitionDigest.assign(authorityDigest);
    brain.acknowledgeMasterAuthorityTransition(&peer, acknowledgement);
  }
  Mothership mothership = {};
  mothership.isFixedFile = true;
  mothership.fslot = 27;
  brain.activeMotherships.insert(&mothership);
  RepairLocalBundleRecoveryWitness query = {};
  query.action = ProdigyLocalBundleRecoveryWitnessRepairAction::query;
  query.operationUUID = uint128_t(0x7304);
  query.clusterUUID = brain.brainConfig.clusterUUID;
  RepairLocalBundleRecoveryWitness pendingObservation = {};
  suite.require(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, query, pendingObservation) &&
          pendingObservation.success && pendingObservation.witnessPresent &&
          !pendingObservation.eligible && !pendingObservation.completed &&
          pendingObservation.failure.equal(
              "fresh authenticated three-machine fleet observation is incomplete"_ctv) &&
          brain.upgradeAdmissionObservation.receiptVersion != 0 &&
          brain.upgradeAdmissionObservation.expectedPeerGenerations.size() == 2,
      "local_bundle_witness_repair_query_owns_fresh_fleet_observation");

  auto& observation = brain.upgradeAdmissionObservation;
  for (BrainView& peer : peers)
  {
    ProdigyUpgradeAdmissionPeerObservation response = {};
    response.brainUUID = peer.uuid;
    response.machineUUID = peer.uuid;
    response.receiptVersion = observation.receiptVersion;
    response.authorityGeneration = observation.authorityGeneration;
    response.requesterTransportGeneration = peer.ioGeneration;
    response.masterUUID = self.uuid;
    response.masterBootNs = brain.boottimens;
    response.nonce = observation.nonce;
    response.observedAtMs = observation.requestedAtMs;
    response.codeSupportsSerialFollowers = true;
    response.localInstalledBundleVerified = true;
    response.stateUploadFresh = true;
    response.authorityAcknowledged = true;
    response.recoveryWitnessAcknowledged = true;
    response.installedBundleSHA256.assign(installedBundle);
    observation.received.insert_or_assign(peer.uuid, std::move(response));
  }
  MothershipUpgradeAdmissionReport admission = {};
  brain.collectUpgradeAdmissionReport(admission);
  suite.require(admission.observationComplete && admission.authorityAcknowledged &&
                    admission.recoveryWitnessAcknowledged &&
                    admission.commissionedPeerTransportVerified &&
                    admission.fleetBundleDigestsFresh && admission.fleetInventoriesFresh &&
                    admission.peers.size() == 3 &&
                    admission.masterApprovedBundleSHA256.equals(installedBundle),
                "local_bundle_witness_repair_completes_fresh_exact_fleet_receipt");
  RepairLocalBundleRecoveryWitness queryResponse = {};
  suite.require(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, query, queryResponse) &&
          queryResponse.success && queryResponse.witnessPresent && queryResponse.eligible &&
          !queryResponse.completed &&
          prodigyLocalBundleRecoveryWitnessRepairScopeValid(queryResponse.scope) &&
          queryResponse.scope.operationUUID == query.operationUUID &&
          queryResponse.scope.clusterUUID == query.clusterUUID &&
          queryResponse.scope.machines.size() == 3,
      "local_bundle_witness_repair_query_returns_exact_eligible_scope");
  String queryDigest = {};
  suite.require(
      prodigyLocalBundleRecoveryWitnessRepairScopeSHA256(
          queryResponse.scope, queryDigest) &&
          queryDigest.equals(queryResponse.scopeSHA256),
      "local_bundle_witness_repair_query_scope_is_canonical");

  RepairLocalBundleRecoveryWitness retire = query;
  retire.action = ProdigyLocalBundleRecoveryWitnessRepairAction::retire;
  retire.scopeSHA256.assign(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  RepairLocalBundleRecoveryWitness stale = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, retire, stale) &&
          !stale.success &&
          stale.failure.equal(
              "local bundle recovery witness repair query receipt is stale or mismatched"_ctv) &&
          brain.updateSelfMachineRecoveryWitnesses.size() == 3,
      "local_bundle_witness_repair_rejects_stale_scope_without_mutation");

  retire.scopeSHA256 = queryResponse.scopeSHA256;
  const ProdigyPersistentUpdateSelfState before = brain.capturePersistentUpdateSelfState();
  brain.holdRuntimePersistence = true;
  auto dispatchRetire = [&]() {
    mothership.wBuffer.clear();
    String payload = {}, frame = {};
    auto mutableRequest = retire;
    BitseryEngine::serialize(payload, mutableRequest);
    brain.mothershipHandler(
        &mothership,
        buildMothershipMessage(
            frame, MothershipTopic::repairLocalBundleRecoveryWitness, payload));
  };
  dispatchRetire();
  suite.require(mothership.wBuffer.empty() &&
                    brain.pendingRuntimePersistence.size() == 1 &&
                    brain.updateSelfWorkerExpectedBundleSHA256.empty() &&
                    brain.updateSelfMachineRecoveryWitnesses.empty(),
                "local_bundle_witness_repair_waits_for_durable_commit");
  brain.finishRuntimePersistence(false);
  RepairLocalBundleRecoveryWitness failed = {};
  suite.expect(
      extractAsyncRequestResponse(
          mothership.wBuffer,
          MothershipTopic::repairLocalBundleRecoveryWitness,
          failed) &&
          !failed.success && !failed.completed && failed.witnessPresent &&
          failed.failure.equal(
              "local bundle recovery witness repair durable commit failed"_ctv) &&
          equalSerializedObjects(before, brain.capturePersistentUpdateSelfState()) &&
          !brain.masterAuthorityRuntimeState.taskExecutions.contains(
              prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID),
      "local_bundle_witness_repair_failed_commit_restores_witness_and_receipt");

  dispatchRetire();
  suite.require(mothership.wBuffer.empty() &&
                    brain.pendingRuntimePersistence.size() == 1,
                "local_bundle_witness_repair_lost_response_waits_for_commit");
  brain.activeMotherships.erase(&mothership);
  brain.finishRuntimePersistence(true);
  suite.require(mothership.wBuffer.empty() &&
                    brain.updateSelfWorkerExpectedBundleSHA256.empty() &&
                    brain.updateSelfMachineRecoveryWitnesses.empty(),
                "local_bundle_witness_repair_lost_response_commits_only_witness_retirement");

  String authorityBytes = {};
  auto authorityCopy = brain.masterAuthorityRuntimeState;
  ProdigyMasterAuthorityRuntimeState reloadedAuthority = {};
  ProdigyLocalBundleRecoveryWitnessRepairJournal reloadedJournal = {};
  suite.require(
      BitseryEngine::serialize(authorityBytes, authorityCopy) &&
          BitseryEngine::deserializeSafe(authorityBytes, reloadedAuthority) &&
          brain.decodeLocalBundleRecoveryWitnessRepairJournal(
              reloadedAuthority, reloadedJournal) &&
          reloadedJournal.receipts.size() == 1 &&
          prodigyLocalBundleRecoveryWitnessRepairReceiptValid(
              reloadedJournal.receipts.front()) &&
          !brain.hasUpdateSelfRecoveryWitness(reloadedAuthority.updateSelf),
      "local_bundle_witness_repair_receipt_and_retirement_survive_authority_reload");
  brain.masterAuthorityRuntimeState = std::move(reloadedAuthority);
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration =
      brain.masterAuthorityRuntimeState.generation;
  brain.activeMotherships.insert(&mothership);

  RepairLocalBundleRecoveryWitness replay = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, retire, replay) &&
          replay.success && replay.idempotent && replay.completed &&
          replay.scopeSHA256.equals(retire.scopeSHA256) &&
          replay.durableGeneration ==
              reloadedJournal.receipts.front().retiredAtAuthorityGeneration,
      "local_bundle_witness_repair_lost_response_retry_replays_exact_receipt");

  auto collision = retire;
  collision.scopeSHA256.assign(
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  RepairLocalBundleRecoveryWitness collisionResponse = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, collision, collisionResponse) &&
          !collisionResponse.success &&
          collisionResponse.failure.equal(
              "local bundle recovery witness repair operation UUID collision"_ctv),
      "local_bundle_witness_repair_rejects_operation_uuid_scope_collision");

  auto absentQuery = query;
  absentQuery.operationUUID = uint128_t(0x7305);
  RepairLocalBundleRecoveryWitness absent = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, absentQuery, absent) &&
          absent.success && !absent.witnessPresent && !absent.eligible &&
          !absent.completed &&
          absent.failure.equal("local bundle recovery witness is absent"_ctv) &&
          !brain.pruneExpiredTaskExecutionRecords(INT64_MAX) &&
          brain.masterAuthorityRuntimeState.taskExecutions.contains(
              prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID),
      "local_bundle_witness_repair_terminal_journal_is_nonexpiring");

  auto legacyJournal = reloadedJournal;
  legacyJournal.protocolVersion =
      ProdigyLocalBundleRecoveryWitnessRepairJournal::legacyVersion;
  String legacyJournalBytes = {};
  ProdigyLocalBundleRecoveryWitnessRepairJournal decodedLegacyJournal = {};
  suite.expect(
      prodigyLocalBundleRecoveryWitnessRepairJournalValid(legacyJournal) &&
          BitseryEngine::serialize(legacyJournalBytes, legacyJournal) &&
          BitseryEngine::deserializeSafe(legacyJournalBytes, decodedLegacyJournal) &&
          prodigyLocalBundleRecoveryWitnessRepairJournalValid(decodedLegacyJournal) &&
          decodedLegacyJournal.protocolVersion ==
              ProdigyLocalBundleRecoveryWitnessRepairJournal::legacyVersion,
      "local_bundle_witness_repair_reads_legacy_same_bundle_journal");

  // Reproduce the post-upgrade deadlock: every current Neuron attests one
  // newer bundle, while the durable update-self coordinator still owns an
  // all-machine terminal witness for the released predecessor. The captured
  // identities have canonical owners or fresh authenticated absence proofs.
  // A fully projectable historical inventory must not prevent the dormant
  // witness from retiring after the installed bundle has advanced.
  constexpr uint16_t retainedApplicationID = 63114;
  ApplicationDeployment retainedDeployment = {};
  retainedDeployment.plan = makeDeploymentPlan(retainedApplicationID, 1);
  retainedDeployment.plan.config.containerBlobSHA256.assign(
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"_ctv);
  retainedDeployment.plan.config.containerBlobBytes = 4096;
  retainedDeployment.state = DeploymentState::running;
  const uint64_t retainedDeploymentID =
      retainedDeployment.plan.config.deploymentID();
  brain.deployments.insert_or_assign(retainedDeploymentID, &retainedDeployment);
  brain.deploymentsByApp.insert_or_assign(
      retainedApplicationID, &retainedDeployment);
  brain.deploymentPlans.insert_or_assign(
      retainedDeploymentID, retainedDeployment.plan);

  ContainerView retainedContainer = {};
  retainedContainer.uuid = uint128_t(0x7307);
  retainedContainer.applicationID = retainedApplicationID;
  retainedContainer.deploymentID = retainedDeploymentID;
  retainedContainer.machine = &machines[0];
  retainedContainer.fragment = 7;
  retainedContainer.lifetime = ApplicationLifetime::base;
  retainedContainer.state = ContainerState::healthy;
  retainedContainer.runtimeReady = true;
  retainedContainer.createdAtMs = 7'307;
  brain.brainConfig.datacenterFragment = 0x73;
  for (uint32_t index = 0; index < 3; ++index)
  {
    machines[index].fragment = 0x7301 + index;
    brain.masterAuthorityRuntimeState.machineFragmentAssignments.push_back(
        {machines[index].uuid, machines[index].fragment});
  }

  retainedContainer.setMeshAddress(
      container_network_subnet6,
      brain.brainConfig.datacenterFragment,
      machines[0].fragment,
      retainedContainer.fragment);
  retainedContainer.addresses.emplace_back(
      retainedContainer.meshAddress, uint8_t(128));
  retainedDeployment.containers.insert(&retainedContainer);
  machines[0].upsertContainerIndexEntry(
      retainedDeploymentID, &retainedContainer);
  brain.containers.insert_or_assign(
      retainedContainer.uuid, &retainedContainer);

  NeuronContainerBootstrap canonicalBootstrap = {};
  canonicalBootstrap.plan.uuid = retainedContainer.uuid;
  canonicalBootstrap.plan.config = retainedDeployment.plan.config;
  canonicalBootstrap.plan.fragment = retainedContainer.fragment;
  canonicalBootstrap.plan.addresses = retainedContainer.addresses;
  String serializedCanonicalBootstrap = {};
  suite.require(
      BitseryEngine::serialize(serializedCanonicalBootstrap, canonicalBootstrap),
      "local_bundle_witness_repair_serializes_canonical_superseded_bootstrap");

  NeuronContainerBootstrap absentBootstrap = canonicalBootstrap;
  absentBootstrap.plan.uuid = uint128_t(0x7308);
  absentBootstrap.plan.config = retainedDeployment.plan.config;
  String serializedAbsentBootstrap = {};
  suite.require(
      BitseryEngine::serialize(serializedAbsentBootstrap, absentBootstrap),
      "local_bundle_witness_repair_serializes_absent_retained_bootstrap");

  const String supersededBundle =
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"_ctv;
  brain.updateSelfWorkerExpectedBundleSHA256 = supersededBundle;
  brain.updateSelfWorkerFailure.assign(
      "local post-exec bundle digest mismatch"_ctv);
  for (uint128_t machineUUID : machineUUIDs)
  {
    brain.updateSelfWorkerMachineUUIDs.insert(machineUUID);
    brain.updateSelfWorkerStagedMachineUUIDs.insert(machineUUID);
    brain.updateSelfWorkerTransitionIssuedMachineUUIDs.insert(machineUUID);
    brain.updateSelfWorkerRebootedMachineUUIDs.insert(machineUUID);
  }
  brain.updateSelfWorkerStateUploadedMachineUUIDs.insert(machineUUIDs[1]);
  brain.updateSelfWorkerStateUploadedMachineUUIDs.insert(machineUUIDs[2]);
  brain.updateSelfMachineRecoveryWitnesses.clear();
  for (uint32_t index = 0; index < 3; ++index)
  {
    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID = machines[index].uuid;
    witness.bundleRegistered = false;
    if (index == 0)
    {
      witness.containerBootstraps.push_back(serializedCanonicalBootstrap);
      witness.containerBootstraps.push_back(serializedAbsentBootstrap);
    }
    brain.updateSelfMachineRecoveryWitnesses.push_back(std::move(witness));
    if (index != 0)
    {
      machines[index].neuron.verifiedInstalledBundleSHA256.assign(installedBundle);
      machines[index].neuron.verifiedInstalledBundleIOGeneration =
          machines[index].neuron.ioGeneration;
      machines[index].neuron.verifiedInstalledBundleAuthorityEpoch =
          brain.masterAuthorityEpoch;
    }
  }
  brain.recoveringPersistedNeuronInventory = true;
  ++brain.masterAuthorityRuntimeState.generation;
  brain.masterAuthorityRuntimeState.updateSelf =
      brain.capturePersistentUpdateSelfState();
  brain.masterAuthorityRuntimeState.updateSelfFollowerConcurrency = 1;
  brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys = {
      peers[0].uuid, peers[1].uuid};
  brain.masterAuthorityRuntimeState.updateSelfFollowerReadyPeerKeys = {
      peers[0].uuid};
  brain.restoreUpdateSelfFollowerConcurrencyState(
      brain.masterAuthorityRuntimeState);
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration =
      brain.masterAuthorityRuntimeState.generation;

  String canonicalWitnessProjectionFailure = {};
  suite.require(
      brain.durableRecoveryWitnessBootstrapsProjectable(
          &machines[0],
          brain.updateSelfMachineRecoveryWitnesses.front().containerBootstraps,
          canonicalWitnessProjectionFailure) &&
          canonicalWitnessProjectionFailure.empty(),
      "local_bundle_witness_repair_projects_fully_canonical_superseded_inventory");

  serializedAuthority.clear();
  authorityDigest.clear();
  suite.require(
      brain.serializeCurrentMasterAuthorityTransition(
          serializedAuthority, authorityDigest),
      "local_bundle_witness_repair_serializes_superseded_authority");
  for (BrainView& peer : peers)
  {
    brain.noteMasterAuthorityTransitionSentToPeer(
        &peer, brain.masterAuthorityRuntimeState, authorityDigest);
    ProdigyMasterAuthorityStateTransitionAck acknowledgement = {};
    acknowledgement.generation = brain.masterAuthorityRuntimeState.generation;
    acknowledgement.peerUUID = peer.uuid;
    acknowledgement.peerBootNs = peer.boottimens;
    acknowledgement.transitionDigest.assign(authorityDigest);
    brain.acknowledgeMasterAuthorityTransition(&peer, acknowledgement);
  }

  RepairLocalBundleRecoveryWitness supersededQuery = query;
  supersededQuery.operationUUID = uint128_t(0x7306);
  for (Machine& machine : machines)
  {
    machine.neuron.wBuffer.clear();
    machine.stateUploadRequestPending = false;
    machine.stateUploadRequestIOGeneration = 0;
  }
  brain.queueNeuronStateUploadForMachine(&machines[0]);
  suite.expect(
      machines[0].stateUploadRequestPending &&
          machines[0].stateUploadRequestIOGeneration ==
              machines[0].neuron.ioGeneration &&
          !machines[0].neuron.wBuffer.empty() &&
          !brain.persistedMachineInventoryUploaded.contains(machines[0].uuid),
      "local_bundle_witness_repair_requests_observation_without_projecting_stale_bootstraps");
  machines[0].neuron.wBuffer.clear();
  machines[0].stateUploadRequestPending = false;
  machines[0].stateUploadRequestIOGeneration = 0;
  machines[0].runtimeReady = true;

  RepairLocalBundleRecoveryWitness missingAbsenceProof = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, missingAbsenceProof) &&
          missingAbsenceProof.success && missingAbsenceProof.witnessPresent &&
          !missingAbsenceProof.eligible &&
          missingAbsenceProof.failure.equal(
              "superseded local bundle witness identity lacks a canonical retained owner or fresh authenticated fleet-absence proof"_ctv),
      "local_bundle_witness_repair_rejects_absent_identity_without_fresh_fleet_proof");

  for (Machine& machine : machines)
  {
    machine.runtimeReady = true;
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    auto& inventory = brain.containerRetirementInventoryByMachine[machine.uuid];
    inventory.authorityEpoch = brain.masterAuthorityEpoch;
    inventory.ioGeneration = machine.neuron.ioGeneration;
    inventory.present.clear();
  }
  brain.containerRetirementInventoryByMachine[machines[2].uuid].present.insert(
      absentBootstrap.plan.uuid);
  RepairLocalBundleRecoveryWitness conflictingAbsenceProof = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, conflictingAbsenceProof) &&
          conflictingAbsenceProof.success && conflictingAbsenceProof.witnessPresent &&
          !conflictingAbsenceProof.eligible &&
          conflictingAbsenceProof.failure.equal(
              "superseded local bundle witness identity lacks a canonical retained owner or fresh authenticated fleet-absence proof"_ctv),
      "local_bundle_witness_repair_rejects_identity_reported_by_another_machine");
  brain.containerRetirementInventoryByMachine[machines[2].uuid].present.erase(
      absentBootstrap.plan.uuid);
  RepairLocalBundleRecoveryWitness supersededResponse = {};
  suite.require(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, supersededResponse) &&
          supersededResponse.success && supersededResponse.witnessPresent &&
          supersededResponse.eligible && !supersededResponse.completed &&
          prodigyLocalBundleRecoveryWitnessRepairScopeSuperseded(
              supersededResponse.scope) &&
          supersededResponse.scope.installedBundleSHA256.equals(installedBundle) &&
          supersededResponse.scope.witnessExpectedBundleSHA256.equals(
              supersededBundle) &&
          std::all_of(
              supersededResponse.scope.machines.begin(),
              supersededResponse.scope.machines.end(),
              [](const auto& machine) { return !machine.bundleRegistered; }),
      "local_bundle_witness_repair_queries_exact_superseded_scope");

  brain.updateSelfTransitionIssuedPeerKeys.erase(peers[0].uuid);
  brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys = {
      peers[1].uuid};
  RepairLocalBundleRecoveryWitness readyWithoutIssued = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, readyWithoutIssued) &&
          readyWithoutIssued.success && readyWithoutIssued.witnessPresent &&
          !readyWithoutIssued.eligible &&
          readyWithoutIssued.failure.equal(
              "superseded local bundle follower progress differs from durable witness cohort"_ctv),
      "local_bundle_witness_repair_rejects_ready_follower_without_durable_issue");
  brain.updateSelfTransitionIssuedPeerKeys.insert(peers[0].uuid);
  brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys = {
      peers[0].uuid, peers[1].uuid};

  const uint128_t unknownFollower = uint128_t(0x73ff);
  brain.updateSelfTransitionIssuedPeerKeys.erase(peers[1].uuid);
  brain.updateSelfTransitionIssuedPeerKeys.insert(unknownFollower);
  brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys = {
      peers[0].uuid, unknownFollower};
  RepairLocalBundleRecoveryWitness foreignFollower = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, foreignFollower) &&
          foreignFollower.success && foreignFollower.witnessPresent &&
          !foreignFollower.eligible &&
          foreignFollower.failure.equal(
              "superseded local bundle follower progress differs from durable witness cohort"_ctv),
      "local_bundle_witness_repair_rejects_foreign_durable_follower_progress");
  brain.updateSelfTransitionIssuedPeerKeys.erase(unknownFollower);
  brain.updateSelfTransitionIssuedPeerKeys.insert(peers[1].uuid);
  brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys = {
      peers[0].uuid, peers[1].uuid};

  brain.updateSelfTransitionSentPeerKeys.insert(peers[1].uuid);
  RepairLocalBundleRecoveryWitness sentTransition = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, sentTransition) &&
          sentTransition.success && sentTransition.witnessPresent &&
          !sentTransition.eligible &&
          sentTransition.failure.equal(
              "superseded local bundle persistence or transition continuation is active"_ctv),
      "local_bundle_witness_repair_rejects_process_local_follower_transition");
  brain.updateSelfTransitionSentPeerKeys.clear();

  brain.updateSelfPersistencePending = 1;
  RepairLocalBundleRecoveryWitness activeCoordinator = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, activeCoordinator) &&
          activeCoordinator.success && activeCoordinator.witnessPresent &&
          !activeCoordinator.eligible &&
          activeCoordinator.failure.equal(
              "superseded local bundle persistence or transition continuation is active"_ctv),
      "local_bundle_witness_repair_rejects_active_superseded_coordinator");
  brain.updateSelfPersistencePending = 0;

  const String currentThirdDigest =
      machines[2].neuron.verifiedInstalledBundleSHA256;
  machines[2].neuron.verifiedInstalledBundleSHA256.assign(
      "9999999999999999999999999999999999999999999999999999999999999999"_ctv);
  RepairLocalBundleRecoveryWitness mixedBundle = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededQuery, mixedBundle) &&
          mixedBundle.success && mixedBundle.witnessPresent &&
          !mixedBundle.eligible,
      "local_bundle_witness_repair_rejects_mixed_current_bundle_cohort");
  machines[2].neuron.verifiedInstalledBundleSHA256 = currentThirdDigest;

  RepairLocalBundleRecoveryWitness supersededRetire = supersededQuery;
  supersededRetire.action =
      ProdigyLocalBundleRecoveryWitnessRepairAction::retire;
  supersededRetire.scopeSHA256.assign(
      "8888888888888888888888888888888888888888888888888888888888888888"_ctv);
  const ProdigyPersistentUpdateSelfState supersededBefore =
      brain.capturePersistentUpdateSelfState();
  const uint8_t supersededFollowerConcurrencyBefore =
      brain.updateSelfFollowerConcurrency;
  const auto supersededIssuedBefore =
      brain.updateSelfTransitionIssuedPeerKeys;
  const auto supersededReadyBefore =
      brain.updateSelfFollowerReadyPeerKeys;
  const uint8_t supersededDurableFollowerConcurrencyBefore =
      brain.masterAuthorityRuntimeState.updateSelfFollowerConcurrency;
  const auto supersededDurableIssuedBefore =
      brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys;
  const auto supersededDurableReadyBefore =
      brain.masterAuthorityRuntimeState.updateSelfFollowerReadyPeerKeys;
  const auto samePeerKeys = [](const auto& left, const auto& right) {
    return left.size() == right.size() &&
        std::all_of(left.begin(), left.end(), [&](uint128_t peerKey) {
          return right.contains(peerKey);
        });
  };
  const auto supersededFollowerProgressRestored = [&]() {
    return brain.updateSelfFollowerConcurrency ==
            supersededFollowerConcurrencyBefore &&
        samePeerKeys(brain.updateSelfTransitionIssuedPeerKeys,
                     supersededIssuedBefore) &&
        samePeerKeys(brain.updateSelfFollowerReadyPeerKeys,
                     supersededReadyBefore) &&
        brain.masterAuthorityRuntimeState.updateSelfFollowerConcurrency ==
            supersededDurableFollowerConcurrencyBefore &&
        brain.masterAuthorityRuntimeState.updateSelfFollowerTransitionIssuedPeerKeys ==
            supersededDurableIssuedBefore &&
        brain.masterAuthorityRuntimeState.updateSelfFollowerReadyPeerKeys ==
            supersededDurableReadyBefore;
  };
  RepairLocalBundleRecoveryWitness staleSuperseded = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededRetire, staleSuperseded) &&
          !staleSuperseded.success &&
          staleSuperseded.failure.equal(
              "local bundle recovery witness repair query receipt is stale or mismatched"_ctv) &&
          equalSerializedObjects(
              supersededBefore, brain.capturePersistentUpdateSelfState()) &&
          supersededFollowerProgressRestored(),
      "local_bundle_witness_repair_rejects_stale_superseded_scope_without_mutation");

  supersededRetire.scopeSHA256 = supersededResponse.scopeSHA256;
  auto dispatchSupersededRetire = [&]() {
    mothership.wBuffer.clear();
    String payload = {}, frame = {};
    auto mutableRequest = supersededRetire;
    BitseryEngine::serialize(payload, mutableRequest);
    brain.mothershipHandler(
        &mothership,
        buildMothershipMessage(
            frame, MothershipTopic::repairLocalBundleRecoveryWitness, payload));
  };
  brain.holdRuntimePersistence = true;
  dispatchSupersededRetire();
  suite.require(
      mothership.wBuffer.empty() &&
          brain.pendingRuntimePersistence.size() == 1 &&
          !brain.hasUpdateSelfRecoveryWitness(
              brain.capturePersistentUpdateSelfState()) &&
          brain.updateSelfFollowerConcurrency == 0 &&
          brain.updateSelfTransitionIssuedPeerKeys.empty() &&
          brain.updateSelfFollowerReadyPeerKeys.empty() &&
          brain.masterAuthorityRuntimeState.updateSelfFollowerConcurrency == 0 &&
          brain.masterAuthorityRuntimeState
              .updateSelfFollowerTransitionIssuedPeerKeys.empty() &&
          brain.masterAuthorityRuntimeState.updateSelfFollowerReadyPeerKeys.empty(),
      "local_bundle_witness_repair_superseded_retirement_waits_for_commit");
  brain.finishRuntimePersistence(false);
  RepairLocalBundleRecoveryWitness failedSuperseded = {};
  suite.expect(
      extractAsyncRequestResponse(
          mothership.wBuffer,
          MothershipTopic::repairLocalBundleRecoveryWitness,
          failedSuperseded) &&
          !failedSuperseded.success && failedSuperseded.witnessPresent &&
          prodigyPersistentUpdateSelfStatesEquivalent(
              supersededBefore, brain.capturePersistentUpdateSelfState()) &&
          supersededFollowerProgressRestored(),
      "local_bundle_witness_repair_failed_superseded_commit_restores_full_coordinator");

  dispatchSupersededRetire();
  suite.require(
      mothership.wBuffer.empty() &&
          brain.pendingRuntimePersistence.size() == 1,
      "local_bundle_witness_repair_superseded_retry_waits_for_commit");
  for (Machine& machine : machines) machine.neuron.connected = false;
  brain.finishRuntimePersistence(true);
  RepairLocalBundleRecoveryWitness completedSuperseded = {};
  const ProdigyPersistentUpdateSelfState emptyCoordinator = {};
  ProdigyLocalBundleRecoveryWitnessRepairJournal completedJournal = {};
  suite.expect(
      extractAsyncRequestResponse(
          mothership.wBuffer,
          MothershipTopic::repairLocalBundleRecoveryWitness,
          completedSuperseded) &&
          completedSuperseded.success && completedSuperseded.completed &&
          equalSerializedObjects(
              emptyCoordinator, brain.capturePersistentUpdateSelfState()) &&
          brain.updateSelfFollowerConcurrency == 0 &&
          brain.updateSelfTransitionIssuedPeerKeys.empty() &&
          brain.updateSelfFollowerReadyPeerKeys.empty() &&
          brain.masterAuthorityRuntimeState.updateSelfFollowerConcurrency == 0 &&
          brain.masterAuthorityRuntimeState
              .updateSelfFollowerTransitionIssuedPeerKeys.empty() &&
          brain.masterAuthorityRuntimeState.updateSelfFollowerReadyPeerKeys.empty() &&
          brain.recoveringPersistedNeuronInventory &&
          std::all_of(
              std::begin(machines), std::end(machines),
              [](const Machine& machine) {
                return !machine.runtimeReady &&
                    machine.stateUploadRequestPending;
              }) &&
          brain.decodeLocalBundleRecoveryWitnessRepairJournal(
              brain.masterAuthorityRuntimeState, completedJournal) &&
          completedJournal.protocolVersion ==
              ProdigyLocalBundleRecoveryWitnessRepairJournal::version &&
          completedJournal.receipts.size() == 2 &&
          prodigyLocalBundleRecoveryWitnessRepairScopeSuperseded(
              completedJournal.receipts.back().scope),
      "local_bundle_witness_repair_commits_superseded_receipt_and_requeues_fresh_inventory");

  // A completed superseded receipt must also retire the old witness if an
  // old local snapshot projects it again. Its cached bundle payload alone is
  // not an active coordinator: it belongs to the installed release, not the
  // superseded expected bundle recorded by the witness.
  ProdigyPersistentUpdateSelfState retiredWitness = supersededBefore;
  retiredWitness.state = uint8_t(ProdigyPersistentUpdateSelfState::Phase::idle);
  retiredWitness.expectedEchos = retiredWitness.bundleEchos = retiredWitness.relinquishEchos = 0;
  retiredWitness.plannedMasterPeerKey = retiredWitness.pendingDesignatedMasterPeerKey = 0;
  retiredWitness.useStagedBundleOnly = false;
  retiredWitness.bundleEchoPeerKeys.clear();
  retiredWitness.relinquishEchoPeerKeys.clear();
  retiredWitness.followerBootNsByPeerKey.clear();
  retiredWitness.followerRebootedPeerKeys.clear();
  retiredWitness.workerFailure.clear();
  retiredWitness.workerMachineUUIDs.clear();
  retiredWitness.workerStagedMachineUUIDs.clear();
  retiredWitness.workerTransitionIssuedMachineUUIDs.clear();
  retiredWitness.workerRebootedMachineUUIDs.clear();
  retiredWitness.workerStateUploadedMachineUUIDs.clear();
  retiredWitness.bundleBlob.assign("retired installed bundle cache"_ctv);
  suite.expect(
      brain.localBundleRecoveryWitnessRetiredByAuthority(
          brain.masterAuthorityRuntimeState, retiredWitness),
      "local_bundle_witness_repair_completed_receipt_retires_idle_stale_witness_with_cached_bundle");
  auto activeRetiredWitness = retiredWitness;
  activeRetiredWitness.state = uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos);
  suite.expect(
      !brain.localBundleRecoveryWitnessRetiredByAuthority(
          brain.masterAuthorityRuntimeState, activeRetiredWitness),
      "local_bundle_witness_repair_completed_receipt_preserves_active_stale_coordinator");
  String matchingCacheDigest = {};
  suite.require(
      prodigyComputeSHA256Hex(retiredWitness.bundleBlob, matchingCacheDigest),
      "local_bundle_witness_repair_hashes_cached_bundle_for_active_target_guard");
  auto targetMatchingCache = retiredWitness;
  targetMatchingCache.workerExpectedBundleSHA256 = matchingCacheDigest;
  auto targetJournal = completedJournal;
  targetJournal.receipts.back().scope.witnessExpectedBundleSHA256 = matchingCacheDigest;
  suite.require(prodigyLocalBundleRecoveryWitnessRepairScopeSHA256(
                    targetJournal.receipts.back().scope, targetJournal.receipts.back().scopeSHA256),
                "local_bundle_witness_repair_binds_reused_target_receipt");
  auto targetAuthority = brain.masterAuthorityRuntimeState;
  targetAuthority.taskExecutions.at(
      prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID).fingerprint.clear();
  suite.require(BitseryEngine::serialize(
                    targetAuthority.taskExecutions.at(
                        prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID).fingerprint,
                    targetJournal),
                "local_bundle_witness_repair_encodes_reused_target_receipt");
  suite.expect(
      !brain.localBundleRecoveryWitnessRetiredByAuthority(
          targetAuthority, targetMatchingCache),
      "local_bundle_witness_repair_completed_receipt_preserves_cached_target_bundle");
  auto futureReceiptAuthority = brain.masterAuthorityRuntimeState;
  futureReceiptAuthority.generation = completedJournal.receipts.back().retiredAtAuthorityGeneration - 1;
  suite.expect(!brain.localBundleRecoveryWitnessRetiredByAuthority(
                   futureReceiptAuthority, retiredWitness),
               "local_bundle_witness_repair_rejects_future_retirement_generation");
  auto corruptReceiptAuthority = brain.masterAuthorityRuntimeState;
  corruptReceiptAuthority.taskExecutions.at(
      prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID).fingerprint.assign("invalid-journal"_ctv);
  suite.expect(!brain.localBundleRecoveryWitnessRetiredByAuthority(
                   corruptReceiptAuthority, retiredWitness),
               "local_bundle_witness_repair_rejects_invalid_retirement_journal");
  auto wrongBootstrap = retiredWitness;
  suite.require(!wrongBootstrap.machineRecoveryWitnesses.empty() &&
                    !wrongBootstrap.machineRecoveryWitnesses.front().containerBootstraps.empty(),
                "local_bundle_witness_repair_retired_witness_has_bootstrap_guard_fixture");
  if (!wrongBootstrap.machineRecoveryWitnesses.empty() &&
      !wrongBootstrap.machineRecoveryWitnesses.front().containerBootstraps.empty())
  {
    wrongBootstrap.machineRecoveryWitnesses.front().containerBootstraps.front().assign("wrong-bootstrap"_ctv);
    suite.expect(
        !brain.localBundleRecoveryWitnessRetiredByAuthority(
            brain.masterAuthorityRuntimeState, wrongBootstrap),
        "local_bundle_witness_repair_completed_receipt_rejects_wrong_bootstrap_scope");
  }
  ProdigyPersistentMasterAuthorityPackage staleColdPackage = {};
  staleColdPackage.runtimeState = brain.masterAuthorityRuntimeState;
  staleColdPackage.runtimeState.updateSelf = retiredWitness;
  staleColdPackage.runtimeState.updateSelfFollowerConcurrency = 1;
  StreamingTestBrain coldRestore = {};
  coldRestore.brainConfig = brain.brainConfig;
  suite.require(
      coldRestore.applyPersistentMasterAuthorityPackage(staleColdPackage),
      "local_bundle_witness_repair_cold_restore_accepts_completed_superseded_receipt");
  suite.expect(
      !coldRestore.hasUpdateSelfRecoveryWitness(
          coldRestore.capturePersistentUpdateSelfState()) &&
          coldRestore.updateSelfFollowerConcurrency == 0 &&
          coldRestore.updateSelfTransitionIssuedPeerKeys.empty() &&
          coldRestore.updateSelfFollowerReadyPeerKeys.empty(),
      "local_bundle_witness_repair_cold_restore_discards_retired_witness_and_follower_residue");
  StreamingTestBrain followerProjection = {};
  followerProjection.brainConfig = brain.brainConfig;
  followerProjection.masterAuthorityRuntimeState.generation =
      brain.masterAuthorityRuntimeState.generation - 1;
  followerProjection.restorePersistentUpdateSelfState(retiredWitness);
  followerProjection.updateSelfFollowerConcurrency = 1;
  Brain::PreparedMasterAuthorityRuntimeState preparedFollowerProjection = {};
  suite.require(
      followerProjection.prepareReplicatedMasterAuthorityRuntimeState(
          brain.masterAuthorityRuntimeState, preparedFollowerProjection) &&
          followerProjection.applyPreparedMasterAuthorityRuntimeState(
              std::move(preparedFollowerProjection), false, true),
      "local_bundle_witness_repair_follower_projection_accepts_completed_superseded_receipt");
  suite.expect(
      !followerProjection.hasUpdateSelfRecoveryWitness(
          followerProjection.capturePersistentUpdateSelfState()) &&
          followerProjection.updateSelfFollowerConcurrency == 0 &&
          followerProjection.updateSelfTransitionIssuedPeerKeys.empty() &&
          followerProjection.updateSelfFollowerReadyPeerKeys.empty(),
      "local_bundle_witness_repair_follower_projection_discards_retired_witness_and_follower_residue");

  RepairLocalBundleRecoveryWitness supersededReplay = {};
  suite.expect(
      issueDeploymentLifecycleOperationForTest<
          MothershipTopic::repairLocalBundleRecoveryWitness>(
          brain, mothership, supersededRetire, supersededReplay) &&
          supersededReplay.success && supersededReplay.idempotent &&
          supersededReplay.completed &&
          supersededReplay.scopeSHA256.equals(
              supersededRetire.scopeSHA256),
      "local_bundle_witness_repair_replays_superseded_terminal_receipt");

  if (brain.artifactIO)
  {
    suite.expect(
        quiesceArtifactIOForTest(brain.artifactIO.get()),
        "local_bundle_witness_repair_quiesces_artifact_io");
    brain.artifactIO.reset();
  }

  machines[0].removeContainerIndexEntry(
      retainedDeploymentID, &retainedContainer);
  retainedDeployment.containers.erase(&retainedContainer);
  brain.containers.erase(retainedContainer.uuid);
  brain.deploymentPlans.erase(retainedDeploymentID);
  brain.deploymentsByApp.erase(retainedApplicationID);
  brain.deployments.erase(retainedDeploymentID);

  brain.activeMotherships.erase(&mothership);
  for (uint32_t index = 0; index < 2; ++index) brain.brains.erase(&peers[index]);
  for (uint32_t index = 0; index < 3; ++index)
  {
    brain.persistedMachineStateUploadPlansByMachine.erase(machines[index].uuid);
    brain.persistedMachineInventoryUploaded.erase(machines[index].uuid);
    brain.machinesByUUID.erase(machines[index].uuid);
    brain.machines.erase(&machines[index]);
  }
  thisBrain = savedBrain;
  thisNeuron = savedNeuron;
}

// A promoted master's last recovery commit (the update-self witness removal)
// reaches its Brain peers asynchronously. Retirement reconciliation needs
// every peer's receipt for that generation, so the recovery pass that follows
// the commit stops there. The final receipt must resume it: a quiet recovered
// fleet sends no later inventory that would. Under the authenticated frontier
// election a majority of receipts suffices: a peer that never acknowledges,
// such as a returning master refusing a divergent revision, cannot hold
// recovery forever.
//
// A superseded authority ticket (an older generation refused for writer
// capacity and retried) can still count as pending when the final receipt
// arrives, so that pass stops on durability. Its drain owes no receipt and is
// the last event: it must resume recovery, but not after the epoch moved and
// not before every required receipt is present.
enum class RetirementReceiptTicket : uint8_t { none, drainsAfterFinalReceipt, drainsBeforeFinalReceipt, drainsAfterEpochLoss };

static void testRecoveryResumesOnFinalRetirementAuthorityReceipt(TestSuite& suite, bool frontierElection = false,
    RetirementReceiptTicket ticket = RetirementReceiptTicket::none)
{
  ScopedFreshRing ring = {};
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  BrainBase *savedBrain = thisBrain;
  NeuronBase *savedNeuron = thisNeuron;
  thisBrain = &brain;
  thisNeuron = &self;
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.ignited = true;
  brain.nBrains = 3;
  brain.masterAuthorityEpoch = 19;
  brain.boottimens = 740'100'001;
  brain.masterAuthorityRuntimeState.generation = 42;
  brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 42;
  brain.recoveringPersistedNeuronInventory = false;
  brain.hasAuthoritativeTopology = true;
  brain.brainConfig.clusterUUID = uint128_t(0x7400);
  self.uuid = uint128_t(0x7401);

  const uint128_t brainUUIDs[3] = {self.uuid, uint128_t(0x7402), uint128_t(0x7403)};
  for (uint128_t uuid : brainUUIDs)
  {
    ClusterMachine member = {};
    member.uuid = uuid;
    member.isBrain = true;
    brain.authoritativeTopology.machines.push_back(member);
  }

  bool fixtureReady = true;
  Machine peerMachines[2] = {};
  BrainView peers[2] = {};
  ProdigyTransportTLSStream peerTransports[2] = {};
  std::array<uint8_t, 32> peerPSK = {};
  peerPSK.fill(0x74);
  for (uint32_t index = 0; index < 2; ++index)
  {
    Machine& machine = peerMachines[index];
    machine.uuid = brainUUIDs[index + 1];
    machine.state = MachineState::healthy;
    machine.isBrain = true;
    BrainView& peer = peers[index];
    peer.uuid = machine.uuid;
    peer.machine = &machine;
    peer.boottimens = 740'000'010 + index;
    peer.ioGeneration = 1;
    peer.transportEpoch = 1;
    peer.version = ProdigyBinaryVersion;
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = 62 + index;
    peer.registrationFresh = true;
    peer.existingMasterUUID = self.uuid;
    reserveTransportStream(peer);
    reserveTransportStream(peerTransports[index]);
    fixtureReady = peer.beginTransportAEGIS(
                       false, peerPSK.data(), "recovery-retirement-receipt-peer"_ctv,
                       self.uuid, peer.uuid) &&
        peerTransports[index].beginTransportAEGIS(
            true, peerPSK.data(), "recovery-retirement-receipt-peer"_ctv,
            peer.uuid, self.uuid) &&
        completeTransportHandshake(peer, peerTransports[index]) && fixtureReady;
    peer.containerRetirementCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    brain.brains.insert(&peer);
  }
  suite.require(fixtureReady, "recovery_retirement_receipt_authenticates_brain_peers");
  brain.transportCredentialBootstrapRequired = frontierElection;
  if (frontierElection) brain.hasCompletedInitialMasterElection = true;
  suite.require(brain.authorityElectionRequired() == frontierElection,
                "recovery_retirement_receipt_selects_election_mode");

  // Both peers already have the plan. The DNS wait then observes the
  // retirement authority gate independently of artifact replication.
  constexpr uint16_t applicationID = 63114;
  auto *head = new ApplicationDeployment();
  head->plan = makeDeploymentPlan(applicationID, 1);
  for (const BrainView& peer : peers) head->brainBlobEchoPeerKeys.insert(peer.uuid);
  head->state = DeploymentState::none;
  const uint64_t deploymentID = head->plan.config.deploymentID();
  brain.deployments.insert_or_assign(deploymentID, head);
  brain.deploymentsByApp.insert_or_assign(applicationID, head);
  RoutableResourceLease dnsLease = {};
  dnsLease.kind = RoutableResourceLeaseKind::dnsRecord;
  dnsLease.owner.deploymentID = deploymentID;
  dnsLease.dnsProvider = "cloudflare"_ctv;
  dnsLease.dnsZone = "example.com"_ctv;
  dnsLease.dnsName = "recovery.example.com"_ctv;
  dnsLease.dnsType = "a"_ctv;
  dnsLease.dnsTTL = 300;
  brain.routableResourceLeaseRuntimeState.push_back(dnsLease);

  String serializedAuthority = {}, authorityDigest = {};
  suite.require(brain.serializeCurrentMasterAuthorityTransition(serializedAuthority, authorityDigest),
                "recovery_retirement_receipt_serializes_current_authority");
  for (BrainView& peer : peers)
    brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, authorityDigest);

  brain.recoverDeploymentsAfterNeuronState();
  suite.expect(!brain.containerRetirementAuthorityAcknowledged() &&
                   !brain.deploymentsWaitingForDNS.contains(deploymentID),
               "recovery_waits_for_peer_retirement_authority_receipts");

  auto acknowledge = [&](BrainView& peer) {
    ProdigyMasterAuthorityStateTransitionAck acknowledgement = {};
    acknowledgement.generation = brain.masterAuthorityRuntimeState.generation;
    acknowledgement.peerUUID = peer.uuid;
    acknowledgement.peerBootNs = peer.boottimens;
    acknowledgement.transitionDigest.assign(authorityDigest);
    brain.acknowledgeMasterAuthorityTransition(&peer, acknowledgement);
  };
  // The superseded ticket is an admitted write of an older generation that
  // covers one request; settling it is the writer's durable receipt.
  auto admitSupersededTicket = [&](uint64_t writeEpoch) {
    Brain::MasterAuthorityCommitRequest request = {};
    request.epoch = writeEpoch;
    request.generation = brain.masterAuthorityRuntimeState.generation - 1;
    brain.masterAuthorityCommitCovers.push_back(std::move(request));
    brain.masterAuthorityCommitInFlight = true;
    ++brain.masterAuthorityPersistencePending;
  };
  auto drainSupersededTicket = [&](uint64_t writeEpoch) {
    brain.settleMasterAuthorityCommit(writeEpoch, brain.masterAuthorityRuntimeState.generation - 1,
                                      BrainBase::RuntimePersistenceResult::durable);
  };
  if (ticket != RetirementReceiptTicket::none)
  {
    const uint64_t writeEpoch = brain.masterAuthorityEpoch;
    admitSupersededTicket(writeEpoch);
    acknowledge(peers[0]);
    if (ticket == RetirementReceiptTicket::drainsBeforeFinalReceipt)
    {
      drainSupersededTicket(writeEpoch);
      suite.expect(brain.masterAuthorityPersistencePending == 0 &&
                       !brain.deploymentsWaitingForDNS.contains(deploymentID),
                   "recovery_ticket_drain_without_every_receipt_stays_held");
      acknowledge(peers[1]);
      suite.expect(brain.deploymentsWaitingForDNS.contains(deploymentID),
                   "recovery_resumes_on_final_receipt_after_ticket_drained");
    }
    else
    {
      acknowledge(peers[1]);
      suite.expect(brain.containerRetirementAuthorityAcknowledged() &&
                       !brain.deploymentsWaitingForDNS.contains(deploymentID) &&
                       brain.recoveryAwaitingRetirementAuthorityAck,
                   "recovery_final_receipt_held_by_superseded_authority_ticket");
      if (ticket == RetirementReceiptTicket::drainsAfterEpochLoss) brain.masterAuthorityEpoch += 1;
      drainSupersededTicket(writeEpoch);
      if (ticket == RetirementReceiptTicket::drainsAfterEpochLoss)
        suite.expect(brain.masterAuthorityPersistencePending == 0 &&
                         !brain.deploymentsWaitingForDNS.contains(deploymentID),
                     "recovery_ticket_drain_after_epoch_loss_does_not_resume");
      else
        suite.expect(brain.masterAuthorityPersistencePending == 0 &&
                         brain.deploymentsWaitingForDNS.contains(deploymentID) &&
                         !brain.recoveryAwaitingRetirementAuthorityAck,
                     "recovery_resumes_when_superseded_authority_ticket_drains");
    }
  }
  else
  {
    acknowledge(peers[0]);
    if (frontierElection)
      suite.expect(brain.containerRetirementAuthorityAcknowledged() &&
                       brain.deploymentsWaitingForDNS.contains(deploymentID),
                   "recovery_resumes_on_majority_receipt_under_frontier_election");
    else
      suite.expect(!brain.deploymentsWaitingForDNS.contains(deploymentID),
                   "recovery_stays_held_until_every_peer_receipt");
    acknowledge(peers[1]);
    suite.expect(brain.containerRetirementAuthorityAcknowledged() &&
                     brain.deploymentsWaitingForDNS.contains(deploymentID),
                 "recovery_resumes_on_final_peer_retirement_authority_receipt");
  }

  brain.routableResourceLeaseRuntimeState.clear();
  brain.deploymentsWaitingForDNS.clear();
  brain.deploymentsByApp.erase(applicationID);
  brain.deployments.erase(deploymentID);
  delete head;
  for (BrainView& peer : peers) brain.brains.erase(&peer);
  thisBrain = savedBrain;
  thisNeuron = savedNeuron;
}

// A promoted master's recovery pass can stop at a gate that later opens
// without an event that re-enters recovery: an authority commit superseded by
// a newer generation becomes durable silently, and a resumed rollout's end
// owned every exec-fenced pass taken while it ran. Both must re-drive the
// owed pass so restored deployments never stay in state none.
static void testOwedDeploymentRecoveryIsRedrivenWhenItsGateClears(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  BrainBase *savedBrain = thisBrain;
  NeuronBase *savedNeuron = thisNeuron;
  thisBrain = &brain;
  thisNeuron = &self;
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.ignited = true;
  brain.nBrains = 3;
  brain.masterAuthorityEpoch = 19;
  brain.boottimens = 740'100'001;
  brain.masterAuthorityRuntimeState.generation = 42;
  brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 42;
  brain.recoveringPersistedNeuronInventory = false;
  brain.hasAuthoritativeTopology = true;
  brain.brainConfig.clusterUUID = uint128_t(0x7500);
  self.uuid = uint128_t(0x7501);

  const uint128_t brainUUIDs[3] = {self.uuid, uint128_t(0x7502), uint128_t(0x7503)};
  for (uint128_t uuid : brainUUIDs)
  {
    ClusterMachine member = {};
    member.uuid = uuid;
    member.isBrain = true;
    brain.authoritativeTopology.machines.push_back(member);
  }

  bool fixtureReady = true;
  Machine peerMachines[2] = {};
  BrainView peers[2] = {};
  ProdigyTransportTLSStream peerTransports[2] = {};
  std::array<uint8_t, 32> peerPSK = {};
  peerPSK.fill(0x75);
  for (uint32_t index = 0; index < 2; ++index)
  {
    Machine& machine = peerMachines[index];
    machine.uuid = brainUUIDs[index + 1];
    machine.state = MachineState::healthy;
    machine.isBrain = true;
    BrainView& peer = peers[index];
    peer.uuid = machine.uuid;
    peer.machine = &machine;
    peer.boottimens = 740'000'010 + index;
    peer.ioGeneration = 1;
    peer.transportEpoch = 1;
    peer.version = ProdigyBinaryVersion;
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = 62 + index;
    peer.registrationFresh = true;
    peer.existingMasterUUID = self.uuid;
    reserveTransportStream(peer);
    reserveTransportStream(peerTransports[index]);
    fixtureReady = peer.beginTransportAEGIS(
                       false, peerPSK.data(), "recovery-owed-redrive-peer"_ctv,
                       self.uuid, peer.uuid) &&
        peerTransports[index].beginTransportAEGIS(
            true, peerPSK.data(), "recovery-owed-redrive-peer"_ctv,
            peer.uuid, self.uuid) &&
        completeTransportHandshake(peer, peerTransports[index]) && fixtureReady;
    peer.containerRetirementCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    brain.brains.insert(&peer);
  }
  suite.require(fixtureReady, "recovery_owed_redrive_authenticates_brain_peers");

  // Start with an already replicated plan so only the owed recovery pass
  // can reach the DNS wait, without a new artifact receipt waking it.
  constexpr uint16_t applicationID = 63115;
  auto *head = new ApplicationDeployment();
  head->plan = makeDeploymentPlan(applicationID, 1);
  for (const BrainView& peer : peers) head->brainBlobEchoPeerKeys.insert(peer.uuid);
  head->state = DeploymentState::none;
  const uint64_t deploymentID = head->plan.config.deploymentID();
  brain.deployments.insert_or_assign(deploymentID, head);
  brain.deploymentsByApp.insert_or_assign(applicationID, head);
  RoutableResourceLease dnsLease = {};
  dnsLease.kind = RoutableResourceLeaseKind::dnsRecord;
  dnsLease.owner.deploymentID = deploymentID;
  dnsLease.dnsProvider = "cloudflare"_ctv;
  dnsLease.dnsZone = "example.com"_ctv;
  dnsLease.dnsName = "owed.example.com"_ctv;
  dnsLease.dnsType = "a"_ctv;
  dnsLease.dnsTTL = 300;
  brain.routableResourceLeaseRuntimeState.push_back(dnsLease);

  String serializedAuthority = {}, authorityDigest = {};
  suite.require(brain.serializeCurrentMasterAuthorityTransition(serializedAuthority, authorityDigest),
                "recovery_owed_redrive_serializes_current_authority");
  for (BrainView& peer : peers)
    brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, authorityDigest);

  auto acknowledgeCurrent = [&] {
    String serialized = {}, digest = {};
    if (!brain.serializeCurrentMasterAuthorityTransition(serialized, digest)) return false;
    for (BrainView& peer : peers)
    {
      brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, digest);
      ProdigyMasterAuthorityStateTransitionAck acknowledgement = {};
      acknowledgement.generation = brain.masterAuthorityRuntimeState.generation;
      acknowledgement.peerUUID = peer.uuid;
      acknowledgement.peerBootNs = peer.boottimens;
      acknowledgement.transitionDigest.assign(digest);
      brain.acknowledgeMasterAuthorityTransition(&peer, acknowledgement);
    }
    return brain.containerRetirementAuthorityAcknowledged();
  };
  suite.require(acknowledgeCurrent(), "recovery_owed_redrive_peers_acknowledge_authority");
  brain.deploymentsWaitingForDNS.clear();

  // The authority snapshot is not durable: the pass stops and owes a retry.
  brain.masterAuthorityRuntimeStateDurable = false;
  brain.recoverDeploymentsAfterNeuronState();
  suite.expect(brain.deploymentRecoveryOwed && !brain.deploymentsWaitingForDNS.contains(deploymentID),
               "recovery_owed_when_the_authority_snapshot_is_not_durable");
  // The snapshot becomes durable without re-entering recovery.
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.redriveOwedDeploymentRecovery();
  suite.expect(!brain.deploymentRecoveryOwed && brain.deploymentsWaitingForDNS.contains(deploymentID),
               "owed_recovery_is_redriven_once_its_silent_gate_clears");
  brain.deploymentsWaitingForDNS.clear();
  brain.redriveOwedDeploymentRecovery();
  suite.expect(!brain.deploymentsWaitingForDNS.contains(deploymentID),
               "completed_recovery_is_not_redriven");

  // A resumed rollout's end re-enters recovery after its durable commit, so
  // a still-closed gate records its own owner (here the peer receipts).
  brain.updateSelfResumeActive = true;
  brain.recoveryAwaitingRetirementAuthorityAck = false;
  brain.finishInheritedUpgradeRolloutResume();
  suite.expect(!brain.updateSelfResumeActive && brain.recoveryAwaitingRetirementAuthorityAck &&
                   brain.recoveryAwaitingRetirementAuthorityAckEpoch == brain.masterAuthorityEpoch &&
                   brain.deploymentRecoveryOwed,
               "resumed_rollout_end_reenters_owed_recovery");
  suite.expect(acknowledgeCurrent() && brain.deploymentsWaitingForDNS.contains(deploymentID) &&
                   !brain.deploymentRecoveryOwed,
               "resumed_rollout_end_recovery_completes_on_the_final_receipt");

  brain.routableResourceLeaseRuntimeState.clear();
  brain.deploymentsWaitingForDNS.clear();
  brain.deploymentsByApp.erase(applicationID);
  brain.deployments.erase(deploymentID);
  delete head;
  for (BrainView& peer : peers) brain.brains.erase(&peer);
  thisBrain = savedBrain;
  thisNeuron = savedNeuron;
}

static void testPersistedInventoryRecoveryBlockers(TestSuite& suite)
{
  ScopedRing scopedRing;
  TestBrain brain = {};
  String blocker = {};
  brain.recoveringPersistedNeuronInventory = true;
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&blocker) &&
                   blocker.equal("recovered inventory authority is not durable"_ctv) &&
                   brain.recoveringPersistedNeuronInventory,
               "persisted_inventory_recovery_reports_non_durable_authority_before_inventory_blockers");
  brain.masterAuthorityRuntimeState.generation = 1;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 1;
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&blocker) &&
                   blocker.equal("persisted machine inventory is not enumerated"_ctv),
               "persisted_inventory_recovery_reports_unenumerated_inventory_blocker");

  brain.persistedMachineInventoryEnumerated = true;
  blocker.clear();
  suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&blocker) &&
                   blocker.equal("no machine inventory is available"_ctv),
               "persisted_inventory_recovery_reports_empty_machine_inventory_blocker");

  Machine machine = {};
  machine.uuid = 0x63113002;
  blocker.clear();
  suite.expect(!brain.durableRecoveryWitnessBootstrapsProjectable(&machine, {}, blocker) &&
                   blocker.equal("durable retained bootstrap machine identity or fragment is unavailable"_ctv),
               "persisted_inventory_recovery_rejects_zero_fragment_durable_witness_projection");
  machine.fragment = 0x6311;
  brain.masterAuthorityRuntimeState.machineFragmentAssignments.push_back({machine.uuid, machine.fragment});
  blocker.clear();
  suite.expect(brain.durableRecoveryWitnessBootstrapsProjectable(&machine, {}, blocker) && blocker.empty(),
               "persisted_inventory_recovery_accepts_authoritative_empty_machine_witness");
}
