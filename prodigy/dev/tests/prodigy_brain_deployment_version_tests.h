// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// fixtures, wire helpers and the async request and recovery tests.
//
// The master Brain assigns every deployment version ID. These tests drive the
// Mothership reserveDeploymentVersionID topic and prove that an ID is never
// handed to a second release: not while an admitted deployment is still
// replicating, not to concurrent submits, not after a failed persistence, and
// not by a master promoted after the reservation was answered.

static String deploymentVersionDigest(char fill)
{
  String value = {};
  for (uint32_t index = 0; index < 64; ++index) value.append(fill);
  return value;
}

static void sendDeploymentVersionReservation(Brain& brain, Mothership& mothership, uint16_t applicationID,
                                             char artifactFill, char planFill)
{
  DeploymentVersionReserveRequest request = {};
  request.applicationID = applicationID;
  request.artifactSHA256 = deploymentVersionDigest(artifactFill);
  request.planSHA256 = deploymentVersionDigest(planFill);
  String serialized, frame;
  BitseryEngine::serialize(serialized, request);
  brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::reserveDeploymentVersionID, serialized));
}

// Every reservation reply in the stream, in order, then clears it.
static Vector<DeploymentVersionReserveResponse> takeDeploymentVersionReplies(Mothership& mothership)
{
  Vector<DeploymentVersionReserveResponse> replies = {};
  forEachMessageInBuffer(mothership.wBuffer, [&](Message *message) {
    if (MothershipTopic(message->topic) != MothershipTopic::reserveDeploymentVersionID) return;
    String serialized;
    uint8_t *args = message->args;
    Message::extractToStringView(args, serialized);
    DeploymentVersionReserveResponse response = {};
    if (BitseryEngine::deserializeSafe(serialized, response)) replies.push_back(response);
  });
  mothership.wBuffer.clear();
  return replies;
}

static void configureDeploymentVersionBrain(TestSuite& suite, StreamingTestBrain& brain, Mothership& mothership,
                                            TestNeuron& self, uint128_t selfUUID, uint16_t applicationID)
{
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.masterAuthorityEpoch = 36;
  brain.masterAuthorityRuntimeState.generation = 360;
  brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 360;
  brain.brainConfig.clusterUUID = uint128_t(0x3600);
  self.uuid = selfUUID;
  ClusterMachine member = {};
  member.uuid = selfUUID;
  member.isBrain = true;
  brain.authoritativeTopology.machines.push_back(member);
  brain.hasAuthoritativeTopology = true;
  mothership.isFixedFile = true;
  mothership.fslot = 12;
  suite.expect(brain.activateMothershipConnection(&mothership), "deployment_version_activates_mothership");
  String failure = {};
  suite.require(brain.reserveApplicationIDMapping("VersionedApp"_ctv, applicationID, &failure),
                "deployment_version_reserves_application_fixture");
}

// One Brain: admission, concurrency, idempotency and persistence failure.
static void testDeploymentVersionReservationSingleBrain(TestSuite& suite)
{
  ScopedRing ring;
  NeuronBase *savedNeuron = thisNeuron;
  TestNeuron self = {};
  thisNeuron = &self;
  constexpr uint16_t applicationID = 36'101;
  {
    StreamingTestBrain brain; Mothership mothership;
    configureDeploymentVersionBrain(suite, brain, mothership, self, uint128_t(0x3601), applicationID);
    brain.holdRuntimePersistence = true;

    // The race the deployments matrix hit: version 1 was admitted and is
    // still replicating to the Brain peers, so it is in `deployments` but
    // not yet indexed under deploymentsByApp and absent from the application
    // report. The next release must still get a strictly greater ID.
    auto *inFlight = new ApplicationDeployment();
    inFlight->plan.config.applicationID = applicationID;
    inFlight->plan.config.versionID = 1;
    const uint64_t inFlightID = inFlight->plan.config.deploymentID();
    brain.deployments.insert_or_assign(inFlightID, inFlight);
    suite.expect(brain.deploymentsByApp.contains(applicationID) == false,
                 "deployment_version_fixture_deployment_is_admitted_but_unreplicated");
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'a', 'b');
    suite.expect(takeDeploymentVersionReplies(mothership).empty() && brain.pendingRuntimePersistence.size() == 1,
                 "deployment_version_reply_waits_for_durable_reservation");
    brain.finishRuntimePersistence(true);
    Vector<DeploymentVersionReserveResponse> replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].success && replies[0].created &&
                     replies[0].applicationID == applicationID && replies[0].versionID == 2,
                 "deployment_version_exceeds_an_admitted_unreplicated_deployment");

    // A deployment whose artifact is still staging counts too.
    brain.pendingMothershipSpinArtifacts.insert_or_assign((uint64_t(applicationID) << 48) | 5,
                                                          std::make_shared<StreamingTestBrain::PendingMothershipSpinArtifact>());
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'c', 'd');
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].success && replies[0].versionID == 6,
                 "deployment_version_exceeds_a_deployment_still_staging_its_artifact");
    brain.pendingMothershipSpinArtifacts.clear();

    // Two submits of different releases before either is durable get two
    // distinct, ascending IDs; neither is answered until it is durable.
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'e', 'f');
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'a', '1');
    suite.expect(takeDeploymentVersionReplies(mothership).empty() && brain.pendingRuntimePersistence.size() == 2,
                 "concurrent_deployment_version_reservations_wait_for_durability");
    brain.finishRuntimePersistence(true);
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 2 && replies[0].success && replies[1].success &&
                     replies[0].versionID == 7 && replies[1].versionID == 8 && replies[0].created && replies[1].created,
                 "concurrent_deployment_version_reservations_are_distinct");

    // An exact resubmission of the latest release keeps its ID; any other
    // release, an older one redeployed included, gets a new, higher ID.
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'a', '1');
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].success && !replies[0].created && replies[0].versionID == 8 &&
                     brain.pendingRuntimePersistence.empty(),
                 "exact_resubmission_of_the_latest_release_keeps_its_version");
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'e', 'f');
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].success && replies[0].created && replies[0].versionID == 9,
                 "older_release_redeployed_gets_a_new_higher_version");
    // The same artifact with a different plan is a different release.
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'e', '2');
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].success && replies[0].created && replies[0].versionID == 10,
                 "same_artifact_with_a_changed_plan_gets_a_new_version");

    // A reservation whose persistence fails is not answered, and its ID is
    // never handed to another release: the next one is above it.
    sendDeploymentVersionReservation(brain, mothership, applicationID, '3', '4');
    brain.finishRuntimePersistence(false);
    suite.expect(takeDeploymentVersionReplies(mothership).empty(),
                 "undurable_deployment_version_reservation_is_not_answered");
    sendDeploymentVersionReservation(brain, mothership, applicationID, '5', '6');
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 2 && replies[0].versionID == 11 && replies[1].versionID == 12,
                 "undurable_deployment_version_is_never_reused");

    // A failed deployment's version is never reissued either.
    FailedDeploymentRecord failed = {};
    failed.applicationID = applicationID;
    brain.failedDeployments.insert_or_assign((uint64_t(applicationID) << 48) | 20, failed);
    sendDeploymentVersionReservation(brain, mothership, applicationID, '7', '8');
    brain.finishRuntimePersistence(true);
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && replies[0].versionID == 21,
                 "deployment_version_exceeds_a_failed_deployment");
    brain.failedDeployments.clear();

    // The reservations are master authority state.
    const auto *reservation = brain.deploymentVersionReservation(applicationID);
    suite.expect(reservation != nullptr && reservation->highWaterVersionID == 21 &&
                     brain.lastPersistedMasterAuthorityState.deploymentVersionReservations.size() == 1 &&
                     brain.lastPersistedMasterAuthorityState.deploymentVersionReservations[0].highWaterVersionID == 21,
                 "deployment_version_reservation_is_persisted_master_authority_state");

    // Requests the master cannot satisfy fail without changing the mark.
    sendDeploymentVersionReservation(brain, mothership, uint16_t(applicationID + 1), 'a', 'b');
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && !replies[0].success && brain.pendingRuntimePersistence.empty() &&
                     brain.deploymentVersionReservation(uint16_t(applicationID + 1)) == nullptr,
                 "deployment_version_requires_a_reserved_application");
    {
      DeploymentVersionReserveRequest malformed = {};
      malformed.applicationID = applicationID;
      malformed.artifactSHA256 = deploymentVersionDigest('A');
      malformed.planSHA256 = deploymentVersionDigest('b');
      String serialized, frame;
      BitseryEngine::serialize(serialized, malformed);
      brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::reserveDeploymentVersionID, serialized));
      replies = takeDeploymentVersionReplies(mothership);
      suite.expect(replies.size() == 1 && !replies[0].success && brain.deploymentVersionReservation(applicationID)->highWaterVersionID == 21,
                   "deployment_version_requires_canonical_release_digests");
    }
    brain.deploymentVersionReservation(applicationID)->highWaterVersionID = prodigyDeploymentVersionMaximumID;
    sendDeploymentVersionReservation(brain, mothership, applicationID, '9', '9');
    replies = takeDeploymentVersionReplies(mothership);
    suite.expect(replies.size() == 1 && !replies[0].success && brain.pendingRuntimePersistence.empty(),
                 "deployment_version_space_exhaustion_fails_closed");

    // A reservation pending when authority is lost is never answered.
    brain.deploymentVersionReservation(applicationID)->highWaterVersionID = 30;
    sendDeploymentVersionReservation(brain, mothership, applicationID, 'b', 'b');
    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(true);
    suite.expect(takeDeploymentVersionReplies(mothership).empty() &&
                     brain.pendingDeploymentVersionReservationReplies.empty(),
                 "deployment_version_reply_is_dropped_when_authority_changes");

    brain.deployments.erase(inFlightID);
    delete inFlight;
  }
  thisNeuron = savedNeuron;
}

// Exercise the same authority transition and peer ACK path as reservations.
// Neither local persistence nor a majority may confirm a device change.
static void testBudgetDeviceReplication(TestSuite& suite, StreamingTestBrain& brain, Mothership& mothership,
                                        BrainView (&peers)[2])
{
  auto send = [&](MothershipTopic topic, auto& request) {
    String bytes, frame;
    BitseryEngine::serialize(bytes, request);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, topic, bytes));
  };
  const String original = deploymentVersionDigest('a'), rotated = deploymentVersionDigest('b');
  auto receive = [&](MothershipTopic topic, auto& result) {
    auto& buffer = mothership.wBuffer;
    const auto absent = [&](const String& token) {
      return std::search(buffer.begin(), buffer.end(), token.begin(), token.end()) == buffer.end();
    };
    bool valid = false;
    forEachMessageInBuffer(buffer, [&](Message *message) {
      if (message->size != buffer.size() || MothershipTopic(message->topic) != topic) return;
      String bytes;
      uint8_t *args = message->args;
      Message::extractToStringView(args, bytes);
      valid = args == message->terminal() && absent(original) && absent(rotated) &&
              BitseryEngine::deserializeSafe(bytes, result);
    });
    buffer.clear();
    return valid;
  };
  auto change = [&](ConfigureBudgetNotification& request, bool loseAuthority = false) {
    const auto before = brain.masterAuthorityRuntimeState.generation;
    brain.holdRuntimePersistence = true;
    send(MothershipTopic::configureBudgetNotification, request);
    const auto generation = brain.masterAuthorityRuntimeState.generation;
    if (!suite.require(generation > before && brain.pendingRuntimePersistence.size() == 1 &&
                       mothership.wBuffer.empty(), "budget_device_waits_for_local_save")) return false;
    brain.finishRuntimePersistence(true);
    String bytes, digest;
    if (!suite.require(brain.durableMasterAuthorityRuntimeStateGeneration == generation &&
                       brain.serializeCurrentMasterAuthorityTransition(bytes, digest) && mothership.wBuffer.empty(),
                       "budget_device_local_save_alone_cannot_confirm")) return false;
    for (auto& peer : peers)
      brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, digest);
    auto ack = [&](BrainView& peer) {
      ProdigyMasterAuthorityStateTransitionAck receipt = {};
      receipt.generation = generation;
      receipt.peerUUID = peer.uuid;
      receipt.peerBootNs = peer.boottimens;
      receipt.transitionDigest.assign(digest);
      brain.acknowledgeMasterAuthorityTransition(&peer, receipt);
    };
    ack(peers[0]);
    suite.expect(mothership.wBuffer.empty() && brain.pendingBudgetNotificationReplies.size() == 1,
                 "budget_device_majority_cannot_confirm");
    // A directory read cannot reveal an unconfirmed add, rotation or removal.
    ListBudgetNotificationDevices query = {}, directory = {};
    send(MothershipTopic::listBudgetNotificationDevices, query);
    suite.expect(receive(MothershipTopic::listBudgetNotificationDevices, directory) && !directory.success &&
                 directory.devices.empty() && brain.pendingBudgetNotificationReplies.size() == 1,
                 "budget_device_pending_directory_refused_without_consuming_reply");
    if (loseAuthority) ++brain.masterAuthorityEpoch;
    ack(peers[1]);
    if (loseAuthority)
      return suite.require(mothership.wBuffer.empty() && brain.pendingBudgetNotificationReplies.empty(),
                           "budget_device_stale_epoch_cannot_confirm");
    ConfigureBudgetNotification response = {};
    return suite.require(brain.pendingBudgetNotificationReplies.empty() &&
                         receive(MothershipTopic::configureBudgetNotification, response) && response.success &&
                         prodigyValidBudgetNotificationResponse(request, response),
                         "budget_device_final_receipt_confirms_only_requested_action_and_id");
  };

  ConfigureBudgetNotification request = {};
  auto& device = request.destination;
  device.installationID.assign("install-36"_ctv);
  device.deviceName.assign("Test tablet"_ctv);
  device.environment = BudgetNotificationEnvironment::sandbox;
  device.topic.assign("test.invalid"_ctv);
  device.deviceToken.assign(original);
  const auto& rows = brain.masterAuthorityRuntimeState.budgetNotificationDestinations;
  if (!change(request) || !suite.require(rows.size() == 1 && rows.front().deviceToken.equal(original) &&
      rows.front().registeredAtUnixMs, "budget_device_first_registration_dated")) return;
  const auto registered = rows.front().registeredAtUnixMs;
  device.deviceToken.assign(rotated);
  if (!change(request)) return;
  suite.expect(rows.size() == 1 && rows.front().deviceToken.equal(rotated) &&
               rows.front().registeredAtUnixMs == registered, "budget_device_rotation_preserves_date");

  auto list = [&](bool removed) {
    ListBudgetNotificationDevices query = {}, result = {};
    send(MothershipTopic::listBudgetNotificationDevices, query);
    return receive(MothershipTopic::listBudgetNotificationDevices, result) &&
           prodigyValidBudgetNotificationDirectory(result) &&
           (removed ? result.devices.empty() :
            result.devices.size() == 1 && result.devices.front().installationID.equal(device.installationID) &&
            result.devices.front().deviceName.equal(device.deviceName) &&
            result.devices.front().registeredAtUnixMs == registered);
  };
  suite.expect(list(false), "budget_device_directory_has_name_and_date_without_tokens");
  ConfigureBudgetNotification revoke = {};
  revoke.remove = true;
  revoke.destination.installationID.assign(device.installationID);
  if (!change(revoke)) return;
  suite.expect(rows.empty() && list(true), "budget_device_revoked_by_stable_id_and_absent_from_directory");
  (void)change(request, true);
}

// A held launch is replicated only to Brains that decode its v38 slot, and
// its progress notice waits for every peer's receipt of that generation, so
// a promoted peer recovers exactly the hold the notice promised.
static void testLateLaunchHealthGraceReplication(TestSuite& suite, StreamingTestBrain& brain, BrainView (&peers)[2])
{
  auto *deployment = new ApplicationDeployment();
  deployment->plan.config.applicationID = 36'201;
  deployment->plan.config.versionID = 40;
  deployment->plan.config.msTilHealthy = 2000;
  const uint64_t deploymentID = deployment->plan.config.deploymentID();
  brain.deployments.insert_or_assign(deploymentID, deployment);
  const uint128_t uuid = uint128_t(0x3638);
  brain.lateLaunchHealthGraces.push_back({uuid, deploymentID, Time::now<TimeResolution::ms>() + 30'000});
  // The record of completed rollouts travels in the same slot.
  brain.adoptServedDeploymentRecord(Vector<uint64_t>{deploymentID - 1}, true);

  String digest = {};
  auto commit = [&]() {
    brain.holdRuntimePersistence = true;
    brain.noteLateLaunchHealthGraceChanged(deployment, uuid);
    brain.finishRuntimePersistence(true);
    String bytes = {};
    digest.clear();
    const bool serialized = brain.serializeCurrentMasterAuthorityTransition(bytes, digest);
    for (BrainView& peer : peers)
      brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, digest);
    return serialized;
  };
  auto ack = [&](BrainView& peer) {
    ProdigyMasterAuthorityStateTransitionAck receipt = {};
    receipt.generation = brain.masterAuthorityRuntimeState.generation;
    receipt.peerUUID = peer.uuid;
    receipt.peerBootNs = peer.boottimens;
    receipt.transitionDigest.assign(digest);
    brain.acknowledgeMasterAuthorityTransition(&peer, receipt);
  };

  // One peer predates the slot: it would fail to decode every later
  // generation. The hold stays on this master and replication continues.
  peers[0].lateLaunchHealthGraceCapabilityAcknowledged = true;
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = false;
  suite.expect(commit() && brain.masterAuthorityRuntimeState.lateLaunchHealthGraces.empty() &&
                   brain.lastPersistedMasterAuthorityState.lateLaunchHealthGraces.empty() &&
                   brain.peerCanReceiveMasterAuthorityState(&peers[0]) &&
                   brain.peerCanReceiveMasterAuthorityState(&peers[1]),
               "late_launch_hold_stays_local_while_a_peer_cannot_decode_it");
  suite.expect(brain.masterAuthorityRuntimeState.servedDeployments.empty() &&
                   !brain.masterAuthorityRuntimeState.servedDeploymentHistoryKnown,
               "served_deployment_history_is_replicated_as_unknown_while_a_peer_cannot_decode_it");
  ack(peers[0]);
  ack(peers[1]);
  brain.pendingLateLaunchHealthGraceProgress.clear();

  // Every peer decodes it: the hold is replicated, and its progress notice
  // waits for the last receipt.
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = true;
  const bool replicated = commit() && brain.masterAuthorityRuntimeState.lateLaunchHealthGraces == brain.lateLaunchHealthGraces &&
      brain.lastPersistedMasterAuthorityState.lateLaunchHealthGraces == brain.lateLaunchHealthGraces;
  suite.expect(replicated && brain.pendingLateLaunchHealthGraceProgress.contains(uuid),
               "late_launch_hold_is_replicated_once_every_peer_decodes_it");
  suite.expect(brain.masterAuthorityRuntimeState.servedDeployments == Vector<uint64_t>{deploymentID - 1} &&
                   brain.masterAuthorityRuntimeState.servedDeploymentHistoryKnown,
               "served_deployment_history_is_replicated_once_every_peer_decodes_it");
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = false;
  suite.expect(!brain.peerCanReceiveMasterAuthorityState(&peers[1]) && brain.peerCanReceiveMasterAuthorityState(&peers[0]),
               "late_launch_hold_is_never_sent_to_a_peer_that_cannot_decode_it");
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = true;
  ack(peers[0]);
  brain.flushLateLaunchHealthGraceProgress();
  suite.expect(brain.pendingLateLaunchHealthGraceProgress.contains(uuid),
               "late_launch_hold_progress_waits_for_every_peer_receipt");
  ack(peers[1]);
  brain.flushLateLaunchHealthGraceProgress();
  suite.expect(brain.pendingLateLaunchHealthGraceProgress.empty(),
               "late_launch_hold_progress_follows_the_final_peer_receipt");

  // A peer promoted from the acknowledged generation holds the same launch.
  String replicatedBytes = {};
  {
    ProdigyMasterAuthorityRuntimeState acknowledged = brain.masterAuthorityRuntimeState;
    BitseryEngine::serialize(replicatedBytes, acknowledged);
  }
  ProdigyMasterAuthorityRuntimeState adopted = {};
  suite.expect(BitseryEngine::deserializeSafe(replicatedBytes, adopted) &&
                   adopted.lateLaunchHealthGraces == brain.lateLaunchHealthGraces &&
                   adopted.servedDeployments == Vector<uint64_t>{deploymentID - 1} && adopted.servedDeploymentHistoryKnown,
               "late_launch_hold_promoted_peer_decodes_the_acknowledged_hold");

  // A record whose deployment is gone is pruned on the master's tick.
  brain.lateLaunchHealthGraces.push_back({uuid + 1, deploymentID + 1, Time::now<TimeResolution::ms>() + 30'000});
  suite.expect(brain.pruneOrphanLateLaunchHealthGraces() && brain.lateLaunchHealthGraces.size() == 1 &&
                   brain.lateLaunchHealthGraces[0].containerUUID == uuid,
               "late_launch_hold_orphan_record_is_pruned_by_the_master");

  brain.lateLaunchHealthGraces.clear();
  brain.masterAuthorityRuntimeState.lateLaunchHealthGraces.clear();
  brain.adoptServedDeploymentRecord({}, true);
  brain.masterAuthorityRuntimeState.servedDeployments.clear();
  brain.masterAuthorityRuntimeState.servedDeploymentHistoryKnown = false;
  brain.pendingLateLaunchHealthGraceProgress.clear();
  brain.deployments.erase(deploymentID);
  delete deployment;
}

// The management endpoint shares the v38 slot: it is configured only once
// every Brain decodes the slot, and never sent to one that cannot.
static void testManagementEndpointReplication(TestSuite& suite, StreamingTestBrain& brain, BrainView (&peers)[2])
{
  MothershipManagementEndpointConfigureRequest request = {};
  request.config.address = {0x20, 0x01, 0x0d, 0xb8};
  request.config.address[15] = 0x38;
  request.config.port = 8443;
  request.config.clusterStaticPrivateKey.fill(0x11);
  request.config.mothershipStaticPublicKey.fill(0x22);
  request.config.psk.fill(0x33);
  String failure = {};
  peers[0].lateLaunchHealthGraceCapabilityAcknowledged = true;
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = false;
  suite.expect(request.config.configured() && !brain.applyMothershipManagementEndpointConfigure(request, failure) &&
                   brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.empty() &&
                   brain.peerCanReceiveMasterAuthorityState(&peers[1]),
               "management_endpoint_waits_while_a_peer_cannot_decode_the_slot");
  MothershipManagementEndpointConfigureRequest removal = {};
  suite.expect(brain.applyMothershipManagementEndpointConfigure(removal, failure),
               "management_endpoint_removal_is_accepted_while_a_peer_cannot_decode_the_slot");

  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = true;
  const bool accepted = brain.applyMothershipManagementEndpointConfigure(request, failure);
  brain.masterAuthorityRuntimeState.mothershipManagementEndpoint = request.config;
  suite.expect(accepted && brain.peerCanReceiveMasterAuthorityState(&peers[1]),
               "management_endpoint_is_configured_once_every_peer_decodes_the_slot");
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = false;
  suite.expect(!brain.peerCanReceiveMasterAuthorityState(&peers[1]) && brain.peerCanReceiveMasterAuthorityState(&peers[0]),
               "management_endpoint_is_never_sent_to_a_peer_that_cannot_decode_the_slot");
  peers[1].lateLaunchHealthGraceCapabilityAcknowledged = true;
  brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.clear();
}

// Three Brains: the reply waits for every peer's receipt of the generation
// that holds the reservation, so a promoted master already knows it.
static void testDeploymentVersionReservationSurvivesFailover(TestSuite& suite)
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
  brain.ignited = true;
  brain.nBrains = 3;
  brain.boottimens = 736'100'001;
  brain.recoveringPersistedNeuronInventory = false;
  Mothership mothership;
  constexpr uint16_t applicationID = 36'201;
  configureDeploymentVersionBrain(suite, brain, mothership, self, uint128_t(0x3611), applicationID);

  const uint128_t peerUUIDs[2] = {uint128_t(0x3612), uint128_t(0x3613)};
  for (uint128_t uuid : peerUUIDs)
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
  peerPSK.fill(0x36);
  for (uint32_t index = 0; index < 2; ++index)
  {
    Machine& machine = peerMachines[index];
    machine.uuid = peerUUIDs[index];
    machine.state = MachineState::healthy;
    machine.isBrain = true;
    BrainView& peer = peers[index];
    peer.uuid = machine.uuid;
    peer.machine = &machine;
    peer.boottimens = 736'000'010 + index;
    peer.ioGeneration = 1;
    peer.transportEpoch = 1;
    peer.version = ProdigyBinaryVersion;
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = 72 + index;
    peer.registrationFresh = true;
    peer.existingMasterUUID = self.uuid;
    reserveTransportStream(peer);
    reserveTransportStream(peerTransports[index]);
    fixtureReady = peer.beginTransportAEGIS(
                       false, peerPSK.data(), "deployment-version-peer"_ctv,
                       self.uuid, peer.uuid) &&
        peerTransports[index].beginTransportAEGIS(
            true, peerPSK.data(), "deployment-version-peer"_ctv,
            peer.uuid, self.uuid) &&
        completeTransportHandshake(peer, peerTransports[index]) && fixtureReady;
    peer.containerRetirementCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    brain.brains.insert(&peer);
  }
  suite.require(fixtureReady, "deployment_version_failover_authenticates_brain_peers");

  // Version 1 of release X is admitted on this master and still replicating.
  auto *inFlight = new ApplicationDeployment();
  inFlight->plan.config.applicationID = applicationID;
  inFlight->plan.config.versionID = 1;
  brain.deployments.insert_or_assign(inFlight->plan.config.deploymentID(), inFlight);

  sendDeploymentVersionReservation(brain, mothership, applicationID, 'a', 'b');
  const uint64_t reservedGeneration = brain.masterAuthorityRuntimeState.generation;
  String serializedAuthority = {}, authorityDigest = {};
  suite.require(brain.serializeCurrentMasterAuthorityTransition(serializedAuthority, authorityDigest),
                "deployment_version_failover_serializes_current_authority");
  for (BrainView& peer : peers)
    brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, authorityDigest);
  suite.expect(brain.durableMasterAuthorityRuntimeStateGeneration == reservedGeneration &&
                   takeDeploymentVersionReplies(mothership).empty(),
               "deployment_version_reply_waits_for_peer_receipts_after_local_durability");

  auto acknowledge = [&](BrainView& peer) {
    ProdigyMasterAuthorityStateTransitionAck acknowledgement = {};
    acknowledgement.generation = reservedGeneration;
    acknowledgement.peerUUID = peer.uuid;
    acknowledgement.peerBootNs = peer.boottimens;
    acknowledgement.transitionDigest.assign(authorityDigest);
    brain.acknowledgeMasterAuthorityTransition(&peer, acknowledgement);
  };
  acknowledge(peers[0]);
  suite.expect(takeDeploymentVersionReplies(mothership).empty(),
               "deployment_version_reply_waits_for_every_peer_receipt");
  acknowledge(peers[1]);
  Vector<DeploymentVersionReserveResponse> replies = takeDeploymentVersionReplies(mothership);
  suite.expect(replies.size() == 1 && replies[0].success && replies[0].versionID == 2,
               "deployment_version_reply_follows_the_final_peer_receipt");

  // The master fails before its admitted deployments replicate. A peer is
  // promoted holding only the authority state it acknowledged: no
  // deployment of this application at all. It must not reissue version 2
  // (nor 1) to another release.
  String replicatedBytes = {};
  {
    ProdigyMasterAuthorityRuntimeState acknowledged = brain.masterAuthorityRuntimeState;
    BitseryEngine::serialize(replicatedBytes, acknowledged);
  }
  {
    StreamingTestBrain promoted = {};
    Mothership promotedMothership;
    TestNeuron promotedSelf = {};
    thisNeuron = &promotedSelf;
    configureDeploymentVersionBrain(suite, promoted, promotedMothership, promotedSelf, peerUUIDs[0], applicationID);
    ProdigyMasterAuthorityRuntimeState adopted = {};
    suite.require(BitseryEngine::deserializeSafe(replicatedBytes, adopted),
                  "deployment_version_failover_peer_decodes_the_acknowledged_authority");
    promoted.masterAuthorityRuntimeState = adopted;
    promoted.masterAuthorityRuntimeState.generation = adopted.generation + 1;
    promoted.durableMasterAuthorityRuntimeStateGeneration = promoted.masterAuthorityRuntimeState.generation;
    suite.expect(promoted.deployments.empty() && promoted.deploymentsByApp.empty(),
                 "deployment_version_failover_peer_lost_the_unreplicated_deployments");
    // The release the old master reserved keeps its ID across the failover.
    sendDeploymentVersionReservation(promoted, promotedMothership, applicationID, 'a', 'b');
    replies = takeDeploymentVersionReplies(promotedMothership);
    suite.expect(replies.size() == 1 && replies[0].success && !replies[0].created && replies[0].versionID == 2,
                 "promoted_master_keeps_the_reserved_release_idempotent");
    sendDeploymentVersionReservation(promoted, promotedMothership, applicationID, 'c', 'd');
    replies = takeDeploymentVersionReplies(promotedMothership);
    suite.expect(replies.size() == 1 && replies[0].success && replies[0].created && replies[0].versionID == 3,
                 "promoted_master_never_reissues_an_acknowledged_reservation");
    thisNeuron = &self;
  }

  brain.deployments.clear();
  delete inFlight;
  if (fixtureReady) testBudgetDeviceReplication(suite, brain, mothership, peers);
  if (fixtureReady) testLateLaunchHealthGraceReplication(suite, brain, peers);
  if (fixtureReady) testManagementEndpointReplication(suite, brain, peers);
  for (BrainView& peer : peers) brain.brains.erase(&peer);
  thisBrain = savedBrain;
  thisNeuron = savedNeuron;
}

static void testDeploymentVersionReservation(TestSuite& suite)
{
  testDeploymentVersionReservationSingleBrain(suite);
  testDeploymentVersionReservationSurvivesFailover(suite);
}
