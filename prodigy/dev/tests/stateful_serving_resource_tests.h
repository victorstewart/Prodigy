#pragma once

#include <sys/un.h>
#include <prodigy/dev/tests/management_endpoint_fixture.h>
#include <prodigy/dev/tests/machine_inventory_fixture.h>
#include <prodigy/dev/tests/test_scratch.h>

// Container half of the in-place vertical round trip: the resourceDelta
// request Neuron forwards after it resizes the container, and the container's
// adopted answer back to Neuron on the same topic.
class ResourceDeltaRoundTripDispatch final : public NeuronHubDispatch, public ResizeAdopter {
public:
  NeuronHub *hub = nullptr;
  uint32_t deltas = 0;
  uint16_t cores = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;
  void beginShutdown(void) override {}
  void resourceDelta(const ProdigyWire::ResourceDelta& request) override
  {
    ++deltas; cores = request.nLogicalCores; memoryMB = request.memoryMB; storageMB = request.storageMB;
    (void)hub->adoptResourceDelta(request.deltaID, request.nLogicalCores, request.cpuMillis, request.memoryMB, request.storageMB);
  }
};

static bool deliverResourceDeltaToContainerHub(uint16_t cores, uint32_t memoryMB, uint32_t storageMB,
    bool isDownscale, uint32_t graceSeconds, bool& acknowledged, uint32_t& appliedMemoryMB,
    int lowCPU = -1, int *appliedHighCPU = nullptr, uint16_t *appliedCores = nullptr)
{
  acknowledged = false;
  appliedMemoryMB = 0;
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-resource-delta-XXXXXX");
  char *path = pathTemplate.data();
  if (::mkdtemp(path) == nullptr) return false;
  String socketPath = {};
  socketPath.assign(path);
  socketPath.append("/hub.sock"_ctv);
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  bool delivered = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 1) == 0;
  const char *previous = ::getenv("PRODIGY_NEURON_LISTENER_FD");
  const std::string saved = previous ? previous : "";
  if (delivered)
  {
    String listenerText = {};
    listenerText.assignItoa(listener);
    ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);
    RingDispatcher dispatcher(false);
    RingDispatcher *savedDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    {
      ResourceDeltaRoundTripDispatch dispatch = {};
      NeuronHub container(&dispatch);
      dispatch.hub = &container;
      (void)container.registerResizeAdopter(&dispatch);
      container.parameters.nLogicalCores = 1;
      container.parameters.lowCPU = lowCPU;
      container.parameters.highCPU = lowCPU;
      container.parameters.memoryMB = 1;
      container.parameters.storageMB = storageMB;
      // Exactly the frame Neuron forwards after its in-place resize.
      String payload = {}, frame = {};
      ProdigyWire::ResourceDelta request = {};
      request.deltaID = 1;
      request.nLogicalCores = cores;
      request.cpuMillis = uint32_t(cores) * 1000;
      request.memoryMB = memoryMB;
      request.storageMB = storageMB;
      // A dedicated grant states its CPU range; a shared one has none.
      request.cpuMode = lowCPU >= 0 ? ProdigyWire::ResourceDeltaCPUMode::dedicated : ProdigyWire::ResourceDeltaCPUMode::shared;
      if (lowCPU >= 0)
      {
        request.lowCPU = uint16_t(lowCPU);
        request.highCPU = uint16_t(lowCPU + cores - 1);
      }
      request.isDownscale = isDownscale;
      request.graceSeconds = graceSeconds;
      delivered = ProdigyWire::serializeResourceDelta(payload, request) &&
          ProdigyWire::constructPackedFrame(frame, ContainerTopic::resourceDelta, payload);
      if (delivered) container.neuronHandler(reinterpret_cast<Message *>(frame.data()));
      delivered &= dispatch.deltas == 1 && dispatch.memoryMB == memoryMB && dispatch.cores == cores &&
          dispatch.storageMB == storageMB && container.neuron.wBuffer.size() >= Message::headerBytes;
      if (delivered)
      {
        Message *ack = reinterpret_cast<Message *>(container.neuron.wBuffer.data());
        ProdigyWire::ResourceDelta answer = {};
        acknowledged = ContainerTopic(ack->topic) == ContainerTopic::resourceDelta &&
            ack->size == container.neuron.wBuffer.size() &&
            ProdigyWire::deserializeResourceDelta(ack->args, uint64_t(ack->terminal() - ack->args), answer) &&
            answer.phase == ProdigyWire::ResourceDeltaPhase::adopted && answer.deltaID == 1;
        appliedMemoryMB = container.parameters.memoryMB;
        if (appliedHighCPU) *appliedHighCPU = container.parameters.highCPU;
        if (appliedCores) *appliedCores = container.parameters.nLogicalCores;
      }
      container.neuron.wBuffer.clear();
    }
    RingDispatcher::dispatcher = savedDispatcher;
  }
  if (previous) ::setenv("PRODIGY_NEURON_LISTENER_FD", saved.c_str(), 1);
  else ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(path);
  return delivered;
}

// The Neuron's version-2 reply to a resize adoption request.
static bool sendResizeAdoptionReply(StreamingTestBrain& brain, Machine& machine, uint128_t uuid, uint16_t cores,
                                    uint32_t memoryMB, uint32_t storageMB, bool granted, uint64_t deltaID,
                                    ProdigyResizeOutcome outcome, const String& reason,
                                    ProdigyWire::ResourceDeltaReasonCode code = ProdigyWire::ResourceDeltaReasonCode::unspecified)
{
  // Exactly the frame the Neuron constructs (replyContainerResize).
  String reply = {};
  Message::construct(reply, NeuronTopic::adjustContainerResources,
                     ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion, uuid, cores, memoryMB,
                     storageMB, uint8_t(granted), deltaID, uint8_t(outcome), uint8_t(code), reason);
  Message *message = reinterpret_cast<Message *>(reply.data());
  const bool valid = ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal());
  if (valid) brain.neuronHandler(&machine.neuron, message);
  return valid;
}

// A resize request leaves the master only once its deltaID is durable, and
// a recorded answer is observed only once it is durable and acknowledged.
static void durableResizeRequests(StreamingTestBrain& brain)
{
  while ((!brain.pendingResizeGrants.empty() || !brain.deferredResizeObservations.empty()) &&
         !brain.pendingRuntimePersistence.empty())
    brain.finishRuntimePersistence(true);
  brain.applyDeferredResizeObservations();
}

static auto servingResourceReplySender(TestSuite& suite, StreamingTestBrain& brain, Machine *machines)
{
  // This is Neuron's authenticated resource receipt, not an inventory
  // substitute.  Its resource fields are the base config values on the wire.
  return [&suite, &brain, machines](uint32_t machineIndex, uint128_t uuid, uint16_t cores,
                               uint32_t memoryMB, uint32_t storageMB, bool success,
                               uint8_t observationVersion = 1) -> void {
    // A Neuron on this bundle answers the resize adoption request it was
    // sent: adopted (an undeclared member's own step) or failed. With no
    // resize outstanding, the reply is the version-1 observation.
    if (const ProdigyResizeAdoptionRecord *record = brain.resizeAdoptionRecordView(uuid);
        observationVersion == 1 && record != nullptr && record->outstanding())
    {
      sendResizeAdoptionReply(brain, machines[machineIndex], uuid, cores, memoryMB, storageMB, success, record->deltaID,
                              success ? ProdigyResizeOutcome::adopted : ProdigyResizeOutcome::failed, String());
      return;
    }
    String reply = {};
    const uint32_t header = Message::appendHeader(reply, NeuronTopic::adjustContainerResources);
    Message::append(reply, observationVersion);
    Message::append(reply, uuid);
    Message::append(reply, cores);
    Message::append(reply, memoryMB);
    Message::append(reply, storageMB);
    Message::append(reply, success);
    Message::finish(reply, header);
    Message *message = reinterpret_cast<Message *>(reply.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal()) == (observationVersion == 1),
                 observationVersion == 1 ? "serving_resource_reply_validator_accepts_v1"
                                         : "serving_resource_reply_validator_rejects_unknown_version");
    brain.neuronHandler(&machines[machineIndex].neuron, message);
  };
}

static void testSequentialMemberRelocations(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                            Machine *machines)
{
  const auto id = deployment.plan.config.deploymentID();
  const uint128_t first = 0x7a512000, second = first + 3;
  Machine& host = machines[0];
  Machine& spare = machines[3];
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 6;
  // These six healthy members bypass the normal health transition. Publish
  // their services before the first replacement subscribes to seed donors.
  for (auto *member : deployment.containers) member->reconcileMeshAgainstState(false);
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  auto target = deployment.plan.config;
  target.memoryMB = 768;
  Vector<ProdigyMemberRelocationReservation> pending = {{second, spare.uuid}};
  auto advance = [&] { deployment.resumeStatefulTopologyRetirement(); };
  auto frames = [&](unsigned i, NeuronTopic topic) { return countQueuedNeuronFrames(machines[i].neuron, topic); };
  auto charged = [&](int originals) {
    return brain.refreshStatefulServingMachineCapacity({&host, &spare}) &&
           host.memoryMB_available == 1152 - originals * 512 && host.storageReserved.dataMB == originals * 1024 &&
           spare.memoryMB_available == 16'384 - 2 * 768 && spare.storageReserved.dataMB == 2 * 1024 &&
           spare.storageReserved.artifactMB == 2 * int64_t(target.filesystemMB);
  };
  // 1024 MiB spans eight of nine devices. A fresh 1152 MiB grant
  // would span nine, but the retained grant would still span eight.
  auto savedPools = machines[1].storageReserved;
  auto wider = target;
  wider.storageMB = 1152;
  machines[1].storageReserved.mounts.clear();
  for (unsigned i = 0; i < 9; ++i) machines[1].storageReserved.mounts.push_back({4096, 0, 4096});
  machines[1].storageReserved.adjustData(1024, 2);
  suite.expect(!brain.prepareMemberRelocations(&deployment, brain.containers.at(first), &spare, wider, pending) &&
               !brain.memberRelocation(id) && !spare.storageReserved.dataMB,
               "sequential_move_declines_unsealed_retained_width_before_reservation");
  machines[1].storageReserved = std::move(savedPools);
  if (!suite.require(brain.prepareMemberRelocations(&deployment, brain.containers.at(first), &spare, target, pending) &&
                     charged(2), "sequential_move_reserves_both_shards_without_releasing_originals")) return;
  const auto initial = *brain.memberRelocation(id);
  auto invalid = initial;
  invalid.pendingRelocations.front().machineUUID = machines[1].uuid;
  suite.expect(!prodigyValidateStatefulServingAuthority(invalid, brain.statefulServingRuntimeStates, initial.revision),
               "sequential_move_rejects_destination_occupied_by_queued_shard");
  auto states = brain.statefulServingRuntimeStates.get();
  invalid = initial;
  for (auto& state : states)
    if (state.plan.uuid == second)
    {
      state.plan.config = target;
      for (auto& member : invalid.members)
        if (member.containerUUID == second)
          suite.expect(prodigyStatefulServingRuntimeDigest(state, member.planSHA256), "sequential_move_changed_grant_digest");
    }
  suite.expect(!prodigyValidateStatefulServingAuthority(invalid, states, initial.revision),
               "sequential_move_rejects_speculative_queued_upsize");
  brain.finishRuntimePersistence(true);
  advance();
  durableResizeRequests(brain);
  auto reply = servingResourceReplySender(suite, brain, machines);
  if (!suite.require(!frames(0, NeuronTopic::adjustContainerResources) && frames(1, NeuronTopic::adjustContainerResources) == 2 &&
                     frames(2, NeuronTopic::adjustContainerResources) == 2 && !frames(3, NeuronTopic::spinContainer),
                     "sequential_move_only_four_local_targets_before_first_spin")) return;
  reply(0, second, 1, 768, 1024, true);
  suite.expect(brain.containers.at(second)->runtime_memoryMB == 512, "sequential_move_queued_source_rejects_resize_reply");
  for (unsigned i : {1u, 2u})
    for (auto source : {first, second}) reply(i, source + i, 1, 768, 1024, true);
  durableResizeRequests(brain);

  for (unsigned step = 0; step < 2; ++step)
  {
    const auto uuid = step ? second : first;
    const auto *move = brain.memberRelocation(id);
    if (!suite.require(move && move->relocationSourceUUID == uuid && move->relocationMachineUUID == spare.uuid &&
        move->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember && move->pendingRelocations.size() == 1 - step &&
        (!step || (move->operationID > initial.operationID && move->replacementContainerUUID != initial.replacementContainerUUID &&
                   move->operationID == move->revision && brain.containers.contains(initial.replacementContainerUUID))) &&
        std::all_of(move->members.begin(), move->members.end(), [](const auto& m) { return m.isSource && m.advertiseClient; }),
        "sequential_move_preserves_serving_roster_and_rotates_operation")) return;
    const auto operation = move->operationID;
    const auto replacement = move->replacementContainerUUID;
    ProdigyPersistentMasterAuthorityPackage package, restored;
    brain.capturePersistentMasterAuthorityPackage(package);
    String bytes;
    BitseryEngine::serialize(bytes, package);
    if (!suite.require(BitseryEngine::deserializeSafe(bytes, restored) &&
        restored.runtimeState.statefulServingAuthorities.front() == *move &&
        prodigyValidateStatefulServingAuthorities(restored.runtimeState.statefulServingAuthorities,
            restored.servingRuntimeStates, restored.runtimeState.generation), "sequential_move_recoverable_bound_step")) return;
    spare.neuron.wBuffer.clear();
    advance();
    if (!suite.require(deployment.containers.size() == 7 && brain.containers.contains(replacement) &&
                       !frames(3, NeuronTopic::spinContainer) && charged(2 - step), "sequential_move_one_indexed_slot")) return;
    const auto app = deployment.plan.config.applicationID;
    const bool cold = app == TestMesh::ShardedB::applicationID;
    const auto client = MeshServices::constrainPrefixToGroup(cold ? TestMesh::ShardedB::clients : TestMesh::ShardedA::clients, step);
    const auto seed = MeshServices::constrainPrefixToGroup(cold ? TestMesh::ShardedB::seeding : TestMesh::ShardedA::seeding, step);
    auto *staged = brain.containers.at(replacement);
    suite.expect((cold || app == TestMesh::ShardedA::applicationID) &&
                     restored.runtimeState.statefulServingAuthorities.front().applicationID == app &&
                     staged->applicationID == app && staged->deploymentID == id && staged->shardGroup == step &&
                     staged->subscriptions.contains(seed) && brain.containers.contains(uuid) &&
                     staged->subscribedTo.hasEntryFor(seed, brain.containers.at(uuid)) &&
                     staged->advertisements.contains(client) && staged->advertisements.at(client).startAt == ContainerState::none,
                 cold ? "sequential_move_cold_seed_and_held_client" : "sequential_move_hot_seed_and_held_client");
    brain.finishRuntimePersistence(true);
    advance();
    brain.finishRuntimePersistence(true);
    advance();
    auto *candidate = brain.containers.at(replacement);
    if (!suite.require(frames(3, NeuronTopic::spinContainer) == 1 && candidate->shardGroup == step &&
                       !brain.statefulTopologyRetirementStarted(id, operation), "sequential_move_exactly_one_seed")) return;
    deployment.containerIsHealthy(candidate);
    deployment.containerIsRuntimeReady(candidate);
    advance();
    brain.finishRuntimePersistence(true);
    advance();
    if (!suite.require(brain.statefulTopologyRetirementStarted(id, operation) &&
                       !brain.statefulTopologyRetirementSettled(id, operation) &&
                       !frames(0, NeuronTopic::adjustContainerResources) && charged(2 - step),
                       "sequential_move_holds_grants_during_cutover")) return;
    brain.finishRuntimePersistence(true);
    host.neuron.wBuffer.clear();
    (void)brain.reconcileContainerRetirements();
    if (!suite.require(frames(0, NeuronTopic::killContainer) == 1 &&
                       (step || !brain.noteContainerRetirementTerminal(second, &host.neuron)) &&
                       brain.noteContainerRetirementTerminal(uuid, &host.neuron),
                       "sequential_move_only_active_source_can_complete_retirement")) return;
    advance();
    suite.expect(brain.memberRelocation(id) && brain.memberRelocation(id)->operationID == operation &&
                 brain.containers.contains(uuid) && charged(2 - step), "sequential_move_waits_for_durable_physical_receipt");
    brain.finishRuntimePersistence(true);
    (void)brain.reconcileContainerRetirements();
    brain.finishRuntimePersistence(true);
    if (!suite.require(brain.statefulTopologyRetirementSettled(id, operation) && !brain.containers.contains(uuid) &&
                       charged(1 - step), "sequential_move_releases_only_receipted_source")) return;
    advance();
    suite.expect(deployment.containers.size() == 6 && charged(1 - step),
                 "sequential_move_handoff_keeps_both_destination_debits");
    brain.finishRuntimePersistence(true);
  }
  advance();
  suite.expect(!brain.memberRelocation(id) && deployment.plan.config.memoryMB == 768 && deployment.nShardGroups == 2 &&
               deployment.containers.size() == 6 && charged(0), "sequential_move_steady_only_after_both_receipts");
}

static void testSingleMemberRelocation(TestSuite& suite, StreamingTestBrain& previous, ApplicationDeployment& deployment,
                                        Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  // The pre-launch slot is absent from both attached claims and the
  // container index. Read its actual debit from the live allocation, never
  // reconstructed from plan totals, including after promotion.
  const auto balance = [](const Brain& owner, const Machine& machine, uint128_t replacement, bool indexed,
                          int memory, int64_t root, int64_t persistent) {
    const auto it = owner.containers.find(replacement);
    const bool present = it != owner.containers.end() && it->second && it->second->machine == &machine;
    return present == indexed && machine.memoryMB_available == memory &&
           machine.storageCapacity.artifactMB - machine.storageReserved.artifactMB == root &&
           machine.storageCapacity.dataMB - machine.storageReserved.dataMB == persistent;
  };
  const auto sourceUUID = source->uuid;
  const auto client = source->explicitStatefulMeshRoles.client;
  const auto seed = source->explicitStatefulMeshRoles.seeding;
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  VerticalScaler memory = {};
  memory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  memory.percentile = 90.;
  memory.lookbackSeconds = 60;
  memory.threshold = 80.;
  memory.direction = Scaler::Direction::upscale;
  memory.resource = ScalingDimension::memory;
  memory.increment = 256;
  deployment.plan.verticalScalers.push_back(memory);
  previous.deploymentPlans.insert_or_assign(id, deployment.plan);
  previous.finishRuntimePersistence(true);

  const auto tick = [&](int64_t now) {
    previous.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
    ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  };
  const int64_t now = Time::now<TimeResolution::ms>() - 360'003;
  machines[0].totalMemoryMB = machines[0].ownedMemoryMB = 640;
  machines[0].memoryMB_available = 128;
  ApplicationConfig growth = deployment.plan.config;
  growth.memoryMB = 768;
  machines[3].memoryMB_available = 900;
  deployment.countPerMachine[&machines[3]] = 1;
  suite.expect(!deployment.memberRelocationFits(source, &machines[3], growth),
               "relocation_spare_also_reserves_growth_of_other_shards");
  deployment.countPerMachine.erase(&machines[3]);
  machines[3].memoryMB_available = 767;
  tick(now);
  suite.expect(!previous.memberRelocation(id) && deployment.containers.size() == 3 &&
                   deployment.plan.config.memoryMB == 512, "relocation_requires_full_target_on_spare");
  machines[3].memoryMB_available = 16'384;
  machines[1].memoryMB_available = 128;
  tick(now + 120'001);
  suite.expect(!previous.prepareMemberRelocation(&deployment, source, &machines[3], growth),
               "relocation_prepare_rechecks_all_survivors");
  suite.expect(!previous.memberRelocation(id) && deployment.containers.size() == 3,
               "relocation_two_constrained_members_cannot_use_one_spare");
  machines[1].memoryMB_available = 16'384 - 512;
  // Keep aggregate space constant. Neither persistent storage nor the
  // in-place upgrade workspace can cover a short root grant on another host.
  auto& spare = machines[3];
  const auto reportPools = [&](uint32_t root, uint32_t data) {
    spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
    spare.hardware.disks.front().sizeMB = root;
    spare.hardware.disks.back().sizeMB = data;
    spare.refreshStorageCapacity();
  };
  const auto chargedOnce = [&](const Machine& machine) {
    return machine.storageReserved.artifactMB == growth.filesystemMB &&
           machine.storageReserved.dataMB == growth.storageMB;
  };
  reportPools(growth.filesystemMB - 1, growth.storageMB + 1);
  tick(now + 240'002);
  if (!suite.require(!previous.memberRelocation(id) && deployment.containers.size() == 3 &&
                     spare.quotaRoot && !spare.storageReserved.artifactMB && !spare.storageReserved.dataMB &&
                     deployment.plan.config.memoryMB == 512, "relocation_refuses_short_root_despite_upgrade_pool")) return;
  reportPools(growth.filesystemMB, growth.storageMB);
  tick(now + 360'003);
  const auto *move = previous.memberRelocation(id);
  if (!suite.require(move && move->relocationSourceUUID == sourceUUID &&
      move->relocationMachineUUID == machines[3].uuid && move->targetConfig.memoryMB == 768 &&
      move->members.size() == 3 && move->replacementContainerUUID != 0,
      "relocation_reserves_one_separated_member_for_the_vertical_step")) return;
  const auto replacement = move->replacementContainerUUID;
  const auto operation = move->operationID;
  const auto initialRevision = move->revision;
  suite.expect(balance(previous, spare, replacement, false, 16'384 - 768, 0, 0),
               "relocation_debits_the_unindexed_slot_on_the_spare");
  const auto adjustments = [&](unsigned index) {
    return countQueuedNeuronFrames(machines[index].neuron, NeuronTopic::adjustContainerResources);
  };
  for (const auto& state : previous.statefulServingRuntimeStates)
    suite.expect(state.runtimeMemoryMB == 512 && state.plan.config.memoryMB == (state.plan.uuid == sourceUUID ? 512u : 768u),
                 "relocation_seals_survivor_targets_without_observed_credit");
  auto wrongHost = *move;
  wrongHost.relocationMachineUUID = machines[1].uuid;
  suite.expect(!prodigyValidateStatefulServingAuthority(wrongHost, previous.statefulServingRuntimeStates, move->revision),
               "relocation_replay_rejects_an_existing_member_host");
  (void)previous.restoreStatefulServingDecision(&deployment);
  suite.expect(!previous.containers.contains(replacement) && !adjustments(1) && !adjustments(2) &&
                   machines[3].neuron.wBuffer.empty() &&
                   machines[3].memoryMB_available == 16'384 - 768 && machines[1].memoryMB_available == 16'384 - 768,
               "relocation_reserves_capacity_before_ack_without_launching");

  suite.expect(chargedOnce(machines[0]) && chargedOnce(spare), "relocation_reserves_both_hosts_before_ack");
  previous.finishRuntimePersistence(true);
  // Carry an independent held launch and configured endpoint in the same
  // v38 package as the relocation. A zero cluster UUID keeps this a passive
  // controller test. The election unit exercises the endpoint publisher.
  if (!suite.require(previous.brainConfig.clusterUUID == 0, "relocation_passive_authority_fixture")) return;
  const auto endpoint = managementEndpointFixture();
  previous.masterAuthorityRuntimeState.mothershipManagementEndpoint = endpoint;
  previous.masterAuthorityRuntimeState.lateLaunchHealthGraces.push_back(
      {uint128_t(0x38A1), 0x38A2000000000001, Time::now<TimeResolution::ms>() + 30'000});
  ProdigyPersistentMasterAuthorityPackage saved;
  previous.capturePersistentMasterAuthorityPackage(saved);
  // Replay a valid previous-format intent: the predecessor and both
  // survivors still have their original plans, with matching digests.
  auto& pending = saved.runtimeState.statefulServingAuthorities.front();
  auto legacyStates = saved.servingRuntimeStates.get();
  for (auto& state : legacyStates)
  {
    if (state.plan.uuid == sourceUUID) continue;
    state.plan.config = deployment.plan.config;
    auto member = std::find_if(pending.members.begin(), pending.members.end(), [&](const auto& entry) {
      return entry.containerUUID == state.plan.uuid;
    });
    if (!suite.require(member != pending.members.end() &&
        prodigyStatefulServingRuntimeDigest(state, member->planSHA256), "relocation_legacy_digest")) return;
  }
  saved.servingRuntimeStates = std::move(legacyStates);
  const auto legacy = pending;
  String bytes;
  BitseryEngine::serialize(bytes, saved);
  saved = {};
  // Promote a different controller from the serialized package. Its only
  // additional inputs are the commissioned topology and live inventory.
  StreamingTestBrain brain;
  brain.iaas = previous.iaas;
  brain.brainConfig = previous.brainConfig;
  brain.hasAuthoritativeTopology = true;
  brain.authoritativeTopology = previous.authoritativeTopology;
  brain.masterAuthorityEpoch = previous.masterAuthorityEpoch + 1;
  brain.nBrains = 1;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  brain.recoveringPersistedNeuronInventory = true;
  thisBrain = &brain;
  if (!suite.require(BitseryEngine::deserializeSafe(bytes, saved) &&
                     brain.applyPersistentMasterAuthorityPackage(saved) && brain.memberRelocation(id) &&
                     *brain.memberRelocation(id) == legacy && brain.memberRelocation(id)->replacementContainerUUID == replacement,
                     "relocation_promotion_retains_reservation_and_source_identity")) return;
  suite.expect(brain.masterAuthorityRuntimeState.mothershipManagementEndpoint == endpoint &&
                   brain.lateLaunchHealthGraces == previous.masterAuthorityRuntimeState.lateLaunchHealthGraces &&
                   brain.masterAuthorityRuntimeState.lateLaunchHealthGraces == brain.lateLaunchHealthGraces,
               "relocation_promotion_retains_v38_endpoint_and_original_held_deadline");
  brain.deployments = previous.deployments;
  brain.deploymentsByApp = previous.deploymentsByApp;
  brain.containers = previous.containers;
  brain.machines = previous.machines;
  brain.machinesByUUID = previous.machinesByUUID;
  brain.neurons = previous.neurons;
  brain.racks = previous.racks;
  for (auto *machine : brain.machines)
    machine->neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
  auto advance = [&] { deployment.resumeStatefulTopologyRetirement(); };
  advance();
  suite.expect(!brain.containers.contains(replacement), "relocation_waits_for_inventory_on_promotion");
  brain.applyPendingReplicatedContainerRuntimeStates(id);
  if (!suite.require(brain.pendingReplicatedContainerRuntimeStates.empty() && brain.containers.size() == 3,
                     "relocation_restores_the_three_original_members")) return;
  for (auto *member : deployment.containers) deployment.containerIsRuntimeReady(member);
  // A newly reported split no longer fits. Recover the same durable move
  // when capacity returns, without spending the reserved slot twice.
  reportPools(growth.filesystemMB + 1, growth.storageMB - 1);
  brain.recoveringPersistedNeuronInventory = false;
  advance();
  auto rebound = *move;
  ++rebound.revision;
  if (!suite.require(brain.memberRelocation(id) && *brain.memberRelocation(id) == rebound &&
                     !adjustments(1) && !adjustments(2) && !brain.containers.contains(replacement),
                     "relocation_legacy_plans_resealed_without_dispatch")) return;
  brain.finishRuntimePersistence(true);
  advance();
  durableResizeRequests(brain);
  if (!suite.require(brain.memberRelocation(id) && brain.memberRelocation(id)->operationID == operation &&
                     brain.memberRelocation(id)->replacementContainerUUID == replacement && chargedOnce(spare) &&
                     !brain.containers.contains(replacement) && !brain.statefulReseedPredecessorExcluded(source) &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0,
                     "relocation_promotion_holds_reserved_move_on_short_data")) return;
  suite.expect(balance(brain, spare, replacement, false, 16'384 - 768, 1, -1),
               "relocation_preserves_negative_data_balance_after_promotion");
  if (!suite.require(!adjustments(0) && adjustments(1) == 1 && adjustments(2) == 1 && !adjustments(3),
                     "relocation_resizes_only_survivors_while_destination_short")) return;
  reportPools(growth.filesystemMB, growth.storageMB);
  auto sendResourceReply = servingResourceReplySender(suite, brain, machines);
  sendResourceReply(1, 0x7a512001, 1, 768, 1024, true);
  sendResourceReply(1, 0x7a512002, 1, 768, 1024, true);
  sendResourceReply(2, 0x7a512002, 1, 768, 1023, true);
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, false);
  durableResizeRequests(brain);
  advance();
  durableResizeRequests(brain);
  if (!suite.require(!brain.containers.contains(replacement) && adjustments(1) == 1 && adjustments(2) == 2 &&
                     brain.containers.at(0x7a512001)->runtime_memoryMB == 768 &&
                     brain.containers.at(0x7a512002)->runtime_memoryMB == 512 &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0,
                     "relocation_partial_wrong_and_negative_receipts_only_retry_pending_survivor")) return;
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  durableResizeRequests(brain);
  machines[1].neuron.wBuffer.clear();
  machines[2].neuron.wBuffer.clear();
  ContainerView observer;
  observer.uuid = 0x7a519000;
  observer.applicationID = 6;
  observer.machine = &machines[3];
  observer.fragment = 100;
  observer.setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment,
                          observer.machine->fragment, observer.fragment);
  observer.addresses.emplace_back(observer.meshAddress, uint8_t(128));
  observer.subscriptions.emplace(client, Subscription(client, ContainerState::scheduled,
                                                     ContainerState::destroying, SubscriptionNature::all));
  brain.mesh->subscribe(client, &observer, SubscriptionNature::all, false);
  advance();
  if (!suite.require(brain.containers.contains(replacement) && deployment.containers.size() == 4,
                     "relocation_stages_exactly_one_candidate")) return;
  auto *target = brain.containers.at(replacement);
  suite.expect(target->machine == &machines[3] && target->shardGroup == source->shardGroup &&
                   target->subscriptions.contains(seed) && target->subscribedTo.hasEntryFor(seed, source) &&
                   target->advertisements.contains(client) &&
                   target->advertisements.at(client).startAt == ContainerState::none &&
                   target->runtime_memoryMB == 768 && source->advertisements.contains(client) &&
                   countQueuedNeuronFrames(machines[3].neuron, NeuronTopic::spinContainer) == 0,
               "relocation_candidate_subscribes_to_seed_but_client_is_held");
  brain.finishRuntimePersistence(true);
  advance();
  // A confirmed allocation can regress while local launch persistence is held.
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  brain.finishRuntimePersistence(true);
  advance();
  if (!suite.require(!adjustments(1) && adjustments(2) == 1 &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0 &&
                     deployment.containers.size() == 4, "relocation_rechecks_survivors_at_spin_dispatch")) return;
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  machines[2].neuron.wBuffer.clear();
  advance();
  brain.finishRuntimePersistence(true);
  advance();
  if (!suite.require(countQueuedNeuronFrames(machines[3].neuron, NeuronTopic::spinContainer) == 1 &&
                     deployment.containers.size() == 4,
                     "relocation_dispatches_one_durable_seed_launch")) return;
  suite.expect(brain.refreshStatefulServingMachineCapacity({&spare}) && chargedOnce(spare) &&
                   !spare.storagePoolFit(growth, 1, {}),
               "relocation_indexed_candidate_replaces_intent_debit_once");
  const auto *admitted = brain.memberRelocation(id);
  suite.expect(admitted && admitted->revision > initialRevision &&
                   balance(brain, spare, replacement, true, 16'384 - 768, 0, 0),
               "relocation_indexed_successor_keeps_one_debit");
  deployment.containerIsHealthy(target);
  advance();
  suite.expect(brain.memberRelocation(id) &&
                   brain.memberRelocation(id)->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember &&
                   !brain.statefulReseedPredecessorExcluded(source), "relocation_health_alone_cannot_cut_over");
  deployment.containerIsRuntimeReady(target);
  advance();
  suite.expect(!brain.statefulReseedPredecessorExcluded(source) &&
                   observer.subscribedTo.hasEntryFor(client, source) && !observer.subscribedTo.hasEntryFor(client, target) &&
                   target->advertisements.contains(client) && target->advertisements.at(client).startAt == ContainerState::none,
               "relocation_cutover_waits_for_durable_receipt");
  brain.finishRuntimePersistence(true);
  // Prove post-cutover recovery still requires both current allocations.
  sendResourceReply(1, 0x7a512001, 1, 512, 1024, false);
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  advance();
  if (!suite.require(brain.statefulReseedPredecessorExcluded(source) && !source->advertisements.contains(client) &&
          !observer.subscribedTo.hasEntryFor(client, source) && observer.subscribedTo.hasEntryFor(client, target) &&
          target->advertisements.contains(client) && target->advertisements.at(client).startAt == ContainerState::healthy &&
          countQueuedNeuronFrames(machines[1].neuron, NeuronTopic::adjustContainerResources) == 1 &&
          countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::adjustContainerResources) == 1 &&
          !brain.statefulTopologyRetirementStarted(id, operation),
          "relocation_cutover_updates_two_survivors_before_retiring_source")) return;
  brain.mesh->stopSubscription(client, &observer, SubscriptionNature::all, false);
  sendResourceReply(0, sourceUUID, 1, 768, 1024, true);
  suite.expect(source->runtime_memoryMB == 512 && machines[0].memoryMB_available == 128,
               "relocation_predecessor_cannot_claim_survivor_allocation");
  sendResourceReply(1, 0x7a512001, 1, 768, 1024, true);
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  advance();
  suite.expect(!brain.statefulTopologyRetirementStarted(id, operation),
               "relocation_failed_survivor_receipt_blocks_retirement");
  // Rebuild both balances from the allocator at each journal boundary.
  // Match only fresh observations, never a prior sample of the same revision.
  const auto cutover = brain.masterAuthorityRuntimeState.generation;
  auto retirement = [&](uint64_t generation, uint64_t durable, bool acked, bool released) {
    const auto *active = brain.memberRelocation(id);
    ProdigyContainerRetirementJournal journal = {};
    if (!active || active->operationID != operation || active->revision != cutover ||
        active->relocationSourceUUID != sourceUUID || active->replacementContainerUUID != replacement ||
        brain.masterAuthorityEpoch != previous.masterAuthorityEpoch + 1 ||
        brain.masterAuthorityRuntimeState.generation != generation ||
        brain.durableMasterAuthorityRuntimeStateGeneration != durable ||
        brain.masterAuthorityRuntimeStateDurable != (generation == durable) ||
        !brain.decodeContainerRetirementJournal(brain.masterAuthorityRuntimeState, journal)) return false;
    const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, sourceUUID);
    if (generation == cutover)
    {
      if (intent) return false;
    }
    else if (!intent || intent->deploymentID != id || intent->topologyOperationID != operation ||
             intent->machineUUID != machines[0].uuid || intent->killAcked != acked) return false;
    if (brain.containers.contains(sourceUUID) == released) return false;
    return brain.refreshStatefulServingMachineCapacity({&machines[0], &spare}) &&
           balance(brain, machines[0], replacement, false, released ? 640 : 128,
                   released ? 8192 : 8128, released ? 57344 : 56320) &&
           balance(brain, spare, replacement, true, 16'384 - 768, 0, 0);
  };
  suite.expect(retirement(cutover, cutover, false, false), "relocation_survivor_failure_keeps_source_charged");
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  advance();
  suite.expect(brain.statefulTopologyRetirementStarted(id, operation) &&
                   !brain.statefulTopologyRetirementSettled(id, operation) && brain.containers.contains(sourceUUID) &&
                   machines[0].memoryMB_available == 128 && chargedOnce(machines[0]) && chargedOnce(spare),
               "relocation_source_stays_charged_until_retirement_receipt");
  suite.expect(retirement(cutover + 1, cutover, false, false), "relocation_intent_keeps_source_charged");
  brain.finishRuntimePersistence(true);
  machines[0].neuron.wBuffer.clear();
  (void)brain.reconcileContainerRetirements();
  suite.expect(countQueuedNeuronFrames(machines[0].neuron, NeuronTopic::killContainer) == 1 &&
                   brain.containers.contains(sourceUUID), "relocation_dispatches_one_journaled_kill");
  suite.expect(!brain.noteContainerRetirementTerminal(sourceUUID, &machines[1].neuron),
               "relocation_wrong_machine_cannot_acknowledge_source");
  suite.expect(!brain.noteContainerRetirementTerminal(replacement, &machines[0].neuron) &&
                   retirement(cutover + 1, cutover + 1, false, false),
               "relocation_foreign_receipts_cannot_release_source");
  if (!suite.require(brain.noteContainerRetirementTerminal(sourceUUID, &machines[0].neuron),
                     "relocation_source_machine_acknowledges_retirement")) return;
  suite.expect(!brain.reconcileContainerRetirements() && !brain.statefulTopologyRetirementSettled(id, operation) &&
                   retirement(cutover + 2, cutover + 1, true, false),
               "relocation_pending_receipt_keeps_source_charged");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.statefulTopologyRetirementSettled(id, operation) &&
                   retirement(cutover + 2, cutover + 2, true, false),
               "relocation_durable_receipt_permits_reconciliation");
  (void)brain.reconcileContainerRetirements();
  suite.expect(retirement(cutover + 3, cutover + 2, true, true),
               "relocation_reconciliation_returns_exact_source_grant");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.noteContainerRetirementTerminal(sourceUUID, &machines[0].neuron) &&
                   brain.reconcileContainerRetirements() && retirement(cutover + 3, cutover + 3, true, true),
               "relocation_duplicate_receipt_cannot_refund_twice");
  advance();
  brain.finishRuntimePersistence(true);
  advance();
  suite.expect(!brain.containers.contains(sourceUUID) && !brain.memberRelocation(id) &&
                   deployment.containers.size() == 3 && deployment.plan.config.memoryMB == 768 &&
                   deployment.nShardGroups == 1 && deployment.nTargetBase == 3 &&
                   brain.masterAuthorityRuntimeState.statefulServingAuthorities.front().members.size() == 3,
               "relocation_finishes_one_shard_without_a_second_cohort");
  suite.expect(brain.refreshStatefulServingMachineCapacity({&machines[0], &spare}) &&
                   !machines[0].storageReserved.artifactMB && !machines[0].storageReserved.dataMB && chargedOnce(spare),
               "relocation_retirement_releases_only_predecessor_pools");
}

// Included after TestBrain/StreamingTestBrain/TestSuite and the serving
// authority helpers in prodigy_brain_replication_credentials_unit.cpp.
// Every stateful application grows vertically
// through the same in-place path; the plan alone owns the scaler.
// A reserved move whose destination leaves the fleet before cutover aborts
// durably: the original members return at the source epoch and the deployed
// config, and the spare's debit and the survivors' grants are released.
// A constrained member's Neuron refuses an in-place step. On a plan that moves
// constructively, the next evaluation moves that member to a machine where
// the plan's grant fits, once, and decides no further growth meanwhile.
static void testRefusedMemberRelocation(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                        Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const auto sourceUUID = source->uuid;
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  VerticalScaler memory = {};
  memory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  memory.percentile = 90.;
  memory.lookbackSeconds = 60;
  memory.threshold = 80.;
  memory.direction = Scaler::Direction::upscale;
  memory.resource = ScalingDimension::memory;
  memory.increment = 256;
  deployment.plan.verticalScalers.push_back(memory);

  // The step to 768 MB is committed in place; every member but the source
  // applied it.
  const ApplicationConfig before = deployment.plan.config;
  deployment.plan.config.memoryMB = 768;
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  for (auto *member : deployment.containers)
    if (member != source) member->runtime_memoryMB = deployment.plan.config.totalMemoryMB();
  machines[3].memoryMB_available = 16'384;
  Machine& spare = machines[3];
  spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
  spare.hardware.disks.front().sizeMB = deployment.plan.config.filesystemMB;
  spare.hardware.disks.back().sizeMB = deployment.plan.config.storageMB;
  spare.refreshStorageCapacity();
  ProdigyDeploymentTargetTestAccess::expectResize(deployment, sourceUUID);
  const int64_t now = Time::now<TimeResolution::ms>();
  const uint32_t reportsBefore = deployment.statefulResizeRefusalReports;
  deployment.refuseVerticalResize(source, uint16_t(applicationSharedCPUCoreHint(before)), before.memoryMB, before.storageMB,
                                  true, now);
  suite.expect(deployment.statefulResizeRefusalReports == reportsBefore + 1 && source->runtime_memoryMB == before.totalMemoryMB() &&
                   ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0,
               "refused_member_is_recorded_on_its_old_grant");

  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  const auto *move = brain.memberRelocation(id);
  suite.expect(move && move->relocationSourceUUID == sourceUUID && move->relocationMachineUUID == spare.uuid &&
                   move->targetConfig.memoryMB == 768 && deployment.plan.config.memoryMB == 768,
               "refused_member_moves_to_a_machine_where_the_grant_fits");
  const auto operation = move ? move->operationID : 0;
  brain.finishRuntimePersistence(true);
  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now + 1, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now + 1);
  const auto *still = brain.memberRelocation(id);
  suite.expect(still && still->operationID == operation && deployment.plan.config.memoryMB == 768,
               "refused_member_move_is_one_at_a_time_and_growth_waits");

  // Leave the fixture's teardown a steady deployment.
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
  deployment.statefulResizeRefusals.clear();
  deployment.plan.config = before;
  for (auto *member : deployment.containers) member->runtime_memoryMB = before.totalMemoryMB();
}

// A plan that does not move members leaves a refused member on its grant and
// says so once.
static void testRefusedMemberStaysWithoutConstructiveMoves(TestSuite& suite, StreamingTestBrain& brain,
                                                           ApplicationDeployment& deployment, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  deployment.plan.moveConstructively = false;
  deployment.state = DeploymentState::running;
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  const ApplicationConfig before = deployment.plan.config;
  deployment.plan.config.memoryMB = 768;
  ProdigyDeploymentTargetTestAccess::expectResize(deployment, source->uuid);
  const int64_t now = Time::now<TimeResolution::ms>();
  const uint32_t reportsBefore = deployment.statefulResizeRefusalReports;
  deployment.refuseVerticalResize(source, uint16_t(applicationSharedCPUCoreHint(before)), before.memoryMB, before.storageMB,
                                  false, now);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  suite.expect(deployment.statefulResizeRefusalReports == reportsBefore + 1 && !brain.memberRelocation(id),
               "refused_member_stays_when_the_plan_does_not_move_members");
  deployment.statefulResizeRefusals.clear();
  deployment.plan.config = before;
  deployment.plan.moveConstructively = true;
}

static void testMemberRelocationAbort(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                      Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const auto sourceUUID = source->uuid;
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  VerticalScaler memory = {};
  memory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  memory.percentile = 90.;
  memory.lookbackSeconds = 60;
  memory.threshold = 80.;
  memory.direction = Scaler::Direction::upscale;
  memory.resource = ScalingDimension::memory;
  memory.increment = 256;
  deployment.plan.verticalScalers.push_back(memory);
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  machines[0].totalMemoryMB = machines[0].ownedMemoryMB = 640;
  machines[0].memoryMB_available = 128;
  machines[3].memoryMB_available = 16'384;
  ApplicationConfig growth = deployment.plan.config;
  growth.memoryMB = 768;
  Machine& spare = machines[3];
  spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
  spare.hardware.disks.front().sizeMB = growth.filesystemMB;
  spare.hardware.disks.back().sizeMB = growth.storageMB;
  spare.refreshStorageCapacity();
  const int64_t now = Time::now<TimeResolution::ms>();
  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  const auto *move = brain.memberRelocation(id);
  if (!suite.require(move && move->relocationMachineUUID == spare.uuid && move->members.size() == 3,
                     "relocation_abort_fixture_reserves_a_move")) return;
  const auto operation = move->operationID;
  const auto sourceEpoch = move->sourceEpoch;
  brain.finishRuntimePersistence(true);
  suite.expect(!brain.restoreStatefulServingDecision(&deployment) && brain.memberRelocation(id),
               "relocation_waits_while_the_destination_remains");
  durableResizeRequests(brain);

  // The destination leaves the fleet before any replacement launched.
  brain.machines.erase(&spare);
  brain.machinesByUUID.erase(spare.uuid);
  (void)brain.restoreStatefulServingDecision(&deployment);
  const ProdigyStatefulServingAuthority *aborted = nullptr;
  for (const auto& authority : brain.masterAuthorityRuntimeState.statefulServingAuthorities)
    if (authority.deploymentID == id) aborted = &authority;
  const bool sourceKept = aborted && std::any_of(aborted->members.begin(), aborted->members.end(),
      [&](const auto& member) { return member.containerUUID == sourceUUID && !member.isSource && member.advertiseClient; });
  suite.expect(aborted && !brain.memberRelocation(id) && aborted->operationID == operation &&
                   aborted->phase == StatefulWorkerTopologyUpgradePhase::none && aborted->targetEpoch == sourceEpoch &&
                   aborted->members.size() == 3 && sourceKept && aborted->targetConfig.memoryMB == 512 &&
                   !aborted->relocationMachineUUID && !aborted->replacementContainerUUID,
               "relocation_aborts_durably_when_the_destination_is_lost");
  bool restored = true;
  for (const auto& state : brain.statefulServingRuntimeStates)
    if (state.plan.config.deploymentID() == id) restored &= state.plan.config.memoryMB == 512;
  suite.expect(restored, "relocation_abort_returns_every_member_to_the_deployed_config");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.refreshStatefulServingMachineCapacity({&machines[0], &machines[1]}) &&
                   machines[1].memoryMB_available == 16'384 - 512 && deployment.plan.config.memoryMB == 512,
               "relocation_abort_releases_the_survivor_grants");
  brain.machines.insert(&spare);
  brain.machinesByUUID.insert_or_assign(spare.uuid, &spare);
}

static void testStatefulServingResourceAdjustmentCase(TestSuite& suite, uint16_t applicationID,
                                                      bool neverShard, bool relocate, bool sequential,
                                                      bool abort = false, bool refused = false)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x7a510001;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;

  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.brainConfig.datacenterFragment = 1;
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine self = {}; self.uuid = local.uuid; self.isBrain = true;
  brain.authoritativeTopology.machines.push_back(self);
  brain.masterAuthorityEpoch = 0x7a51;
  brain.masterAuthorityRuntimeState.generation = 70;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 70;
  brain.holdRuntimePersistence = true;

  ApplicationDeployment deployment = {};
  deployment.plan = makeDeploymentPlan(applicationID, 1);
  deployment.plan.isStateful = true;
  deployment.plan.config.type = ApplicationType::stateful;
  deployment.plan.config.nLogicalCores = 1;
  deployment.plan.config.memoryMB = 512;
  deployment.plan.config.storageMB = 1024;
  deployment.plan.stateful.writerMode = relocate ? StatefulWriterMode::allMasters : StatefulWriterMode::localSingleWriter;
  // Only a constructive plan may seed a replacement before its source retires.
  deployment.plan.moveConstructively = relocate;
  deployment.plan.stateful.neverShard = neverShard;
  prodigyDeriveStatefulServicePrefixes(deployment.plan.stateful, applicationID);
  deployment.nShardGroups = sequential ? 2 : 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.deploymentsByApp.insert_or_assign(deployment.plan.config.applicationID, &deployment);

  Machine machines[4] = {};
  Rack racks[4] = {};
  ContainerView containers[3] = {};
  ContainerView *moving = nullptr;
  const ApplicationConfig base = deployment.plan.config;
  for (uint32_t i = 0; i < (relocate ? 4u : 3u); ++i)
  {
    Machine& machine = machines[i];
    racks[i].uuid = 0x7a513000 + i;
    machine.rack = &racks[i];
    racks[i].machines.insert(&machine);
    brain.racks.insert_or_assign(racks[i].uuid, &racks[i]);
    machine.uuid = relocate && i == 0 ? local.uuid : 0x7a511000 + i;
    machine.slug.assign("resource-authority"_ctv);
    if (relocate)
    {
      machine.lifetime = MachineLifetime::owned;
      machine.hardware.cpu.architecture = base.architecture;
      machine.rackUUID = racks[i].uuid;
      if (!i) machine.slug.assign("constrained-member"_ctv);
    }
    machine.private4 = 0x0a7a5100 + i;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.fragment = 100 + i;
    if (relocate)
    {
      machine.reportedFragment = machine.fragment;
      machine.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
    }
    machine.totalLogicalCores = machine.ownedLogicalCores = 8;
    machine.totalMemoryMB = machine.ownedMemoryMB = sequential && !i ? 1152 : 16'384;
    machine.totalStorageMB = machine.ownedStorageMB = 65'536;
    const int count = i == 3 ? 0 : int(deployment.nShardGroups);
    machine.nLogicalCores_available = 8 - count;
    machine.memoryMB_available = int32_t(machine.totalMemoryMB) - count * int32_t(base.totalMemoryMB());
    machine.storageMB_available = 65'536 - count * int32_t(base.totalStorageMB());
    seedPlacementInventory(machine, 8192, 57'344);
    if (sequential)
    {
      machine.hardware.memory.totalMB = machine.totalMemoryMB;
      machine.hardware.cpu.logicalCores = machine.totalLogicalCores;
    }
    if (count) machine.storageReserved.adjust(base, count);
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = int(100 + i);
    machine.neuron.connected = true;
    machine.neuron.pendingSend = true;
    machine.neuron.ioGeneration = 1;
    machine.neuron.artifactCapabilityPending = false;
    machine.neuron.artifactChunksEnabled = true;
    machine.neuron.verifiedInstalledBundleSHA256.assign(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
    machine.neuron.verifiedInstalledBundleIOGeneration = machine.neuron.ioGeneration;
    machine.neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);

    MachineConfig config = {};
    config.slug = machine.slug;
    config.nLogicalCores = 8;
    config.nMemoryMB = relocate && !i ? (sequential ? 1152 : 640) : 16'384;
    config.nStorageMB = 65'536;
    brain.brainConfig.configBySlug.insert_or_assign(config.slug, config);
  }
  for (uint32_t index = 0; index < 3u * deployment.nShardGroups; ++index)
  {
    const auto i = index % 3, shard = index / 3;
    Machine& machine = machines[i];
    if (relocate && index == 0) moving = new ContainerView();
    ContainerView& container = shard ? *new ContainerView() : (relocate && !i ? *moving : containers[i]);
    container.uuid = 0x7a512000 + index;
    container.deploymentID = deployment.plan.config.deploymentID();
    container.applicationID = deployment.plan.config.applicationID;
    container.machine = &machine;
    container.isStateful = true;
    container.shardGroup = shard;
    container.fragment = index + 1;
    container.state = ContainerState::healthy;
    container.runtimeReady = true;
    container.lifetime = ApplicationLifetime::base;
    container.runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(base));
    container.runtime_memoryMB = base.totalMemoryMB();
    container.runtime_storageMB = base.totalStorageMB();
    container.setMeshAddress(
        container_network_subnet6, brain.brainConfig.datacenterFragment, machine.fragment, container.fragment);
    container.addresses.emplace_back(container.meshAddress, uint8_t(128));
    container.explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment.plan.stateful,
                                                                             deployment.plan.config.applicationID, shard);
    container.explicitStatefulTopology.shardGroup = shard;
    container.explicitStatefulTopology.topologyEpoch = 7;
    container.explicitStatefulTopology.sourceEpoch = 7;
    container.explicitStatefulTopology.targetEpoch = 7;
    container.explicitStatefulTopology.servingMode = StatefulTopologyServingMode::serve;
    if (relocate)
    {
      deployment.countPerMachine[&machine]++;
      deployment.countPerRack[machine.rack]++;
      deployment.racksByShardGroup[shard].insert(machine.rack);
      container.advertisements.emplace(container.explicitStatefulMeshRoles.seeding,
          Advertisement(container.explicitStatefulMeshRoles.seeding, ContainerState::healthy,
                        ContainerState::destroying, uint16_t(32000 + index)));
    }
    if (relocate || i == 0) container.advertisements.emplace(container.explicitStatefulMeshRoles.client,
        Advertisement(container.explicitStatefulMeshRoles.client, ContainerState::healthy,
                      ContainerState::destroying, uint16_t(31000 + index)));
    brain.containers.insert_or_assign(container.uuid, &container);
    machine.upsertContainerIndexEntry(container.deploymentID, &container);
    deployment.containers.insert(&container);
    deployment.containersByShardGroup.insert(shard, &container);
  }

  if (relocate)
  {
    if (sequential) testSequentialMemberRelocations(suite, brain, deployment, machines);
    else if (abort) testMemberRelocationAbort(suite, brain, deployment, machines, moving);
    else if (refused)
    {
      testRefusedMemberStaysWithoutConstructiveMoves(suite, brain, deployment, moving);
      testRefusedMemberRelocation(suite, brain, deployment, machines, moving);
    }
    else testSingleMemberRelocation(suite, brain, deployment, machines, moving);
    thisBrain = &brain;
    for (auto *member : deployment.containers)
    {
      member->machine->removeContainerIndexEntry(member->deploymentID, member);
      brain.containers.erase(member->uuid);
      if (member != &containers[1] && member != &containers[2]) delete member;
    }
    deployment.containers.clear();
    brain.deployments.erase(base.deploymentID());
    brain.deploymentsByApp.erase(applicationID);
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
    return;
  }

  Whitehole verticalWhitehole = {};
  verticalWhitehole.transport = ExternalAddressTransport::tcp;
  verticalWhitehole.family = ExternalAddressFamily::ipv6;
  verticalWhitehole.source = ExternalAddressSource::hostPublicAddress;
  verticalWhitehole.hasAddress = true;
  verticalWhitehole.address = IPAddress("2001:db8:7a51::1", true);
  verticalWhitehole.sourcePort = 49'152;
  verticalWhitehole.bindingNonce = 0x7a510001;
  containers[0].whiteholes.push_back(verticalWhitehole);
  suite.require(deployment.reserveWhiteholeAddressPortLease(
                    verticalWhitehole, deployment.routableResourceLeaseOwner()),
                "serving_resource_fixture_reserves_live_whitehole_binding");
  // A steady single-writer group already has its durable, announced single
  // holder: the member that advertises clients.  Without it the first
  // restore would assign one and leave a pending authority commit.
  const uint64_t clientService = containers[0].explicitStatefulMeshRoles.client;
  ProdigySingleHolderRecord holderRecord = {};
  holderRecord.service = clientService;
  holderRecord.generation = 1;
  holderRecord.holderUUID = containers[0].uuid;
  prodigyUpsertSingleHolderRecord(brain.singleHolderRuntimeState, holderRecord);
  brain.singleHolderAnnouncedGeneration.insert_or_assign(clientService, holderRecord.generation);
  brain.finishRuntimePersistence(true);

  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = deployment.plan.config.deploymentID();
  authority.applicationID = deployment.plan.config.applicationID;
  authority.operationID = 0x7a51;
  authority.revision = brain.masterAuthorityRuntimeState.generation;
  authority.phase = StatefulWorkerTopologyUpgradePhase::none;
  authority.sourceEpoch = 7;
  authority.targetEpoch = 7;
  authority.targetConfig = base;
  for (uint32_t i = 0; i < 3; ++i)
  {
    BrainReplicatedContainerRuntimeState state = {};
    suite.require(brain.captureReplicatedContainerRuntimeState(&containers[i], state),
                  "serving_resource_fixture_captures_exact_steady_member");
    state.machineUUID = machines[i].uuid;
    state.runtimeLogicalCores = containers[i].runtime_nLogicalCores;
    state.runtimeMemoryMB = containers[i].runtime_memoryMB;
    state.runtimeStorageMB = containers[i].runtime_storageMB;
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = containers[i].uuid;
    member.machineUUID = machines[i].uuid;
    member.shardGroup = 0;
    member.advertiseClient = i == 0;
    suite.require(prodigyStatefulServingRuntimeDigest(state, member.planSHA256),
                  "serving_resource_fixture_hashes_exact_steady_member");
    authority.members.push_back(std::move(member));
    brain.statefulServingRuntimeStates.push_back(std::move(state));
  }
  suite.require(prodigyValidateStatefulServingAuthority(authority, brain.statefulServingRuntimeStates,
                                                         authority.revision),
                "serving_resource_fixture_validates_three_member_steady_authority");
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(authority);
  suite.require(brain.containerRetirementAuthorityAcknowledged(),
                "serving_resource_fixture_has_commissioned_authority_ack");

  using Admission = BrainBase::StatefulServingResourceAdjustmentAdmission;
  ApplicationConfig desired = base;
  desired.memoryMB += 256;
  desired.storageMB += 512;
  // The extended request is allowed only on the same authenticated control
  // stream that supplied the installed-bundle capability witness.
  const String artifactWitness =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
  machines[0].neuron.verifiedInstalledBundleSHA256.clear();
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_missing_bundle_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleSHA256.assign(artifactWitness);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_stale_bundle_io_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  machines[0].neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch + 1;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_wrong_bundle_authority_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
  // The aggregate has ample spare space. Only a confirmed increase of
  // this member's data capacity may admit the larger durable target.
  auto& mount = machines[0].hardware.disks.back();
  const uint64_t normalDataMB = mount.sizeMB;
  mount.sizeMB = desired.storageMB - 1;
  machines[0].refreshStorageCapacity();
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[0].storageReserved.dataMB == base.storageMB,
               "serving_resource_short_data_mount_holds_growth_before_persistence");
  mount.sizeMB = normalDataMB;
  machines[0].refreshStorageCapacity();
  const uint32_t desiredTotalMemory = desired.totalMemoryMB();
  const uint32_t desiredTotalStorage = desired.totalStorageMB();
  const int32_t availableBefore[3] = {machines[0].memoryMB_available, machines[1].memoryMB_available,
                                      machines[2].memoryMB_available};
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.size() == 1,
               "serving_resource_holds_exact_authority_target_before_persistence");
  bool stagedExact = brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.memoryMB == desired.memoryMB &&
                     brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.storageMB == desired.storageMB;
  for (uint32_t i = 0; i < 3; ++i)
  {
    String digest = {};
    stagedExact &= prodigyStatefulServingApplicationConfigEqual(brain.statefulServingRuntimeStates[i].plan.config, desired) &&
                   prodigyStatefulServingRuntimeDigest(brain.statefulServingRuntimeStates[i], digest) &&
                   digest.equals(brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].members[i].planSHA256) &&
                   deployment.plan.config.memoryMB == base.memoryMB &&
                   containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[i].neuron.wBuffer.empty() &&
                   machines[i].memoryMB_available < availableBefore[i];
  }
  const bool stagedWhiteholeRetained = brain.statefulServingRuntimeStates.size() == 3 &&
                                      brain.statefulServingRuntimeStates[0].plan.whiteholes.size() == 1 &&
                                      equalSerializedObjects(
                                          brain.statefulServingRuntimeStates[0].plan.whiteholes[0], verticalWhitehole) &&
                                      containers[0].whiteholes.size() == 1 &&
                                      equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                                      brain.routableResourceLeaseRuntimeState.size() == 1;
  suite.expect(stagedExact,
               "serving_resource_preack_seals_all_member_digests_reserves_capacity_without_runtime_mutation");
  suite.expect(stagedWhiteholeRetained,
               "serving_resource_preack_seals_live_whitehole_binding_with_vertical_target");

  brain.finishRuntimePersistence(false);
  suite.expect(deployment.plan.config.memoryMB == base.memoryMB &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].neuron.wBuffer.empty(),
               "serving_resource_failed_receipt_has_no_runtime_or_neuron_side_effect");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1 && machines[0].neuron.wBuffer.empty(),
               "serving_resource_failed_receipt_retries_retained_exact_target");
  brain.finishRuntimePersistence(true);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  (void)brain.restoreStatefulServingDecision(&deployment);
  // A resize request leaves the master only once its deltaID is durable.
  auto settle = [&]() -> void {
    while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  };
  suite.expect(countQueuedNeuronFrames(machines[1].neuron, NeuronTopic::adjustContainerResources) == 0 &&
                   countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::adjustContainerResources) == 0 &&
                   !brain.pendingRuntimePersistence.empty(),
               "resize_adoption_request_waits_for_its_durable_delta_id");
  settle();
  uint32_t supportedWitnessFrames = 0;
  for (uint32_t i = 1; i < 3; ++i)
    forEachMessageInBuffer(machines[i].neuron.wBuffer, [&](Message *message) {
      supportedWitnessFrames += NeuronTopic(message->topic) == NeuronTopic::adjustContainerResources;
    });
  suite.expect(machines[0].neuron.wBuffer.empty() && supportedWitnessFrames == 2 &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB(),
               "serving_resource_stale_bundle_witness_skips_only_unsupported_machine");
  for (auto& machine : machines) machine.neuron.wBuffer.clear();
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_durable_receipt_restores_steady_target");
  settle();
  suite.expect(containers[0].whiteholes.size() == 1 &&
                   equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                   brain.routableResourceLeaseRuntimeState.size() == 1,
               "serving_resource_restore_preserves_live_whitehole_binding_after_vertical_target");

  auto countFrames = [&](NeuronTopic topic) -> uint32_t {
    uint32_t count = 0;
    for (auto& machine : machines)
      forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
        count += NeuronTopic(message->topic) == topic;
      });
    return count;
  };
  auto clearNeuronBuffers = [&]() -> void {
    for (auto& machine : machines) machine.neuron.wBuffer.clear();
  };
  auto sendResourceReply = servingResourceReplySender(suite, brain, machines);
  auto sendMalformedResourceReply = [&](uint32_t machineIndex, uint128_t uuid) -> void {
    String reply = {};
    const uint32_t header = Message::appendHeader(reply, NeuronTopic::adjustContainerResources);
    Message::append(reply, uint8_t(1));
    Message::append(reply, uuid);
    Message::append(reply, uint16_t(applicationSharedCPUCoreHint(desired)));
    Message::append(reply, desired.memoryMB);
    Message::append(reply, desired.storageMB);
    // Deliberately omit the required success byte.
    Message::finish(reply, header);
    Message *message = reinterpret_cast<Message *>(reply.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal()) == false,
                 "serving_resource_reply_validator_rejects_missing_success");
    brain.neuronHandler(&machines[machineIndex].neuron, message);
  };
  auto commandsCarry = [&](const ApplicationConfig& expected) -> bool {
    bool correct = true;
    for (uint32_t i = 0; i < 3; ++i)
      forEachMessageInBuffer(machines[i].neuron.wBuffer, [&](Message *message) {
        if (NeuronTopic(message->topic) != NeuronTopic::adjustContainerResources) return;
        uint8_t *args = message->args;
        correct &= ProdigyIngressValidation::validateNeuronPayloadForNeuron(
            message->topic, args, message->terminal());
        uint128_t uuid = 0; uint16_t cores = 0; uint32_t memory = 0, storage = 0;
        Message::extractArg<ArgumentNature::fixed>(args, uuid);
        Message::extractArg<ArgumentNature::fixed>(args, cores);
        Message::extractArg<ArgumentNature::fixed>(args, memory);
        Message::extractArg<ArgumentNature::fixed>(args, storage);
        bool downscale = false;
        uint32_t graceSeconds = 0;
        uint8_t requestObservation = 0;
        uint64_t deltaID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, downscale);
        Message::extractArg<ArgumentNature::fixed>(args, graceSeconds);
        Message::extractArg<ArgumentNature::fixed>(args, requestObservation);
        Message::extractArg<ArgumentNature::fixed>(args, deltaID);
        const ProdigyResizeAdoptionRecord *record = brain.resizeAdoptionRecordView(uuid);
        correct &= uuid == containers[i].uuid &&
                   cores == uint16_t(applicationSharedCPUCoreHint(expected)) &&
                   memory == expected.memoryMB && storage == expected.storageMB &&
                   requestObservation == ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion &&
                   record != nullptr && deltaID == record->deltaID && record->outstanding();
      });
    return correct;
  };

  bool initialDispatch = deployment.plan.config.memoryMB == desired.memoryMB &&
                         deployment.plan.config.storageMB == desired.storageMB &&
                         countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                         countFrames(NeuronTopic::stateUpload) == 0 &&
                         countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                         commandsCarry(desired);
  for (uint32_t i = 0; i < 3; ++i)
  {
    // Dispatch is a request only: real allocation remains the old observation.
    initialDispatch &= containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                       containers[i].runtime_storageMB == base.totalStorageMB() &&
                       machines[i].runtimeReady;
  }
  suite.expect(initialDispatch,
               "serving_resource_ack_dispatches_base_delta_without_inventory_or_runtime_rewrite");
  // A restarted Neuron adopts its retained slices at the grant of the plan
  // the Brain replays to it. That plan carries the grown grant.
  auto replayCarries = [&](const ApplicationConfig& expected) -> bool {
    Vector<String> replay = {};
    if (!brain.collectNeuronStateUploadBootstraps(&machines[0], replay)) return false;
    for (const String& serialized : replay)
    {
      NeuronContainerBootstrap bootstrap = {};
      if (!BitseryEngine::deserializeSafe(serialized, bootstrap)) return false;
      if (bootstrap.plan.uuid != containers[0].uuid) continue;
      return applicationSharedCPUCoreHint(bootstrap.plan.config) == applicationSharedCPUCoreHint(expected) &&
          bootstrap.plan.config.nLogicalCores == expected.nLogicalCores &&
          bootstrap.plan.config.memoryMB == expected.memoryMB && bootstrap.plan.config.storageMB == expected.storageMB;
    }
    return false;
  };
  suite.expect(replayCarries(desired), "serving_resource_neuron_replay_carries_the_grown_grant");

  const int32_t availableAfterDesiredReservation = machines[0].memoryMB_available;
  const int32_t storageAfterDesiredReservation = machines[0].storageMB_available;
  clearNeuronBuffers();
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_restore_retries_while_resource_reply_is_lost");
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   countFrames(NeuronTopic::stateUpload) == 0 &&
                   countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                   commandsCarry(desired) &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_lost_reply_retries_idempotent_delta_without_capacity_change");

  // Receipt identity, owning connection, and exact wire shape are all checked
  // before an observation is accepted.
  clearNeuronBuffers();
  sendResourceReply(1, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  sendResourceReply(0, containers[0].uuid + 0x100, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  sendMalformedResourceReply(0, containers[0].uuid);
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true, 2);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  suite.expect(containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   countFrames(NeuronTopic::adjustContainerResources) == 0,
               "serving_resource_rejects_wrong_machine_uuid_and_unsupported_reply_version");

  // Failure reports the actual old allocation.  It remains observed, keeps the
  // reservation, and the normal restore path reissues the sealed desired delta.
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(base)),
                      base.memoryMB, base.storageMB, false);
  suite.expect(containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_failed_reply_preserves_old_observation_and_capacity");
  settle();
  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  settle();
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   commandsCarry(desired) &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_failed_reply_retries_without_double_charge");

  // Only a matching successful receipt advances observed usage.
  clearNeuronBuffers();
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                      desired.memoryMB, desired.storageMB, true);
  settle();
  (void)brain.restoreStatefulServingDecision(&deployment);
  bool desiredObserved = countFrames(NeuronTopic::adjustContainerResources) == 0;
  for (uint32_t i = 0; i < 3; ++i)
  {
    desiredObserved &= containers[i].runtime_memoryMB == desiredTotalMemory &&
                       containers[i].runtime_storageMB == desiredTotalStorage &&
                       machines[i].memoryMB_available == availableAfterDesiredReservation &&
                       machines[i].storageMB_available == storageAfterDesiredReservation;
  }
  desiredObserved &= brain.statefulServingRuntimeStates.size() == 3 &&
                     brain.statefulServingRuntimeStates[0].plan.whiteholes.size() == 1 &&
                     equalSerializedObjects(
                         brain.statefulServingRuntimeStates[0].plan.whiteholes[0], verticalWhitehole) &&
                     containers[0].whiteholes.size() == 1 &&
                     equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                     brain.routableResourceLeaseRuntimeState.size() == 1;
  suite.expect(desiredObserved,
               "serving_resource_successful_upscale_reply_updates_observed_runtime_once_and_retains_live_whitehole_binding");

  // A failed observation may legitimately report no writable /storage volume.
  // It still records the filesystem allocation and retains the larger sealed
  // target reservation until an ordinary observation restores the prior fact.
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, 0, false);
  suite.expect(containers[0].runtime_storageMB == desired.filesystemMB &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_zero_storage_failure_observes_filesystem_and_preserves_target_reservation");
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, false);
  suite.expect(containers[0].runtime_storageMB == desiredTotalStorage &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_restores_positive_observation_after_zero_storage_failure");

  // Stored data never shrinks in place: a smaller storage target is refused
  // at admission, with or without a smaller memory target, and nothing is
  // staged, reserved or sent.
  ApplicationConfig smallerStorage = desired;
  smallerStorage.storageMB = base.storageMB;
  ApplicationConfig smallerBoth = smallerStorage;
  smallerBoth.memoryMB = base.memoryMB;
  {
    const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
    clearNeuronBuffers();
    suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, smallerStorage) == Admission::rejected &&
                     brain.prepareStatefulServingResourceAdjustment(&deployment, smallerBoth) == Admission::rejected &&
                     brain.masterAuthorityRuntimeState.generation == generation &&
                     brain.pendingRuntimePersistence.empty() &&
                     brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.storageMB == desired.storageMB &&
                     machines[0].storageMB_available == storageAfterDesiredReservation &&
                     countFrames(NeuronTopic::adjustContainerResources) == 0,
                 "serving_resource_storage_downscale_is_refused_at_admission");
  }

  // A memory downscale is asked of the store in place. It reserves the old
  // observed size through held and failed persistence and only releases
  // after a matching successful reply.
  ApplicationConfig smaller = desired;
  smaller.memoryMB = base.memoryMB;
  brain.holdRuntimePersistence = true;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, smaller) == Admission::pending &&
                   brain.pendingRuntimePersistence.size() == 1 &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_downscale_stages_without_releasing_observed_capacity");
  brain.finishRuntimePersistence(false);
  suite.expect(containers[0].runtime_memoryMB == desiredTotalMemory &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].neuron.wBuffer.empty(),
               "serving_resource_downscale_failed_persistence_keeps_old_observation_and_capacity");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1,
               "serving_resource_downscale_failed_persistence_retains_retry");
  brain.finishRuntimePersistence(true);
  clearNeuronBuffers();
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_downscale_durable_receipt_restores_target");
  settle();
  bool downscaleDispatch = countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                           countFrames(NeuronTopic::stateUpload) == 0 &&
                           countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                           commandsCarry(smaller);
  for (uint32_t i = 0; i < 3; ++i)
    downscaleDispatch &= containers[i].runtime_memoryMB == desiredTotalMemory;
  suite.expect(downscaleDispatch,
               "serving_resource_downscale_dispatch_preserves_observed_runtime_until_reply");

  // A failed downscale receipt still reports the larger allocation. It does
  // not release capacity and causes the retained target to be retried.
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                      desired.memoryMB, desired.storageMB, false);
  settle();
  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  settle();
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   commandsCarry(smaller) &&
                   containers[0].runtime_memoryMB == desiredTotalMemory &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_downscale_failed_reply_retries_without_early_release");

  clearNeuronBuffers();
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(smaller)),
                      smaller.memoryMB, smaller.storageMB, true);
  settle();
  (void)brain.restoreStatefulServingDecision(&deployment);
  const int32_t availableAfterSmallerObservation = machines[0].memoryMB_available;
  const int32_t storageAfterSmallerObservation = machines[0].storageMB_available;
  bool smallerObserved = countFrames(NeuronTopic::adjustContainerResources) == 0;
  for (uint32_t i = 0; i < 3; ++i)
  {
    smallerObserved &= containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                       containers[i].runtime_storageMB == desiredTotalStorage &&
                       machines[i].memoryMB_available == availableBefore[i] &&
                       machines[i].storageMB_available == storageAfterDesiredReservation;
  }
  suite.expect(smallerObserved,
               "serving_resource_successful_smaller_reply_releases_capacity_exactly_once");

  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 0 &&
                   machines[0].memoryMB_available == availableAfterSmallerObservation &&
                   machines[0].storageMB_available == storageAfterSmallerObservation,
               "serving_resource_smaller_reply_makes_restore_and_release_idempotent");

  // Replicated stale runtime keeps its existing projection rule: it may report
  // an old allocation, but cannot replace the sealed smaller desired config or
  // debit capacity a second time.
  BrainReplicatedContainerRuntimeState stale = brain.statefulServingRuntimeStates[0];
  stale.plan.config = desired;
  stale.runtimeLogicalCores = uint16_t(applicationSharedCPUCoreHint(desired));
  stale.runtimeMemoryMB = desiredTotalMemory;
  stale.runtimeStorageMB = desiredTotalStorage;
  brain.recoveringPersistedNeuronInventory = true;
  brain.applyReplicatedContainerRuntimeState(stale);
  brain.recoveringPersistedNeuronInventory = false;
  suite.expect(deployment.plan.config.memoryMB == smaller.memoryMB &&
                   machines[0].memoryMB_available == availableAfterSmallerObservation &&
                   machines[0].storageMB_available == storageAfterSmallerObservation,
               "serving_resource_cold_stale_runtime_cannot_revert_authority_or_double_charge");

  // The normal inventory path remains authoritative for an observed allocation.
  // Its stale large config is projected back to the smaller durable target,
  // while the physical large allocation retains the conservative reservation.
  ContainerPlan staleInventory = brain.statefulServingRuntimeStates[0].plan;
  staleInventory.config = desired;
  staleInventory.runtimeReady = true;
  String serializedStaleInventory = {};
  BitseryEngine::serialize(serializedStaleInventory, staleInventory);
  String staleInventoryUpload = {};
  const uint32_t staleInventoryHeader =
      Message::appendHeader(staleInventoryUpload, NeuronTopic::stateUpload);
  local_container_subnet6 staleInventoryNetwork = {};
  staleInventoryNetwork.dpfx = brain.brainConfig.datacenterFragment;
  staleInventoryNetwork.mpfx[2] = uint8_t(machines[0].fragment);
  Message::appendAlignedBuffer<Alignment::one>(
      staleInventoryUpload, reinterpret_cast<const uint8_t *>(&staleInventoryNetwork),
      sizeof(staleInventoryNetwork));
  Message::appendValue(staleInventoryUpload, serializedStaleInventory);
  Message::finish(staleInventoryUpload, staleInventoryHeader);
  brain.neuronHandler(&machines[0].neuron,
                      reinterpret_cast<Message *>(staleInventoryUpload.data()));
  suite.expect(deployment.plan.config.memoryMB == smaller.memoryMB &&
                   containers[0].runtime_memoryMB == desiredTotalMemory &&
                   containers[0].runtime_storageMB == desiredTotalStorage &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_stale_inventory_preserves_observed_large_allocation_under_smaller_authority");
  ApplicationConfig topologyChange = desired;
  uint32_t probeCores = desired.nLogicalCores;
  while (prodigyStatefulWorkerCountForLogicalCores(probeCores) ==
         prodigyStatefulWorkerCountForLogicalCores(desired.nLogicalCores)) ++probeCores;
  topologyChange.nLogicalCores = probeCores;
  ApplicationConfig nonResource = desired;
  nonResource.sTilKillable += 1;
  const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, topologyChange) == Admission::rejected &&
                   brain.prepareStatefulServingResourceAdjustment(&deployment, nonResource) == Admission::rejected &&
                   brain.masterAuthorityRuntimeState.generation == generation,
               "serving_resource_rejects_topology_and_nonresource_mutations_without_authority_change");

  // Exercise the real uncovered loadStress branch.  It has no serving
  // authority, so the already-applied scalar target must enter the ordinary
  // DeploymentPlan map and persistent recovery snapshot.
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
  brain.statefulServingRuntimeStates.clear();
  // A store decides growth only from a running, healthy cohort.
  deployment.state = DeploymentState::running;
  deployment.plan.verticalScalers.clear();
  VerticalScaler legacyMemory = {};
  legacyMemory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  legacyMemory.percentile = 95.0;
  legacyMemory.lookbackSeconds = 60;
  legacyMemory.threshold = 0.50;
  legacyMemory.direction = Scaler::Direction::upscale;
  legacyMemory.resource = ScalingDimension::memory;
  legacyMemory.increment = 128;
  deployment.plan.verticalScalers.push_back(legacyMemory);
  brain.deploymentPlans.insert_or_assign(deployment.plan.config.deploymentID(), deployment.plan);
  clearNeuronBuffers();
  brain.holdRuntimePersistence = false;
  const uint32_t persistenceBeforeLegacy = brain.persistCalls;
  brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                       ProdigyMetrics::runtimeContainerMemoryUtilPctKey(),
                       Time::now<TimeResolution::ms>(), 1.0);
  TimeoutPacket legacyAutoscale = {};
  legacyAutoscale.flags = uint64_t(DeploymentTimeoutFlags::autoscale);
  deployment.dispatchTimeout(&legacyAutoscale);
  const uint32_t legacyTargetMemory = smaller.memoryMB + legacyMemory.increment;
  ProdigyPersistentMasterAuthorityPackage persistedLegacy = {};
  brain.capturePersistentMasterAuthorityPackage(persistedLegacy);
  StreamingTestBrain recoveredLegacy = {};
  recoveredLegacy.iaas = &iaas;
  const bool recoveredLegacyTarget =
      recoveredLegacy.applyPersistentMasterAuthorityPackage(persistedLegacy) &&
      recoveredLegacy.deploymentPlans.contains(deployment.plan.config.deploymentID()) &&
      recoveredLegacy.deploymentPlans.at(deployment.plan.config.deploymentID()).config.memoryMB == legacyTargetMemory;
  const auto publishedLegacy = brain.deploymentPlans.find(deployment.plan.config.deploymentID());
  suite.expect(brain.persistCalls > persistenceBeforeLegacy &&
                   publishedLegacy != brain.deploymentPlans.end() &&
                   publishedLegacy->second.config.memoryMB == legacyTargetMemory &&
                   persistedLegacy.deploymentPlans.at(deployment.plan.config.deploymentID()).config.memoryMB == legacyTargetMemory &&
                   recoveredLegacyTarget &&
                   deployment.statefulConstructionConfigForShardGroup(0).memoryMB == legacyTargetMemory &&
                   countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   brain.prepareStatefulServingResourceAdjustment(&deployment, deployment.plan.config) == Admission::ready,
               "serving_resource_legacy_load_stress_publishes_persists_and_recovers_uncovered_target");

  // Round trip for one stateful member: the scaler's adjustContainerResources
  // frame carries the grown target to its Neuron, which forwards resourceDelta
  // to the container; the container applies it and acknowledges.
  bool memberFrame = false, memberAcknowledged = false;
  uint32_t memberAppliedMemoryMB = 0, memberFrameMemoryMB = 0;
  forEachMessageInBuffer(machines[0].neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) != NeuronTopic::adjustContainerResources) return;
    uint8_t *args = message->args;
    uint128_t uuid = 0; uint16_t cores = 0; uint32_t memoryMB = 0, storageMB = 0, graceSeconds = 0;
    bool isDownscale = true;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    Message::extractArg<ArgumentNature::fixed>(args, cores);
    Message::extractArg<ArgumentNature::fixed>(args, memoryMB);
    Message::extractArg<ArgumentNature::fixed>(args, storageMB);
    Message::extractArg<ArgumentNature::fixed>(args, isDownscale);
    Message::extractArg<ArgumentNature::fixed>(args, graceSeconds);
    // This fixture proves every Neuron runs the current bundle. A resize
    // must request the resize adoption reply and carry its deltaID.
    if (uuid != containers[0].uuid || isDownscale || args >= message->terminal()) return;
    uint8_t observationVersion = 0;
    uint64_t deltaID = 0;
    Message::extractArg<ArgumentNature::fixed>(args, observationVersion);
    if (observationVersion != ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion) return;
    Message::extractArg<ArgumentNature::fixed>(args, deltaID);
    if (deltaID == 0 || args != message->terminal()) return;
    memberFrame = deliverResourceDeltaToContainerHub(cores, memoryMB, storageMB, isDownscale, graceSeconds,
                                                     memberAcknowledged, memberAppliedMemoryMB);
    memberFrameMemoryMB = memoryMB;
  });
  suite.expect(memberFrame && memberAcknowledged && memberFrameMemoryMB == legacyTargetMemory &&
                   memberAppliedMemoryMB == legacyTargetMemory,
               "serving_resource_vertical_scaler_round_trips_resource_delta_ack_on_a_stateful_member");
  suite.expect(replayCarries(deployment.plan.config) && deployment.plan.config.memoryMB == legacyTargetMemory,
               "serving_resource_neuron_replay_carries_the_uncovered_grown_grant");

  // A four-shared-core store on a plan that allows in-place updates.
  // Each CPU step raises every member's grant in place and delivers the new
  // core count; the database adds its workers live. Prodigy asserts nothing
  // about workers, and a member's topology stays as launched.
  for (uint32_t i = 0; i < 3; ++i)
  {
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(deployment.plan.config)),
                      deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
    prodigyAdjustMachineCPUCommitment(&machines[i], deployment.plan.config, -1);
  }
  const StatefulTopology launchedTopology = containers[0].effectiveStatefulTopology(deployment.plan);
  deployment.plan.stateful.allowUpdateInPlace = true;
  deployment.plan.config.cpuMode = ApplicationCPUMode::shared;
  deployment.plan.config.sharedCPUMillis = 4'000;
  deployment.plan.config.nLogicalCores = 4;
  for (uint32_t i = 0; i < 3; ++i)
  {
    prodigyAdjustMachineCPUCommitment(&machines[i], deployment.plan.config, 1);
    containers[i].runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(deployment.plan.config));
    containers[i].explicitStatefulTopology = launchedTopology;
  }
  brain.deploymentPlans.insert_or_assign(deployment.plan.config.deploymentID(), deployment.plan);
  VerticalScaler legacyCPU = legacyMemory;
  legacyCPU.name.assign(ProdigyMetrics::runtimeContainerCpuUtilPctName);
  legacyCPU.resource = ScalingDimension::cpu;
  legacyCPU.increment = 1;
  deployment.plan.verticalScalers.clear();
  deployment.plan.verticalScalers.push_back(legacyCPU);
  const int32_t sharedBeforeSteps = machines[2].sharedCPUMillis_available;
  bool steppedInPlace = true;
  for (const uint16_t step : {uint16_t(5), uint16_t(6)})
  {
    clearNeuronBuffers();
    // Past the rule's default two-minute evaluation interval.
    deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
    brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                         ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
    deployment.dispatchTimeout(&legacyAutoscale);
    steppedInPlace &= deployment.plan.config.nLogicalCores == step &&
        applicationSharedCPUCoreHint(deployment.plan.config) == step &&
        countFrames(NeuronTopic::adjustContainerResources) == 3 && commandsCarry(deployment.plan.config) &&
        !deployment.statefulWorkerTopologyUpgradePending && !deployment.statefulDeferredScaleIntentPending() &&
        replayCarries(deployment.plan.config);
    for (uint32_t i = 0; i < 3; ++i)
      steppedInPlace &= equalSerializedObjects(containers[i].explicitStatefulTopology, launchedTopology);
    if (step == 6) break;
    for (uint32_t i = 0; i < 3; ++i)
      sendResourceReply(i, containers[i].uuid, step, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
    steppedInPlace &= ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0;
  }
  suite.expect(steppedInPlace, "serving_resource_four_core_store_steps_to_five_and_six_cores_in_place");

  // The third member's Neuron cannot apply six cores and reports the five it
  // still has. The Brain records five for it, returns the step's capacity on
  // its machine, reports it once, and waits for it no longer.
  sendResourceReply(0, containers[0].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  sendResourceReply(1, containers[1].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  const bool waitingOnRefusing = ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[2].uuid);
  sendResourceReply(2, containers[2].uuid, 5, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, false);
  suite.expect(waitingOnRefusing && ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0 &&
                   containers[2].runtime_nLogicalCores == 5 && containers[0].runtime_nLogicalCores == 6 &&
                   machines[2].sharedCPUMillis_available == sharedBeforeSteps - 1'000 &&
                   deployment.statefulResizeRefusalReports == 1,
               "serving_resource_refused_grant_releases_the_member_and_records_what_its_cgroup_has");

  // The machine capacity rebuild charges the refused member for the grant its
  // cgroup still has, not the plan's: both machines host one member, and the
  // refused one holds a core less.
  (void)brain.refreshStatefulServingMachineCapacity({&machines[1], &machines[2]});
  suite.expect(machines[2].sharedCPUMillis_available - machines[1].sharedCPUMillis_available == 1'000,
               "serving_resource_capacity_rebuild_charges_a_refused_member_what_it_holds");

  // Each refused grant is reported. The next step to seven cores reaches
  // every member; the formerly refused one applies it, another refuses it.
  clearNeuronBuffers();
  deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
  brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                       ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
  deployment.dispatchTimeout(&legacyAutoscale);
  const bool steppedToSeven = deployment.plan.config.nLogicalCores == 7;
  sendResourceReply(0, containers[0].uuid, 7, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  sendResourceReply(2, containers[2].uuid, 7, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  const uint32_t reportsBeforeSecond = deployment.statefulResizeRefusalReports;
  sendResourceReply(1, containers[1].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, false);
  suite.expect(steppedToSeven && reportsBeforeSecond == 1 && deployment.statefulResizeRefusalReports == 2 &&
                   containers[2].runtime_nLogicalCores == 7 && containers[1].runtime_nLogicalCores == 6 &&
                   ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0,
               "serving_resource_reports_each_refused_grant_once");

  // Resize adoption on the next step (to eight cores). Deferred is neither
  // capacity gained nor a refusal; a stale deltaID is ignored; a first
  // rejection retries under a new deltaID and the second is the refusal.
  // Nothing here grows the deployment horizontally.
  {
    clearNeuronBuffers();
    deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
    brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                         ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
    const uint32_t groupsBefore = deployment.nShardGroups;
    deployment.dispatchTimeout(&legacyAutoscale);
    const uint32_t memoryMB = deployment.plan.config.memoryMB, storageMB = deployment.plan.config.storageMB;
    const auto *first = brain.resizeAdoptionRecordView(containers[0].uuid);
    const auto *second = brain.resizeAdoptionRecordView(containers[1].uuid);
    const bool stepped = deployment.plan.config.nLogicalCores == 8 && first != nullptr && second != nullptr &&
        first->cores == 8 && first->outstanding() && second->outstanding() && first->deltaID != second->deltaID;
    const uint64_t firstID = first ? first->deltaID : 0, secondID = second ? second->deltaID : 0;
    sendResourceReply(2, containers[2].uuid, 8, memoryMB, storageMB, true);

    String reason = {};
    reason.assign("workers not quiescent"_ctv);
    const bool deferredValid = sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true,
                                                       firstID, ProdigyResizeOutcome::deferred, reason);
    first = brain.resizeAdoptionRecordView(containers[0].uuid);
    const DeploymentStatusReport report = deployment.generateReport();
    String printed = {};
    report.stringify(printed, 0);
    suite.expect(stepped && deferredValid && first != nullptr && first->outstanding() && first->deferredSinceMs > 0 &&
                     ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid) &&
                     deployment.statefulResizeRefusalReports == 2 &&
                     std::string_view(reinterpret_cast<const char *>(printed.data()), printed.size()).find("storeAdoption=deferred reason=\"workers not quiescent\"") != std::string_view::npos,
                 "resize_adoption_deferred_is_recorded_reported_and_not_capacity");

    (void)sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true, firstID + 1000,
                                  ProdigyResizeOutcome::adopted, String());
    const bool staleIgnored = ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid);
    (void)sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true, firstID,
                                  ProdigyResizeOutcome::adopted, String());
    first = brain.resizeAdoptionRecordView(containers[0].uuid);
    suite.expect(staleIgnored && !ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid) &&
                     first != nullptr && !first->outstanding() && first->outcome == uint8_t(ProdigyResizeOutcome::adopted),
                 "resize_adoption_ignores_a_stale_delta_id_then_completes_on_the_pending_one");

    clearNeuronBuffers();
    reason.assign("cannot add a worker"_ctv);
    (void)sendResizeAdoptionReply(brain, machines[1], containers[1].uuid, 7, memoryMB, storageMB, false, secondID,
                                  ProdigyResizeOutcome::rejected, reason);
    second = brain.resizeAdoptionRecordView(containers[1].uuid);
    const uint64_t retryID = second ? second->deltaID : 0;
    suite.expect(second != nullptr && retryID != secondID && second->outstanding() && second->failures == 1 &&
                     countFrames(NeuronTopic::adjustContainerResources) == 1 &&
                     deployment.statefulResizeRefusalReports == 2 &&
                     ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[1].uuid),
                 "resize_adoption_first_rejection_retries_under_a_new_delta_id");
    (void)sendResizeAdoptionReply(brain, machines[1], containers[1].uuid, 7, memoryMB, storageMB, false, retryID,
                                  ProdigyResizeOutcome::rejected, reason);
    suite.expect(deployment.statefulResizeRefusalReports == 3 &&
                     !ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[1].uuid) &&
                     deployment.nShardGroups == groupsBefore,
                 "resize_adoption_second_rejection_marks_resize_refused_without_horizontal_growth");

    // A rejection that names why (relaunchRequired) is never retried: the
    // same delta cannot succeed. It is recorded and reported with its code.
    clearNeuronBuffers();
    const bool dispatched = brain.dispatchResizeGrant(&containers[2], 9, memoryMB, storageMB, false, 0);
    durableResizeRequests(brain);
    const auto *third = brain.resizeAdoptionRecordView(containers[2].uuid);
    const uint64_t thirdID = third ? third->deltaID : 0;
    const bool asked = dispatched && third != nullptr && third->outstanding() &&
        countFrames(NeuronTopic::adjustContainerResources) == 1;
    clearNeuronBuffers();
    reason.assign("caches sized at start"_ctv);
    (void)sendResizeAdoptionReply(brain, machines[2], containers[2].uuid, 8, memoryMB, storageMB, false, thirdID,
                                  ProdigyResizeOutcome::rejected, reason, ProdigyWire::ResourceDeltaReasonCode::relaunchRequired);
    durableResizeRequests(brain);
    third = brain.resizeAdoptionRecordView(containers[2].uuid);
    String relaunchPrinted = {};
    deployment.generateReport().stringify(relaunchPrinted, 0);
    suite.expect(asked && third != nullptr && third->deltaID == thirdID && !third->outstanding() &&
                     third->reasonCode == uint8_t(ProdigyWire::ResourceDeltaReasonCode::relaunchRequired) &&
                     countFrames(NeuronTopic::adjustContainerResources) == 0 &&
                     deployment.nShardGroups == groupsBefore &&
                     std::string_view(reinterpret_cast<const char *>(relaunchPrinted.data()), relaunchPrinted.size())
                         .find("code=relaunchRequired") != std::string_view::npos,
                 "resize_adoption_coded_rejection_is_not_retried_and_reports_its_code");
  }

  // The container hub installs the delivered core count on an accepted
  // delta, and a dedicated grant's CPU range exactly as the frame states it:
  // the store never infers the range from its old lowCPU. A shared grant
  // carries no range. No worker count crosses the frame.
  bool isolatedAck = false, sharedAck = false;
  uint32_t ignoredMemoryMB = 0;
  int isolatedHighCPU = 0, sharedHighCPU = 0;
  uint16_t isolatedCores = 0, sharedCores = 0;
  suite.expect(deliverResourceDeltaToContainerHub(5, 512, 1024, false, 0, isolatedAck, ignoredMemoryMB, 8,
                                                  &isolatedHighCPU, &isolatedCores) &&
                   isolatedAck && isolatedCores == 5 && isolatedHighCPU == 12 &&
                   deliverResourceDeltaToContainerHub(5, 512, 1024, false, 0, sharedAck, ignoredMemoryMB, -1,
                                                      &sharedHighCPU, &sharedCores) &&
                   sharedAck && sharedCores == 5 && sharedHighCPU == -1,
               "resource_delta_hub_installs_the_cores_and_the_stated_dedicated_cpu_range");

  for (uint32_t i = 0; i < 3; ++i)
  {
    deployment.containers.erase(&containers[i]);
    while (deployment.containersByShardGroup.eraseEntry(0, &containers[i])) {}
    machines[i].removeContainerIndexEntry(containers[i].deploymentID, &containers[i]);
    brain.containers.erase(containers[i].uuid);
    brain.neurons.erase(&machines[i].neuron);
    brain.machinesByUUID.erase(machines[i].uuid);
    brain.machines.erase(&machines[i]);
    brain.racks.erase(racks[i].uuid);
    racks[i].machines.erase(&machines[i]);
  }
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.deploymentsByApp.erase(deployment.plan.config.applicationID);
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}

static void testDeferredResizeObservationIdentity(TestSuite& suite)
{
  using Outcome = ProdigyResizeOutcome;
  Brain::DeferredResizeObservation observation{nullptr, 7, 2, 512, 1024, 0, 11, 42, Outcome::rejected};
  ProdigyResizeAdoptionRecord record = {};
  record.deploymentID = 11;
  record.deltaID = 42;
  record.answered = true;
  record.outcome = uint8_t(Outcome::rejected);
  suite.expect(observation.matches(&record, 7, 11) && !observation.matches(&record, 8, 11) &&
                   !observation.matches(&record, 7, 12) && !observation.matches(nullptr, 7, 11),
               "resize_refusal_requires_same_epoch_deployment_and_record");
  ++record.deltaID;
  suite.expect(!observation.matches(&record, 7, 11), "resize_new_delta_cannot_release_previous_refusal");
  --record.deltaID;
  record.outcome = uint8_t(Outcome::adopted);
  suite.expect(!observation.matches(&record, 7, 11), "resize_adoption_cannot_release_refusal");
  observation.outcome = Outcome::adopted;
  observation.applied = 1;
  record.adoptedCores = observation.cores;
  record.adoptedMemoryMB = observation.memoryMB;
  record.adoptedStorageMB = observation.storageMB;
  suite.expect(observation.matches(&record, 7, 11), "resize_exact_adoption_replay_matches");
  ++observation.memoryMB;
  suite.expect(!observation.matches(&record, 7, 11), "resize_altered_replay_cannot_replace_durable_observation");
}

static void testStatefulServingResourceAdjustment(TestSuite& suite, uint16_t applicationID = 0x7a51,
                                                  bool neverShard = false, bool relocate = false)
{
  testDeferredResizeObservationIdentity(suite);
  testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, relocate, false);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, false, true);
}
