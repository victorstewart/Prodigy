// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// TestBrain, ResumableAddMachinesBrain, AutoProvisionBrainIaaS, and TestSuite
// fixtures.

// Isolate the external SSH resource probe; admission, journals, bootstrap
// ordering, topology publication, and responses still use Brain::addMachines.
class AsyncAdoptedMachinesBrain final : public ResumableAddMachinesBrain {
public:
  bool canSuspendRemoteBootstrap() const override { return false; }
  bool normalizeAdoptedClusterMachine(const ClusterMachine& requested, const String&,
                                      const String&, ClusterMachine& normalized,
                                      String& failure) const override
  {
    normalized = requested;
    failure.clear();
    return true;
  }
};

static ClusterMachine asyncAddMachinesSeedMachine(uint128_t uuid, const String& address)
{
  ClusterMachine machine = {};
  machine.uuid = uuid;
  machine.source = ClusterMachineSource::created;
  machine.backing = ClusterMachineBacking::cloud;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = MachineLifetime::ondemand;
  machine.isBrain = true;
  machine.cloud.schema.assign("seed-vm"_ctv);
  machine.cloud.providerMachineType.assign("seed-vm"_ctv);
  machine.cloud.cloudID.assign("async-addmachines-seed"_ctv);
  machine.ssh.address = address;
  machine.ssh.user.assign("root"_ctv);
  machine.ssh.privateKeyPath.assign("/tmp/test-key"_ctv);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, address, 64);
  return machine;
}

static ClusterMachine asyncAddMachinesAdoptedWorker(uint128_t uuid, const String& address)
{
  ClusterMachine machine = {};
  machine.uuid = uuid;
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = MachineLifetime::owned;
  machine.isBrain = false;
  machine.ssh.address = address;
  machine.ssh.port = 22;
  machine.ssh.user.assign("root"_ctv);
  machine.ssh.privateKeyPath.assign("/tmp/test-key"_ctv);
  machine.ssh.hostPublicKeyOpenSSH.assign("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIasync-addmachines"_ctv);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, address, 64);
  prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, ClusterMachinePeerAddress {address, 64});
  machine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  return machine;
}

static AddMachines asyncAddMachinesAdoptedRequest(uint128_t clusterUUID, ClusterMachine worker)
{
  AddMachines request = {};
  request.clusterUUID = clusterUUID;
  request.bootstrapSshUser.assign("root"_ctv);
  request.bootstrapSshPrivateKeyPath.assign("/tmp/test-key"_ctv);
  request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  request.adoptedMachines.push_back(std::move(worker));
  return request;
}

static void configureAsyncAddMachinesBrain(ResumableAddMachinesBrain& brain, BrainIaaS& iaas,
                                           uint128_t clusterUUID, uint128_t seedUUID)
{
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.nBrains = 1;
  brain.brainConfig.clusterUUID = clusterUUID;
  brain.authoritativeTopology.version = 17;
  brain.authoritativeTopology.machines.push_back(
      asyncAddMachinesSeedMachine(seedUUID, "2001:db8:aa::10"_ctv));
}

static void testAsyncAddMachinesAdoptedJournalDurability(TestSuite& suite)
{
  {
    NoopBrainIaaS iaas = {};
    AsyncAdoptedMachinesBrain brain = {};
    configureAsyncAddMachinesBrain(brain, iaas, 0xaadd01, 0xaadd11);
    brain.holdRuntimePersistence = true;
    bool completed = false;
    AddMachines response = {};
    brain.addMachines(nullptr,
        asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                       asyncAddMachinesAdoptedWorker(0xaadd12, "2001:db8:aa::12"_ctv)),
        {}, nullptr, [&](AddMachines value) { completed = true; response = std::move(value); });

    suite.expect(brain.pendingRuntimePersistence.size() == 1 && brain.bootstrappedMachines.empty() && !completed,
                 "async_addmachines_adopted_holds_bootstrap_and_response_before_initial_journal_receipt");
    brain.finishRuntimePersistence(false);
    suite.expect(completed && !response.success && brain.bootstrappedMachines.empty() &&
                     brain.authoritativeTopology.machines.size() == 1 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "async_addmachines_adopted_initial_journal_failure_never_bootstraps_or_publishes_topology");
  }

  {
    NoopBrainIaaS iaas = {};
    AsyncAdoptedMachinesBrain brain = {};
    configureAsyncAddMachinesBrain(brain, iaas, 0xaadd02, 0xaadd21);
    brain.holdRuntimePersistence = true;
    bool completed = false;
    brain.addMachines(nullptr,
        asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                       asyncAddMachinesAdoptedWorker(0xaadd22, "2001:db8:aa::22"_ctv)),
        {}, nullptr, [&](AddMachines) { completed = true; });

    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(true);
    suite.expect(!completed && brain.bootstrappedMachines.empty() && brain.authoritativeTopology.machines.size() == 1 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_adopted_stale_initial_journal_receipt_never_bootstraps_or_replies");
  }
}

static void testAsyncAddMachinesFinalJournalDurability(TestSuite& suite)
{
  NoopBrainIaaS iaas = {};
  AsyncAdoptedMachinesBrain brain = {};
  configureAsyncAddMachinesBrain(brain, iaas, 0xaadd03, 0xaadd31);
  brain.holdRuntimePersistence = true;
  bool completed = false;
  AddMachines response = {};
  brain.addMachines(nullptr,
      asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                     asyncAddMachinesAdoptedWorker(0xaadd32, "2001:db8:aa::32"_ctv)),
      {}, nullptr, [&](AddMachines value) { completed = true; response = std::move(value); });

  if (!suite.require(brain.pendingRuntimePersistence.size() == 1,
                     "async_addmachines_final_journal_fixture_initial_receipt_held"))
  {
    return;
  }
  brain.finishRuntimePersistence(true);
  suite.expect(brain.bootstrappedMachines.size() == 1 && brain.authoritativeTopology.machines.size() == 2 &&
                   !completed && brain.pendingRuntimePersistence.size() == 1 &&
                   brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
               "async_addmachines_final_journal_holds_success_response_until_erasure_receipt");
  brain.finishRuntimePersistence(true);
  suite.expect(completed && response.success && response.hasTopology && response.topology.machines.size() == 2 &&
                   brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
               "async_addmachines_final_journal_durable_erasure_releases_success_response_once");
}

// The createCluster report: the topology commit succeeded, but the journal
// erasure that settles it met a full persistence writer and was reported as a
// failed addMachines with a live, half-settled cluster. Backpressure refuses
// admission synchronously, so only the settlement write sees it here; the
// authority commit owner must wait it out with the erasure staged.
class AsyncSettlementBackpressureBrain final : public ResumableAddMachinesBrain {
public:
  uint32_t settlementBackpressureResponses = 0;
  uint32_t settlementBackpressureObserved = 0;

  bool canSuspendRemoteBootstrap() const override { return false; }
  bool normalizeAdoptedClusterMachine(const ClusterMachine& requested, const String&,
                                      const String&, ClusterMachine& normalized,
                                      String& failure) const override
  {
    normalized = requested;
    failure.clear();
    return true;
  }

  void persistLocalRuntimeStateWithResultAsync(RuntimePersistenceCompletion completion) override
  {
    const bool settling = authoritativeTopology.machines.size() == 2 &&
        masterAuthorityRuntimeState.pendingAddMachinesOperations.empty();
    if (settling && settlementBackpressureResponses > 0 && completion)
    {
      --settlementBackpressureResponses;
      ++settlementBackpressureObserved;
      completion(RuntimePersistenceResult::backpressured);
      return;
    }
    ResumableAddMachinesBrain::persistLocalRuntimeStateWithResultAsync(std::move(completion));
  }
};

static void testAsyncAddMachinesSettlementRetriesWriterBackpressure(TestSuite& suite)
{
  {
    NoopBrainIaaS iaas = {};
    AsyncSettlementBackpressureBrain brain = {};
    configureAsyncAddMachinesBrain(brain, iaas, 0xaadd07, 0xaadd71);
    brain.holdRuntimePersistence = true;
    bool completed = false;
    uint32_t replies = 0;
    AddMachines response = {};
    brain.addMachines(nullptr,
        asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                       asyncAddMachinesAdoptedWorker(0xaadd72, "2001:db8:aa::72"_ctv)),
        {}, nullptr, [&](AddMachines value) { completed = true; ++replies; response = std::move(value); });
    if (!suite.require(brain.pendingRuntimePersistence.size() == 1 && !completed,
                       "async_addmachines_settlement_backpressure_fixture_initial_receipt_held"))
    {
      return;
    }

    brain.settlementBackpressureResponses = 2;
    brain.finishRuntimePersistence(true);
    suite.expect(brain.settlementBackpressureObserved == 1 && !completed &&
                     brain.authoritativeTopology.machines.size() == 2 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                     brain.masterAuthorityPersistencePending == 1 && !brain.masterAuthorityRuntimeStateDurable &&
                     brain.pendingRuntimePersistence.empty(),
                 "async_addmachines_settlement_backpressure_after_topology_commit_waits_with_erasure_staged");

    brain.retryDeferredPersistenceBackpressureContinuations();
    suite.expect(brain.settlementBackpressureObserved == 2 && !completed &&
                     brain.masterAuthorityPersistencePending == 1,
                 "async_addmachines_settlement_repeated_backpressure_keeps_waiting");

    brain.retryDeferredPersistenceBackpressureContinuations();
    suite.expect(!completed && brain.pendingRuntimePersistence.size() == 1 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "async_addmachines_settlement_retry_resubmits_the_journal_erasure");

    brain.finishRuntimePersistence(true);
    suite.expect(completed && replies == 1 && response.success && response.failure.empty() &&
                     response.hasTopology && response.topology.machines.size() == 2 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "async_addmachines_settlement_after_backpressure_reports_committed_topology_success");
  }

  {
    // An admitted settlement write that fails latches the writer: report the
    // committed topology truthfully and retain the recovery journal.
    NoopBrainIaaS iaas = {};
    AsyncSettlementBackpressureBrain brain = {};
    configureAsyncAddMachinesBrain(brain, iaas, 0xaadd08, 0xaadd81);
    brain.holdRuntimePersistence = true;
    bool completed = false;
    AddMachines response = {};
    brain.addMachines(nullptr,
        asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                       asyncAddMachinesAdoptedWorker(0xaadd82, "2001:db8:aa::82"_ctv)),
        {}, nullptr, [&](AddMachines value) { completed = true; response = std::move(value); });
    brain.settlementBackpressureResponses = 1;
    brain.finishRuntimePersistence(true);
    brain.retryDeferredPersistenceBackpressureContinuations();
    brain.finishRuntimePersistence(false);
    suite.expect(completed && !response.success &&
                     response.failure.equals("machine topology committed but journal settlement failed"_ctv) &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_settlement_admitted_failure_stays_terminal_and_retains_journal");
  }

  {
    // Authority loss while waiting for writer capacity abandons the reply.
    // The staged erasure never reaches storage, so the durable journal
    // survives for the new authority to resume.
    NoopBrainIaaS iaas = {};
    AsyncSettlementBackpressureBrain brain = {};
    configureAsyncAddMachinesBrain(brain, iaas, 0xaadd09, 0xaadd91);
    brain.holdRuntimePersistence = true;
    bool completed = false;
    brain.addMachines(nullptr,
        asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                       asyncAddMachinesAdoptedWorker(0xaadd92, "2001:db8:aa::92"_ctv)),
        {}, nullptr, [&](AddMachines) { completed = true; });
    brain.settlementBackpressureResponses = 1;
    brain.finishRuntimePersistence(true);
    const uint32_t persistCallsBeforeLoss = brain.persistCalls;
    const bool journalDurable = brain.lastPersistedMasterAuthorityState.pendingAddMachinesOperations.size() == 1;
    ++brain.masterAuthorityEpoch;
    brain.retryDeferredPersistenceBackpressureContinuations();
    suite.expect(!completed && journalDurable && brain.pendingRuntimePersistence.empty() &&
                     brain.persistCalls == persistCallsBeforeLoss && brain.masterAuthorityPersistencePending == 0 &&
                     brain.lastPersistedMasterAuthorityState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_settlement_backpressure_after_authority_loss_never_replies_or_erases");
  }
}

// Exercise the real funded, sole-Brain purchase boundary before the synthetic provider runs.
struct ScopedDirectPurchase {
  BrainBase *priorBrain = thisBrain;
  NeuronBase *priorNeuron = thisNeuron;
  TestNeuron self = {};

  ScopedDirectPurchase(ResumableAddMachinesBrain& brain, AutoProvisionBrainIaaS& provider,
                       const String& slug, Brain::ManagedAddMachinesWork& work, uint32_t instructions, uint32_t count = 1)
  {
    self.uuid = brain.authoritativeTopology.machines.front().uuid;
    thisNeuron = &self;
    thisBrain = &brain;
    provider.inventoryBinding = {1, true};
    brain.providerConfiguredForElection = true;
    brain.brainConfig.requiredBrainCount = work.requiredBrainCount = 1;
    brain.brainConfig.architecture = prodigyCurrentBuildMachineArchitecture();
    brain.brainConfig.runtimeEnvironment.kind = ProdigyEnvironmentKind::aws;
    brain.brainConfig.runtimeEnvironment.providerScope = "test/us-east-1"_ctv;
    auto& schema = brain.masterAuthorityRuntimeState.machineSchemas.emplace_back();
    schema.schema = slug;
    schema.kind = MachineConfig::MachineKind::vm;
    schema.lifetime = MachineLifetime::ondemand;
    schema.providerMachineType = slug;
    schema.region = "us-east-1"_ctv;
    schema.cpu.architecture = brain.brainConfig.architecture;
    schema.deployable = {2, 4096, 4096, 4096};
    schema.budget = instructions * count;
    brain.upsertManagedMachineSchemaConfig(schema);
    for (uint32_t index = 0; index < instructions; ++index)
    {
      auto& instruction = work.createdMachines.emplace_back();
      instruction.backing = ClusterMachineBacking::cloud;
      instruction.kind = schema.kind;
      instruction.lifetime = schema.lifetime;
      instruction.region = schema.region;
      instruction.cloud.schema = slug;
      instruction.cloud.providerMachineType = schema.providerMachineType;
      instruction.count = count;
      instruction.isBrain = false;
    }
  }

  ~ScopedDirectPurchase()
  {
    thisBrain = priorBrain;
    thisNeuron = priorNeuron;
  }
};

// Check the actual ceiling and both adjacent ceilings. A confirmed machine
// still consumes its slot, even when its purchase is held for review.
static bool directPurchaseSlots(ResumableAddMachinesBrain& brain, uint32_t slots)
{
  const auto& schemas = brain.masterAuthorityRuntimeState.machineSchemas;
  if (schemas.size() != 1 || !slots || schemas.front().budget != slots) return false;
  auto schema = schemas.front();
  uint64_t used = 0, reserved = 0;
  auto exact = [&] {
    return brain.managedMachineSchemaUsage(brain.authoritativeTopology, schema, used, reserved) &&
           used == slots && reserved == 0;
  };
  if (!exact()) return false;
  schema.budget = slots + 1;
  if (!exact()) return false;
  schema.budget = slots - 1;
  return !brain.managedMachineSchemaUsage(brain.authoritativeTopology, schema, used, reserved);
}

static void testPurchaseAuthorityDeadline(TestSuite& suite)
{
  struct ReceiptBrain final : ResumableAddMachinesBrain {
    RuntimePersistenceCompletion write;
    void persistLocalRuntimeStateWithResultAsync(RuntimePersistenceCompletion completion) override
    {
      write = std::move(completion);
    }
  } brain;
  brain.weAreMaster = brain.hasCompletedInitialMasterElection = true;
  brain.brainConfig.clusterUUID = 17;
  brain.masterAuthorityEpoch = 3;
  suite.expect(!brain.boundedAuthorityEffects(), "purchase_deadline_is_opt_in");
  brain.authorityCommitTimeoutMs = 30'000;
  auto& state = brain.masterAuthorityRuntimeState;
  state.generation = 7;
  auto d = std::make_shared<Brain::PurchaseDispatch>();
  d->epoch = brain.masterAuthorityEpoch;
  d->generation = state.generation;
  d->operation.operationID = d->intent.operationID = 5;
  d->operation.request.clusterUUID = brain.brainConfig.clusterUUID;
  auto& instruction = d->intent.instructions.emplace_back();
  instruction.count = 1;
  instruction.region.assign("fixture"_ctv);
  instruction.cloud.schema.assign("worker"_ctv);
  instruction.cloud.providerMachineType.assign("small"_ctv);
  auto& attempt = d->intent.purchaseAttempts.emplace_back();
  attempt.operationID = d->operation.operationID;
  attempt.clusterUUID = d->operation.request.clusterUUID;
  attempt.instruction = instruction;
  attempt.count = instruction.count;
  attempt.provider.assign("aws"_ctv);
  attempt.scope.assign("fixture"_ctv);
  attempt.requestIdentity.assign(
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
  suite.expect(prodigyPurchaseAttemptsValid(d->operation, d->intent), "purchase_deadline_valid_attempt");
  state.pendingAddMachinesOperations.push_back(d->operation);
  state.pendingAddMachinesProvisioningIntents.push_back(d->intent);
  brain.activeAddMachinesOperations.insert(5);
  unsigned receipts = 0;
  brain.awaitBoundedPurchase(d, [&](bool permit) {
    ++receipts;
    suite.expect(!permit && brain.authorityCommitWaiters.empty(), "purchase_timeout_detaches_before_refusal");
    auto stale = *d;
    stale.intent.purchaseAttempts.front().requestIdentity.clear();
    brain.holdIndeterminatePurchase(stale);
    suite.expect(!brain.write && state.generation == 7, "purchase_timeout_ignores_replaced_attempt");
    brain.holdIndeterminatePurchase(*d);
  });
  suite.expect(brain.boundedAuthorityEffects() && receipts == 0 && brain.authorityCommitWaiters.size() == 1 &&
                   brain.purchaseWaiters.empty(), "purchase_deadline_uses_one_waiter");
  brain.observeAuthorityCommits(Time::msSinceBoot() + brain.authorityCommitTimeoutMs);
  const auto generation = state.generation;
  suite.expect(receipts == 1 && !d->authorityFailure.empty() && brain.write && generation == 8 &&
                   brain.machinePurchaseHold(state.pendingAddMachinesOperations.front(),
                                             state.pendingAddMachinesProvisioningIntents.front()) ==
                       ListMachinePurchases::unresolvedPurchase,
               "purchase_timeout_keeps_attempt_without_waiting_for_hold_write");
  brain.committedAuthorityGeneration = generation;
  brain.observeAuthorityCommits();
  brain.flushPurchaseWaiters();
  brain.holdIndeterminatePurchase(*d);
  suite.expect(receipts == 1 && !brain.currentPurchase(*d) && state.generation == generation &&
                   state.pendingAddMachinesProvisioningIntents.front() == d->intent &&
                   state.pendingAddMachinesOperations.front().lastFailure.equals(d->authorityFailure),
               "purchase_late_commit_does_not_reissue_or_release_attempt");
}

static void testDirectPurchaseInstructionBoundary(TestSuite& suite)
{
  enum class Cut { complete, stale, failure };
  for (auto cut : {Cut::complete, Cut::stale, Cut::failure})
  {
    AutoProvisionBrainIaaS provider;
    ResumableAddMachinesBrain brain;
    configureAsyncAddMachinesBrain(brain, provider, 0xaadd08, 0xaadd81);
    AddMachines request = {};
    request.clusterUUID = brain.brainConfig.clusterUUID;
    request.bootstrapSshUser = "root"_ctv;
    request.bootstrapSshPrivateKeyPath = "/tmp/test-key"_ctv;
    request.controlSocketPath = "/run/prodigy/control.sock"_ctv;
    Brain::ManagedAddMachinesWork work;
    ScopedDirectPurchase scope(brain, provider, "direct-vm"_ctv, work, 2);
    const auto& state = brain.masterAuthorityRuntimeState;
    const auto& persisted = brain.lastPersistedMasterAuthorityState;
    String firstIdentity, secondIdentity;
    provider.afterPurchaseAccepted = [&] {
      const auto *intent = brain.findPendingAddMachinesProvisioningIntent(provider.provisioningOperationIDs.back());
      suite.expect(intent && intent->confirmedCloudIDs.size() == 1 &&
                       (intent->nextInstructionIndex == 0 ? intent->confirmedCloudIDs.front().equals("direct-82"_ctv) :
                                                            intent->confirmedCloudIDs.front().equals("direct-83"_ctv)) &&
                       directPurchaseSlots(brain, 2),
                   "direct_purchase_current_receipt_and_unfinished_instructions_use_two_slots");
    };
    bool funded = true;
    provider.beforePurchasePermit = [&] {
      const uint32_t index = provider.spinCalls - 1;
      const auto id = provider.provisioningOperationIDs.back();
      const auto *operation = brain.findPendingAddMachinesOperation(id);
      const auto *intent = brain.findPendingAddMachinesProvisioningIntent(id);
      uint64_t used = 0, reserved = 0;
      funded = funded && index < 2 && operation && intent && intent->nextInstructionIndex == index &&
          intent->instructions.size() == 2 - index && intent->purchaseAttempts.size() == 1 &&
          intent->confirmedCloudIDs.empty() &&
          prodigyPurchaseAttemptsValid(*operation, *intent) &&
          persisted.pendingAddMachinesProvisioningIntents.size() == 1 &&
          persisted.pendingAddMachinesProvisioningIntents.front() == *intent &&
          operation->plannedTopology.machines.size() == index + 1 && brain.bootstrappedMachines.size() == index &&
          brain.managedMachineSchemaUsage(brain.authoritativeTopology, state.machineSchemas.front(), used, reserved) &&
          used == 2 && !reserved;
      if (!funded) return;
      (index ? secondIdentity : firstIdentity) = intent->purchaseAttempts.front().requestIdentity;
      if (index && cut == Cut::stale) ++provider.inventoryBinding.generation;
      if (index && cut == Cut::failure) provider.explicitPurchaseFailure = true;
    };
    provider.snapshotBatchesToReturn.emplace_back().push_back(
        makeMachineSnapshot("direct-vm"_ctv, "2001:db8:aa::82"_ctv, "direct-82"_ctv, 0xaadd82));
    if (cut == Cut::complete)
      provider.snapshotBatchesToReturn.emplace_back().push_back(
          makeMachineSnapshot("direct-vm"_ctv, "2001:db8:aa::83"_ctv, "direct-83"_ctv, 0xaadd83));
    AddMachines response = {};
    brain.addMachines(nullptr, std::move(request), std::move(work), &response);
    suite.expect(funded && !firstIdentity.empty() && !secondIdentity.empty() && !firstIdentity.equals(secondIdentity) &&
                     provider.spinCalls == 2 && provider.purchasePreparations == 2 &&
                     provider.provisioningOperationIDs.size() == 2 &&
                     provider.provisioningOperationIDs.front() == provider.provisioningOperationIDs.back() &&
                     provider.provisioningInstructionIndices.size() == 2 &&
                     provider.provisioningInstructionIndices.front() == 0 && provider.provisioningInstructionIndices.back() == 1,
                 "direct_purchase_two_exact_durable_attempts_with_constant_funding");
    suite.expect(provider.purchasePermits == (cut == Cut::stale ? 1u : 2u) &&
                     provider.purchaseRefusals == (cut == Cut::stale ? 1u : 0u) &&
                     provider.acceptedCallbacks == (cut == Cut::complete ? 2u : 1u) &&
                     provider.provisionedCallbacks == provider.acceptedCallbacks,
                 "direct_purchase_refuses_stale_second_permit_before_provider_effect");
    suite.expect(!provider.destroyCalls && brain.stoppedMachines.empty() &&
                     brain.bootstrappedMachines.size() == (cut == Cut::complete ? 2u : 1u) &&
                     brain.bootstrappedMachines.front().uuid == 0xaadd82 &&
                     brain.bootstrappedMachines.front().cloud.cloudID.equals("direct-82"_ctv),
                 "direct_purchase_first_confirmed_boot_survives_next_instruction");
    if (cut == Cut::complete)
    {
      suite.expect(response.success && response.failure.empty() && response.hasTopology &&
                       response.topology.machines.size() == 3 && brain.bootstrappedMachines.size() == 2 &&
                       brain.bootstrappedMachines.back().uuid == 0xaadd83 &&
                       brain.bootstrappedMachines.back().cloud.cloudID.equals("direct-83"_ctv) &&
                       prodigyFindClusterMachineByIdentity(response.topology.machines, brain.bootstrappedMachines.front()) &&
                       prodigyFindClusterMachineByIdentity(response.topology.machines, brain.bootstrappedMachines.back()) &&
                       state.pendingAddMachinesOperations.empty() && state.pendingAddMachinesProvisioningIntents.empty(),
                   "direct_purchase_two_confirmed_members_settle_together");
      continue;
    }
    const auto id = provider.provisioningOperationIDs.empty() ? 0 : provider.provisioningOperationIDs.front();
    const auto *held = brain.findPendingAddMachinesOperation(id);
    const auto *intent = brain.findPendingAddMachinesProvisioningIntent(id);
    const auto *confirmed = held && !brain.bootstrappedMachines.empty()
        ? prodigyFindClusterMachineByIdentity(held->plannedTopology.machines, brain.bootstrappedMachines.front()) : nullptr;
    suite.expect(!response.success && !response.failure.empty() &&
                     (cut == Cut::failure ? response.failure.equals("injected purchase failure"_ctv) :
                                            response.failure.equals("injected purchase permit refused"_ctv)) &&
                     held && held->lastFailure.equals(response.failure) && held->plannedTopology.machines.size() == 2 &&
                     confirmed && confirmed->uuid == 0xaadd82 && confirmed->cloud.cloudID.equals("direct-82"_ctv) &&
                     intent && intent->nextInstructionIndex == 1 && intent->instructions.size() == 1 &&
                     intent->purchaseAttempts.size() == 1 && prodigyPurchaseAttemptsValid(*held, *intent) &&
                     intent->purchaseAttempts.front().requestIdentity.equals(secondIdentity) &&
                     persisted.pendingAddMachinesOperations.size() == 1 && persisted.pendingAddMachinesOperations.front() == *held &&
                     persisted.pendingAddMachinesProvisioningIntents.size() == 1 &&
                     persisted.pendingAddMachinesProvisioningIntents.front() == *intent,
                 "direct_purchase_remainder_and_first_identity_persist_for_manual_review");
    // Same schema, distinct instructions. A failed second purchase cannot
    // borrow the first confirmed ID to erase its own unresolved debit.
    suite.expect(intent && intent->confirmedCloudIDs.empty() && directPurchaseSlots(brain, 2),
                 "direct_purchase_previous_id_and_ambiguous_remainder_are_separate_debits");
  }
}

static void testAsyncAddMachinesProviderJournalDurability(TestSuite& suite)
{
 testPurchaseAuthorityDeadline(suite);
 testDirectPurchaseInstructionBoundary(suite);
 enum class Outcome { failedReceipt, success, staleReceipt, providerError, partial };
 for (Outcome outcome : {Outcome::failedReceipt, Outcome::success, Outcome::staleReceipt, Outcome::providerError, Outcome::partial})
 {
  AutoProvisionBrainIaaS iaas = {};
  AsyncQueuedAddMachinesBrain brain = {};
  configureAsyncAddMachinesBrain(brain, iaas, 0xaadd04, 0xaadd41);
  iaas.observedBrain = &brain;
  const bool providerFailed = outcome == Outcome::providerError || outcome == Outcome::partial;
  const uint32_t slots = outcome == Outcome::partial ? 2u : 1u;
  iaas.failAfterProvisioning = providerFailed;
  brain.holdRuntimePersistence = true;

  AddMachines request = {};
  request.clusterUUID = brain.brainConfig.clusterUUID;
  request.bootstrapSshUser.assign("root"_ctv);
  request.bootstrapSshPrivateKeyPath.assign("/tmp/test-key"_ctv);
  request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  Brain::ManagedAddMachinesWork work = {};
  ScopedDirectPurchase scope(brain, iaas, "async-worker-vm"_ctv, work, 1, slots);
  iaas.afterPurchaseAccepted = [&] {
    const auto *intent = brain.findPendingAddMachinesProvisioningIntent(iaas.provisioningOperationIDs.back());
    suite.expect(!iaas.provisionedCallbacks && brain.asyncQueuedMachines.empty() && intent &&
                     intent->confirmedCloudIDs.size() == 1 && intent->confirmedCloudIDs.front().equals("async-worker-42"_ctv) &&
                     directPurchaseSlots(brain, slots),
                 "async_addmachines_acceptance_before_bootstrap_charges_once");
  };
  iaas.snapshotsToReturn.push_back(
      makeMachineSnapshot("async-worker-vm"_ctv, "2001:db8:aa::42"_ctv, "async-worker-42"_ctv, 0xaadd42));

  bool completed = false;
  AddMachines response = {};
  brain.addMachines(nullptr, std::move(request), std::move(work), nullptr,
                    [&](AddMachines value) { completed = true; response = std::move(value); });
  suite.expect(iaas.spinCalls == 0 && brain.pendingRuntimePersistence.size() == 1,
               "async_addmachines_provider_does_not_spin_before_initial_journal_receipt");
  brain.finishRuntimePersistence(true);
  suite.expect(iaas.spinCalls == 1 && iaas.purchasePreparations == 1 && !iaas.purchasePermits &&
                   !iaas.acceptedCallbacks && !iaas.provisionedCallbacks &&
                   brain.pendingRuntimePersistence.size() == 1 && !completed,
               "async_addmachines_paid_attempt_waits_for_its_own_durable_receipt");
  brain.finishRuntimePersistence(true);
  suite.expect(iaas.spinCalls == 1 && iaas.purchasePermits == 1 && iaas.sawPendingOperationDuringSpin,
               "async_addmachines_provider_spins_only_after_durable_initial_journal");

  // The provisioned-identity revision queues behind the accepted-identity
  // write.
  suite.expect(brain.asyncQueuedMachines.empty() && brain.pendingRuntimePersistence.size() == 1 &&
                   brain.masterAuthorityCommitQueue.size() == 1,
               "async_addmachines_incremental_identity_holds_bootstrap_before_receipts");
  suite.expect(iaas.acceptedCallbacks == 1 && iaas.provisionedCallbacks == 1 &&
                   directPurchaseSlots(brain, slots),
               "async_addmachines_provisioned_before_durable_bootstrap_charges_once");
  if (outcome == Outcome::staleReceipt) ++brain.masterAuthorityEpoch;
  brain.finishRuntimePersistence(outcome != Outcome::failedReceipt);
  suite.expect(brain.asyncQueuedMachines.empty(),
               "async_addmachines_accepted_identity_receipt_alone_cannot_bootstrap");
  brain.finishRuntimePersistence(outcome != Outcome::failedReceipt);
  if (outcome == Outcome::success || providerFailed)
  {
    suite.expect(brain.asyncQueuedMachines.size() == 1 && brain.pendingBootstrap && !completed,
                 "async_addmachines_provisioned_identity_receipt_queues_bootstrap_once");
    // Only a successful batch advances to the bootstrap-intent receipt.
    if (outcome == Outcome::success) brain.finishRuntimePersistence(true);
    else suite.expect(brain.pendingRuntimePersistence.empty(),
                      "async_addmachines_provider_error_waits_for_confirmed_bootstrap");
    auto *coordinator = brain.pendingBootstrap;
    if (suite.require(coordinator && coordinator->tasks.size() == 1,
                      "async_addmachines_incremental_coordinator_is_owned_until_completion"))
    {
      auto *task = coordinator->tasks[0];
      task->complete(true, String(), false);
      coordinator->closeHandler(task);
      suite.expect(!completed && brain.pendingRuntimePersistence.size() == 1,
                   "async_addmachines_incremental_waits_for_final_journal_receipt");
      brain.finishRuntimePersistence(true);
      const auto& state = brain.masterAuthorityRuntimeState;
      suite.expect(completed && iaas.spinCalls == 1 && iaas.destroyCalls == 0 &&
                       brain.stoppedMachines.empty() && brain.asyncQueuedMachines.size() == 1 &&
                       brain.asyncQueuedMachines.front().uuid == 0xaadd42 &&
                       brain.asyncQueuedMachines.front().cloud.cloudID.equals("async-worker-42"_ctv),
                   "async_addmachines_confirmed_worker_bootstraps_once_without_rollback");
      if (outcome == Outcome::success)
      {
        suite.expect(response.success && response.failure.empty() && response.hasTopology &&
                         response.topology.machines.size() == 2 && state.pendingAddMachinesOperations.empty() &&
                         state.pendingAddMachinesProvisioningIntents.empty(),
                     "async_addmachines_incremental_durable_completion_succeeds");
        suite.expect(directPurchaseSlots(brain, slots),
                     "async_addmachines_published_worker_still_occupies_one_slot");
      }
      else if (suite.require(iaas.provisioningOperationIDs.size() == 1 && iaas.provisioningOperationIDs.front() != 0,
                             "async_addmachines_provider_error_has_original_operation"))
      {
        const auto id = iaas.provisioningOperationIDs.front();
        const auto *held = brain.findPendingAddMachinesOperation(id);
        const auto *intent = brain.findPendingAddMachinesProvisioningIntent(id);
        const auto *confirmed = held && !brain.asyncQueuedMachines.empty()
            ? prodigyFindClusterMachineByIdentity(held->plannedTopology.machines, brain.asyncQueuedMachines.front()) : nullptr;
        suite.expect(!response.success && response.failure.equals("injected failure after provisioning"_ctv) &&
                         brain.authoritativeTopology.machines.size() == 1 &&
                         held && held->lastFailure.equals(response.failure) &&
                         held->plannedTopology.machines.size() == 2 && confirmed && confirmed->uuid == 0xaadd42 &&
                         confirmed->cloud.cloudID.equals("async-worker-42"_ctv) &&
                         intent && intent->nextInstructionIndex == 0 && intent->instructions.size() == 1 &&
                         intent->instructions.front().count == slots && intent->confirmedCloudIDs.size() == 1 &&
                         intent->confirmedCloudIDs.front().equals("async-worker-42"_ctv) &&
                         prodigyPurchaseAttemptsValid(*held, *intent),
                     "async_addmachines_full_count_provider_failure_holds_identity_and_instruction");
        auto& saved = brain.lastPersistedMasterAuthorityState;
        suite.expect(held && intent && saved.pendingAddMachinesOperations.size() == 1 &&
                         saved.pendingAddMachinesOperations.front() == *held &&
                         saved.pendingAddMachinesProvisioningIntents.size() == 1 &&
                         saved.pendingAddMachinesProvisioningIntents.front() == *intent &&
                         directPurchaseSlots(brain, slots),
                     "async_addmachines_failed_worker_and_held_instruction_share_one_slot");

        // Restore the actual held journal without granting a new purchase or
        // booting its confirmed machine again. An unattributed ID gets no credit.
        String bytes;
        BitseryEngine::serialize(bytes, saved);
        auto recovered = std::make_unique<ResumableAddMachinesBrain>();
        recovered->authoritativeTopology = brain.authoritativeTopology;
        auto& restored = recovered->masterAuthorityRuntimeState;
        if (suite.require(BitseryEngine::deserializeSafe(bytes, restored) &&
                              restored.pendingAddMachinesOperations.size() == 1 && held &&
                              restored.pendingAddMachinesOperations.front() == *held &&
                              restored.pendingAddMachinesProvisioningIntents.size() == 1 && intent &&
                              restored.pendingAddMachinesProvisioningIntents.front() == *intent &&
                              directPurchaseSlots(*recovered, slots),
                          "async_addmachines_restore_counts_only_unconfirmed_remainder"))
        {
          restored.pendingAddMachinesProvisioningIntents.front().confirmedCloudIDs.clear();
          uint64_t used = 0, reserved = 0;
          suite.expect(!recovered->managedMachineSchemaUsage(recovered->authoritativeTopology,
                           restored.machineSchemas.front(), used, reserved),
                       "async_addmachines_restore_without_attribution_keeps_full_reservation");
        }
      }
    }
  }
  else
  {
    for (unsigned count = 0; count < 8 && !brain.pendingRuntimePersistence.empty(); ++count)
      brain.finishRuntimePersistence(false);
    suite.expect(brain.asyncQueuedMachines.empty() && !response.success && (outcome == Outcome::staleReceipt ? !completed : completed),
                 "async_addmachines_failed_or_stale_identity_receipts_cannot_bootstrap_or_succeed");
  }
 }
}

static void testAsyncAddMachinesProviderStackRetiresAfterCallback(TestSuite& suite)
{
 for (const bool settled : {false, true})
 {
  AutoProvisionBrainIaaS iaas = {};
  ResumableAddMachinesBrain brain = {};
  configureAsyncAddMachinesBrain(brain, iaas, 0xaadd06, 0xaadd61);

  AddMachines request = {};
  request.clusterUUID = brain.brainConfig.clusterUUID;
  request.bootstrapSshUser.assign("root"_ctv);
  request.bootstrapSshPrivateKeyPath.assign("/tmp/test-key"_ctv);
  request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  Brain::ManagedAddMachinesWork work = {};
  ScopedDirectPurchase scope(brain, iaas, "suspended-worker-vm"_ctv, work, 1);

  // An unsettled failure is ambiguous and stays held; a settled one is a
  // definitive rejection that releases the unbought first instruction.
  iaas.suspendSpinWithFailure = true;
  iaas.provisioningSettled = settled;
  bool completed = false;
  AddMachines response = {};
  brain.addMachines(nullptr, std::move(request), std::move(work), nullptr,
                    [&](AddMachines value) { completed = true; response = std::move(value); });
  if (!suite.require(!completed && iaas.suspendedSpinStack != nullptr,
                     "async_addmachines_initial_waits_for_suspended_provider_failure"))
  {
    return;
  }

  // This callback resumes addMachines from inside the provider stack's
  // co_consume().  Completion may retire that stack, but deletion must wait
  // until the active consumer has returned.
  iaas.finishSuspendedSpinFailure();
  const auto& state = brain.masterAuthorityRuntimeState;
  if (settled)
  {
    suite.expect(completed && !response.success && iaas.suspendedSpinStack == nullptr &&
                     response.failure.equals("injected suspended provider failure"_ctv) &&
                     iaas.purchasePermits == 1 && state.pendingAddMachinesOperations.empty() &&
                     state.pendingAddMachinesProvisioningIntents.empty(),
                 "async_addmachines_initial_definitive_rejection_releases_reservation");
    continue;
  }
  suite.expect(completed && !response.success && iaas.suspendedSpinStack == nullptr &&
                   response.failure.equals("injected suspended provider failure"_ctv) &&
                   iaas.provisioningOperationIDs.size() == 1 && state.pendingAddMachinesOperations.size() == 1 &&
                   state.pendingAddMachinesOperations.front().operationID == iaas.provisioningOperationIDs.front() &&
                   state.pendingAddMachinesOperations.front().lastFailure.equals(response.failure) &&
                   state.pendingAddMachinesProvisioningIntents.size() == 1 &&
                   state.pendingAddMachinesProvisioningIntents.front().operationID == iaas.provisioningOperationIDs.front() &&
                   state.pendingAddMachinesProvisioningIntents.front().nextInstructionIndex == 0 &&
                   state.pendingAddMachinesProvisioningIntents.front().confirmedCloudIDs.empty() &&
                   directPurchaseSlots(brain, 1) &&
                   iaas.purchasePermits == 1 && prodigyPurchaseAttemptsValid(
                       state.pendingAddMachinesOperations.front(), state.pendingAddMachinesProvisioningIntents.front()),
               "async_addmachines_initial_retires_provider_stack_and_holds_failure_after_resume");
 }
}

static void testAsyncAddMachinesReconcilesStaleTopologyAfterBootstrap(TestSuite& suite);

static void runAsyncAddMachinesTests(TestSuite& suite)
{
  ScopedRing ring;
  testAsyncAddMachinesAdoptedJournalDurability(suite);
  testAsyncAddMachinesFinalJournalDurability(suite);
  testAsyncAddMachinesSettlementRetriesWriterBackpressure(suite);
  testAsyncAddMachinesProviderJournalDurability(suite);
  testAsyncAddMachinesProviderStackRetiresAfterCallback(suite);
  testAsyncAddMachinesReconcilesStaleTopologyAfterBootstrap(suite);
}

// The first journal receipt can yield while bootstrap is active. A hardware
// topology mutation then advances the durable base before addMachines commits
// its requested worker; persistence must receive the reconciled next version,
// retain that hardware, and add only the requested worker.
class StaleAddMachinesTopologyReconciliationBrain final : public ResumableAddMachinesBrain {
public:
  mutable bool topologyAdvancedDuringBootstrap = false;

  bool canSuspendRemoteBootstrap(void) const override { return false; }

  bool normalizeAdoptedClusterMachine(const ClusterMachine& requested, const String&,
                                      const String&, ClusterMachine& normalized,
                                      String& failure) const override
  {
    normalized = requested;
    failure.clear();
    return true;
  }

  bool bootstrapClusterMachineBlocking(
      uint64_t operationID,
      const ClusterMachine& clusterMachine,
      const AddMachines& request,
      const ClusterTopology& topology,
      String& failure,
      ProdigyRemoteBootstrapBundleApprovalCache *bundleApprovalCache = nullptr) const override
  {
    const bool bootstrapped = ResumableAddMachinesBrain::bootstrapClusterMachineBlocking(
        operationID, clusterMachine, request, topology, failure, bundleApprovalCache);
    if (bootstrapped && topologyAdvancedDuringBootstrap == false)
    {
      auto& owner = const_cast<StaleAddMachinesTopologyReconciliationBrain&>(*this);
      MachineHardwareProfile hardware = {};
      hardware.inventoryComplete = true;
      hardware.collectedAtMs = 222'333'444;
      hardware.cpu.logicalCores = 6;
      hardware.memory.totalMB = 12'288;
      hardware.disks.push_back(MachineDiskHardwareProfile {.sizeMB = 65'536});
      prodigyApplyHardwareProfileToClusterMachine(
          owner.authoritativeTopology.machines[0], hardware, owner.brainConfig.machineReservedResources);
      ++owner.authoritativeTopology.version;
      owner.topologyAdvancedDuringBootstrap = true;
    }
    return bootstrapped;
  }

  bool persistAuthoritativeClusterTopology(const ClusterTopology& topology) override
  {
    if (topology.version != authoritativeTopology.version + 1)
    {
      return false;
    }
    return ResumableAddMachinesBrain::persistAuthoritativeClusterTopology(topology);
  }
};

static void testAsyncAddMachinesReconcilesStaleTopologyAfterBootstrap(TestSuite& suite)
{
  NoopBrainIaaS iaas = {};
  StaleAddMachinesTopologyReconciliationBrain brain = {};
  configureAsyncAddMachinesBrain(brain, iaas, 0xaadd05, 0xaadd51);
  brain.holdRuntimePersistence = true;

  bool completed = false;
  AddMachines response = {};
  brain.addMachines(nullptr,
      asyncAddMachinesAdoptedRequest(brain.brainConfig.clusterUUID,
                                     asyncAddMachinesAdoptedWorker(0xaadd52, "2001:db8:aa::52"_ctv)),
      {}, nullptr, [&](AddMachines value) { completed = true; response = std::move(value); });
  suite.require(brain.pendingRuntimePersistence.size() == 1 && !completed,
                "async_addmachines_stale_topology_holds_initial_journal");

  brain.finishRuntimePersistence(true);
  suite.require(brain.topologyAdvancedDuringBootstrap && brain.authoritativeTopology.version == 19 &&
                    brain.pendingRuntimePersistence.size() == 1 && !completed,
                "async_addmachines_stale_topology_reconciles_after_journal_and_bootstrap");
  brain.finishRuntimePersistence(true);

  const ClusterMachine *seed = prodigyFindClusterMachineByIdentity(
      brain.authoritativeTopology.machines, asyncAddMachinesSeedMachine(0xaadd51, "2001:db8:aa::10"_ctv));
  const ClusterMachine *worker = prodigyFindClusterMachineByIdentity(
      brain.authoritativeTopology.machines, asyncAddMachinesAdoptedWorker(0xaadd52, "2001:db8:aa::52"_ctv));
  suite.expect(completed && response.success && response.hasTopology &&
                   brain.authoritativeTopology.version == 19 && brain.authoritativeTopology.machines.size() == 2 &&
                   seed != nullptr && seed->hardware.inventoryComplete && seed->totalLogicalCores == 6 &&
                   worker != nullptr && brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
               "async_addmachines_stale_topology_preserves_latest_hardware_and_requested_membership");
}
