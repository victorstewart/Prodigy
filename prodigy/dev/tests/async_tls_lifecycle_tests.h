// Included after TestBrain and the TLS resumption fixture helpers.
static void testAsyncTlsLifecyclePersistenceGate(TestSuite& suite)
{
  ScopedRing ring;
  auto setup = [&](TestBrain& brain, Machine& machine, ApplicationDeployment& deployment,
                   ContainerView& container, uint16_t app) -> DeploymentPlan {
    brain.weAreMaster = true; brain.nBrains = 1;
    DeploymentPlan plan = makeDeploymentPlan(app, 991);
    plan.wormholes.push_back(makeTlsResumptionTestWormhole()); deployment.plan = plan;
    machine.uuid = app; container.uuid = uint128_t(app) + 1; container.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 14;
    container.deploymentID = plan.config.deploymentID(); container.state = ContainerState::healthy;
    deployment.containers.insert(&container); brain.deployments.insert_or_assign(plan.config.deploymentID(), &deployment);
    brain.containers.insert_or_assign(container.uuid, &container); return plan;
  };
  auto cleanup = [](TestBrain& brain, Machine& machine, ApplicationDeployment& deployment, ContainerView& container, const DeploymentPlan& plan) {
    brain.containers.erase(container.uuid); brain.deployments.erase(plan.config.deploymentID()); deployment.containers.erase(&container);
    if (!machine.neuron.isFixedFile && machine.neuron.fd >= 0) { ::close(machine.neuron.fd); machine.neuron.fd = -1; }
  };
  auto seed = [&](TestBrain& brain, const DeploymentPlan& plan, String& failure) {
    brain.holdRuntimePersistence = false;
    TlsResumptionSnapshot *snapshot = brain.beginTlsResumptionAcceptOnlyRollout(plan, plan.wormholes[0], 1'700'200'000'000, false, &failure);
    suite.expect(snapshot && brain.masterAuthorityRuntimeStateDurable, "tls_lifecycle_seed_is_durable_before_held_receipt");
    return snapshot;
  };
  {
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    DeploymentPlan plan = setup(brain, machine, deployment, container, 60'201); String failure = {};
    brain.holdRuntimePersistence = true;
    TlsResumptionSnapshot *initial = brain.beginTlsResumptionAcceptOnlyRollout(plan, plan.wormholes[0], 1'700'200'001'000, true, &failure);
    TlsResumptionSnapshot *repeat = brain.beginTlsResumptionAcceptOnlyRollout(plan, plan.wormholes[0], 1'700'200'001'001, true, &failure);
    suite.expect(initial && repeat && machine.neuron.wBuffer.empty() && !brain.pendingRuntimePersistence.empty(),
                 "tls_accept_only_initial_and_repeat_hold_neuron_publication");
    while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    suite.expect(!machine.neuron.wBuffer.empty(), "tls_accept_only_receipt_publishes_to_live_neuron");
    cleanup(brain, machine, deployment, container, plan);
  }
  for (int result = 0; result < 3; ++result)
  {
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    DeploymentPlan plan = setup(brain, machine, deployment, container, uint16_t(60'210 + result)); String failure = {};
    TlsResumptionSnapshot *snapshot = seed(brain, plan, failure);
    if (snapshot) (void)brain.recordTlsResumptionApplyAck(container.uuid, makeTlsResumptionAck(plan.wormholes[0].name, snapshot->generation));
    machine.neuron.wBuffer.clear(); brain.holdRuntimePersistence = true;
    const bool changed = brain.promoteTlsResumptionIssueEpochIfAcked(plan, plan.wormholes[0], 1'700'200'002'000, true, &failure);
    suite.expect(changed && machine.neuron.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "tls_promotion_holds_live_neuron_delta_until_receipt");
    if (result == 2) ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(result == 1);
    suite.expect(machine.neuron.wBuffer.empty() == (result != 1), "tls_promotion_failure_or_stale_receipt_has_no_neuron_delta");
    cleanup(brain, machine, deployment, container, plan);
  }
  for (int result = 0; result < 3; ++result)
  {
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    DeploymentPlan plan = setup(brain, machine, deployment, container, uint16_t(60'220 + result)); String failure = {};
    TlsResumptionSnapshot *first = seed(brain, plan, failure);
    TlsResumptionSnapshot *second = brain.beginTlsResumptionAcceptOnlyRollout(plan, plan.wormholes[0], 1'700'200'003'000, false, &failure);
    if (first && second) (void)setTlsResumptionEpochAcceptUntilMs(second, first->generation, 1'700'200'003'100);
    machine.neuron.wBuffer.clear(); brain.holdRuntimePersistence = true;
    const uint32_t retired = brain.retireExpiredTlsResumptionEpochs(plan, 1'700'200'003'101, true);
    suite.expect(retired == 1 && machine.neuron.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "tls_retire_holds_live_neuron_delta_until_receipt");
    if (result == 2) ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(result == 1);
    suite.expect(machine.neuron.wBuffer.empty() == (result != 1), "tls_retire_failure_or_stale_receipt_has_no_neuron_delta");
    cleanup(brain, machine, deployment, container, plan);
  }
  for (int result = 0; result < 3; ++result)
  {
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    DeploymentPlan enabled = setup(brain, machine, deployment, container, uint16_t(60'230 + result)); String failure = {};
    (void)seed(brain, enabled, failure); DeploymentPlan disabled = enabled; disabled.wormholes.clear();
    machine.neuron.wBuffer.clear(); brain.holdRuntimePersistence = true;
    const uint32_t removed = brain.removeTlsResumptionStateNotEnabledByPlan(disabled, true);
    suite.expect(removed == 1 && machine.neuron.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "tls_remove_holds_live_neuron_removal_until_receipt");
    if (result == 2) ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(result == 1);
    suite.expect(machine.neuron.wBuffer.empty() == (result != 1), "tls_remove_failure_or_stale_receipt_has_no_neuron_removal");
    cleanup(brain, machine, deployment, container, enabled);
  }
}

// promoteTlsResumptionIssueEpochIfAcked commits each wormhole's promotion as
// its own authority revision, back to back. The first receipt arrives while
// the second revision is still in flight, so its push cannot go out yet: the
// current revision is not durable. It must be remembered and sent once that
// revision is durable, with its own reason, and never before.
static void testTlsResumptionPromotionPushSurvivesBackToBackCommits(TestSuite& suite)
{
  ScopedRing ring;
  auto promotedWormholes = [](Machine& machine, Vector<String>& names) {
    names.clear();
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::refreshContainerCredentials) return;
      uint8_t *args = message->args;
      uint128_t containerUUID = 0;
      String serialized = {};
      CredentialDelta delta = {};
      if (!Message::extractArg<ArgumentNature::fixed>(args, containerUUID)) return;
      Message::extractToStringView(args, serialized);
      if (!ProdigyWire::deserializeCredentialDelta(serialized, delta)) return;
      for (const TlsResumptionSnapshot& snapshot : delta.updatedResumptionSnapshots)
      {
        String entry = {};
        entry.snprintf<"{}:{}"_ctv>(snapshot.wormholeName, delta.reason);
        names.push_back(entry);
      }
    });
  };
  auto contains = [](const Vector<String>& names, const String& needle) {
    for (const String& name : names)
      if (name.equals(needle)) return true;
    return false;
  };
  for (const bool newerRevisionFails : {false, true})
  {
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    brain.weAreMaster = true; brain.nBrains = 1;
    DeploymentPlan plan = makeDeploymentPlan(60'240 + newerRevisionFails, 991);
    plan.wormholes.push_back(makeTlsResumptionTestWormhole());
    Wormhole second = makeTlsResumptionTestWormhole();
    second.name.assign("public-api-quic-second"_ctv);
    second.externalPort = 444;
    second.containerPort = 8444;
    plan.wormholes.push_back(second);
    deployment.plan = plan;
    machine.uuid = 60'240 + newerRevisionFails; container.uuid = uint128_t(machine.uuid) + 1; container.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 14;
    container.deploymentID = plan.config.deploymentID(); container.state = ContainerState::healthy;
    deployment.containers.insert(&container); brain.deployments.insert_or_assign(plan.config.deploymentID(), &deployment);
    brain.containers.insert_or_assign(container.uuid, &container);

    String failure = {};
    for (const Wormhole& wormhole : plan.wormholes)
    {
      TlsResumptionSnapshot *snapshot = brain.beginTlsResumptionAcceptOnlyRollout(plan, wormhole, 1'700'200'010'000, false, &failure);
      if (snapshot) (void)brain.recordTlsResumptionApplyAck(container.uuid, makeTlsResumptionAck(wormhole.name, snapshot->generation));
    }
    suite.expect(brain.masterAuthorityRuntimeStateDurable, "tls_back_to_back_promotion_seed_is_durable");
    machine.neuron.wBuffer.clear();
    brain.holdRuntimePersistence = true;
    const bool first = brain.promoteTlsResumptionIssueEpochIfAcked(plan, plan.wormholes[0], 1'700'200'011'000, true, &failure);
    const bool next = brain.promoteTlsResumptionIssueEpochIfAcked(plan, plan.wormholes[1], 1'700'200'011'000, true, &failure);
    // The second revision queues behind the first write and is issued when
    // that write settles.
    suite.expect(first && next && brain.pendingRuntimePersistence.size() == 1 &&
                     brain.masterAuthorityCommitQueue.size() == 1 && machine.neuron.wBuffer.empty(),
                 "tls_back_to_back_promotions_commit_two_revisions");

    brain.finishRuntimePersistence(true);
    suite.expect(machine.neuron.wBuffer.empty() && !brain.masterAuthorityRuntimeStateDurable,
                 "tls_first_promotion_receipt_sends_nothing_while_the_newer_revision_is_in_flight");

    Vector<String> pushed = {};
    if (newerRevisionFails)
    {
      brain.finishRuntimePersistence(false);
      suite.expect(machine.neuron.wBuffer.empty(),
                   "tls_promotion_push_waits_while_no_revision_containing_it_is_current_and_durable");
      brain.retryMasterAuthorityRuntimeStatePersistence();
      suite.expect(brain.pendingRuntimePersistence.size() == 1, "tls_promotion_retry_persists_the_current_revision");
      brain.finishRuntimePersistence(true);
      promotedWormholes(machine, pushed);
      // The failed revision's own promotion was never acknowledged durable to
      // its caller, so it pushes nothing; reconcile delivers that wormhole.
      suite.expect(pushed.size() == 1 && contains(pushed, "public-api-quic:tls-resumption-issue-promotion"_ctv),
                   "tls_remembered_promotion_push_waits_for_the_next_durable_revision_after_a_failed_one");
    }
    else
    {
      brain.finishRuntimePersistence(true);
      promotedWormholes(machine, pushed);
      suite.expect(pushed.size() == 2 &&
                       contains(pushed, "public-api-quic:tls-resumption-issue-promotion"_ctv) &&
                       contains(pushed, "public-api-quic-second:tls-resumption-issue-promotion"_ctv),
                   "tls_back_to_back_promotions_both_push_once_the_newer_revision_is_durable");
    }
    suite.expect(brain.deferredTlsResumptionPushes.empty(), "tls_promotion_deferred_pushes_drain");

    brain.containers.erase(container.uuid); brain.deployments.erase(plan.config.deploymentID()); deployment.containers.erase(&container);
  }

  {
    // A deployment's first snapshot is staged in a revision that is not yet
    // durable when advanceTlsResumptionLifecycleForDeployment pushes it.
    Machine machine; ApplicationDeployment deployment; ContainerView container; TestBrain brain;
    brain.weAreMaster = true; brain.nBrains = 1;
    DeploymentPlan plan = makeDeploymentPlan(60'250, 991);
    plan.wormholes.push_back(makeTlsResumptionTestWormhole());
    deployment.plan = plan;
    machine.uuid = 60'250; container.uuid = uint128_t(machine.uuid) + 1; container.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 14;
    container.deploymentID = plan.config.deploymentID(); container.state = ContainerState::healthy;
    deployment.containers.insert(&container); brain.deployments.insert_or_assign(plan.config.deploymentID(), &deployment);
    brain.containers.insert_or_assign(container.uuid, &container);
    brain.holdRuntimePersistence = true;
    (void)brain.advanceTlsResumptionLifecycleForDeployment(plan, 1'700'200'020'000, false, true);
    suite.expect(machine.neuron.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "tls_initial_snapshot_push_waits_for_its_revision");
    brain.finishRuntimePersistence(true);
    Vector<String> pushed = {};
    promotedWormholes(machine, pushed);
    suite.expect(pushed.size() == 1 && contains(pushed, "public-api-quic:tls-resumption-initial-snapshot"_ctv),
                 "tls_initial_snapshot_push_goes_out_once_its_revision_is_durable");
    brain.containers.erase(container.uuid); brain.deployments.erase(plan.config.deploymentID()); deployment.containers.erase(&container);
  }
}
